//! The Linux handle on a supervised, running game process.
//!
//! The game is not a child of this process: it is found by scanning `/proc` and watched through a
//! pidfd, so its exit is observable and its exit status is not.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::error::RuntimeError;
use crate::follow::{self, ProcTable, ProcessEntry, ProcessTable, Settled, Tracked};
use crate::plan::Prefix;
use crate::restart::GameStart;
use crate::supervise::{comm_target, terminate_pid, wait_exit, watch_exit, wineprefix_matches};

/// How long to look for a handoff successor before concluding the game is gone. Proton adds loader
/// layers, so a game can hand off more than once.
const SUCCESSOR_GRACE: Duration = Duration::from_secs(2);
/// How long to wait between `/proc` reads while looking for one.
const SUCCESSOR_POLL: Duration = Duration::from_millis(150);

/// An opaque marker that the game process exited.
///
/// The game is a non-child descendant of the runner, so no exit code can be reaped: this signals
/// exit, not status.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GameExit {}

/// What is known of the process a session tracks.
#[derive(Debug, Clone)]
enum Origin {
    /// Its start time and container, so a copy elsewhere can be told from it.
    Known(Tracked),
    /// It had already gone when the session went to read it.
    Gone,
    /// It is there, but its prefix or container could not be read.
    Unreadable,
}

/// The tracked game, shared between a session and the [`GameTracker`]s handed out from it.
struct Shared {
    current: AtomicI32,
    origin: Mutex<Origin>,
    /// The game's executable name, as the kernel keeps it.
    comm: String,
    /// The prefix, canonical, as a process's own `WINEPREFIX` is compared against it.
    prefix: PathBuf,
    table: Arc<dyn ProcessTable>,
}

impl Shared {
    fn origin(&self) -> Origin {
        self.origin
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn advance(&self, pid: i32, origin: Origin) {
        self.current.store(pid, Ordering::SeqCst);
        *self.origin.lock().unwrap_or_else(PoisonError::into_inner) = origin;
    }

    /// Among `entries`, the one that could have come after `prev` in its session: the same prefix and
    /// container when the tracked identity is known, the prefix alone when it is not.
    fn successor_in(&self, entries: Vec<ProcessEntry>, prev: i32) -> Option<(i32, Origin)> {
        let origin = self.origin();
        let next = entries.into_iter().find(|entry| match &origin {
            Origin::Known(tracked) => tracked.could_succeed(entry, &self.prefix),
            Origin::Gone | Origin::Unreadable => {
                entry.pid != prev
                    && entry
                        .wineprefix
                        .as_deref()
                        .is_some_and(|declared| wineprefix_matches(declared, &self.prefix))
            }
        })?;
        let container = match &origin {
            Origin::Known(tracked) => Some(tracked.container),
            Origin::Gone | Origin::Unreadable => next.container,
        };
        let identity = container.map_or(Origin::Unreadable, |container| {
            Origin::Known(Tracked {
                pid: next.pid,
                started: next.started,
                container,
            })
        });
        Some((next.pid, identity))
    }
}

/// A handle on where a session's game is now, for a caller that outlives the moment it was given a
/// pid: something that targets the game a second time asks this rather than reusing the first
/// answer.
///
/// # Examples
///
/// ```
/// # use apogee_runtime::GameSession;
/// # fn demo(session: &GameSession) {
/// let tracker = session.tracker();
/// let now = tracker.refresh().unwrap_or_else(|| tracker.pid());
/// # let _ = now;
/// # }
/// ```
#[derive(Clone)]
pub struct GameTracker {
    shared: Arc<Shared>,
}

impl GameTracker {
    /// The pid currently tracked.
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.shared.current.load(Ordering::SeqCst)
    }

    /// When the tracked process started, in clock ticks since boot, when its identity is known.
    ///
    /// With the pid, what tells the process from a later one that reused its number.
    #[must_use]
    pub fn started(&self) -> Option<u64> {
        match self.shared.origin() {
            Origin::Known(tracked) => Some(tracked.started),
            Origin::Gone | Origin::Unreadable => None,
        }
    }

    /// Where the game is now, read once from the process table: the tracked process if it is still
    /// up, or else the copy that came after it in its session, which is then the one tracked. `None`
    /// is the tracked process gone with nothing in its place. A game whose identity is unknown is
    /// answered with the pid it has, since nothing else could be told apart from it.
    #[must_use]
    pub fn refresh(&self) -> Option<i32> {
        let shared = &self.shared;
        let pid = self.pid();
        let Origin::Known(tracked) = shared.origin() else {
            return Some(pid);
        };
        let entries = shared.table.named(&shared.comm).ok()?;
        if entries
            .iter()
            .any(|entry| entry.pid == tracked.pid && entry.started == tracked.started)
        {
            return Some(pid);
        }
        let (next, origin) = shared.successor_in(entries, pid)?;
        shared.advance(next, origin);
        Some(next)
    }
}

impl fmt::Debug for GameTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GameTracker")
            .field("pid", &self.pid())
            .finish_non_exhaustive()
    }
}

/// A resolved, running game process.
///
/// # Examples
///
/// ```
/// # use apogee_runtime::{GameSession, RuntimeError};
/// # async fn demo(session: &GameSession) -> Result<(), RuntimeError> {
/// let pid = session.game_pid();
/// let exit = session.wait().await?;
/// # let _ = (pid, exit);
/// # Ok(())
/// # }
/// ```
pub struct GameSession {
    shared: Arc<Shared>,
    prefix: Prefix,
    /// The program that was spawned, by the name it runs under, when it is a loader that starts the
    /// game beside itself.
    loader: Option<String>,
    /// Whether the game's first moments came to a restart, once that is decided, for whatever reports
    /// the loader's own exit and needs to say it belongs to the restart.
    settled: watch::Sender<Option<bool>>,
}

impl GameSession {
    /// Track `game_pid` as the game, following handoffs to another `basename` in `prefix`.
    ///
    /// `loader` names the program that was spawned when it is not the game itself, and `settled`
    /// is told whether the game restarted itself once that is known.
    pub(crate) fn new(
        game_pid: i32,
        basename: &str,
        prefix: Prefix,
        loader: Option<String>,
        settled: watch::Sender<Option<bool>>,
    ) -> Self {
        Self::with_table(
            game_pid,
            basename,
            prefix,
            loader,
            settled,
            Arc::new(ProcTable),
        )
    }

    /// The same, reading processes from `table`.
    pub(crate) fn with_table(
        game_pid: i32,
        basename: &str,
        prefix: Prefix,
        loader: Option<String>,
        settled: watch::Sender<Option<bool>>,
        table: Arc<dyn ProcessTable>,
    ) -> Self {
        let comm = comm_target(basename);
        let canonical_prefix = canonical(prefix.path());
        let origin = match table.named(&comm) {
            Ok(entries) => match entries.iter().find(|entry| entry.pid == game_pid) {
                None => Origin::Gone,
                Some(entry) => {
                    let declared = entry
                        .wineprefix
                        .as_deref()
                        .is_some_and(|declared| wineprefix_matches(declared, &canonical_prefix));
                    match (declared, entry.container) {
                        (true, Some(container)) => Origin::Known(Tracked {
                            pid: game_pid,
                            started: entry.started,
                            container,
                        }),
                        _ => Origin::Unreadable,
                    }
                }
            },
            Err(_) => Origin::Unreadable,
        };
        Self {
            shared: Arc::new(Shared {
                current: AtomicI32::new(game_pid),
                origin: Mutex::new(origin),
                comm,
                prefix: canonical_prefix,
                table,
            }),
            prefix,
            loader,
            settled,
        }
    }

    /// The unix pid currently being tracked, which is the latest in a loader handoff.
    #[must_use]
    pub fn game_pid(&self) -> i32 {
        self.shared.current.load(Ordering::SeqCst)
    }

    /// A handle on where the game is now, which follows the session as it advances.
    #[must_use]
    pub fn tracker(&self) -> GameTracker {
        GameTracker {
            shared: self.shared.clone(),
        }
    }

    /// The prefix the game is running in.
    #[must_use]
    pub fn prefix(&self) -> &Prefix {
        &self.prefix
    }

    /// Watch the game through its first moments, and follow it if it replaces itself.
    ///
    /// The client can exit straight after starting and bring up a fresh copy on its own. Anything
    /// aimed at the copy this launch resolved then misses the one the player is in, so this is asked
    /// before anything targets the game. It answers once the game has stayed up briefly (a few
    /// seconds with no loader, longer while a loader that started it has not yet handed off; the
    /// loader leaving while the game is up settles it at once), once a replacement has come up in
    /// the same session, which is then the tracked pid, or once the game has gone with nothing in its
    /// place.
    ///
    /// A replacement is a process wearing the game's name in the same prefix *and* the same
    /// container, started no earlier than the game: a copy from another profile's prefix, or from
    /// another container on this one, is never followed. A game that had already gone when the
    /// session read it is compared against the container its loader runs in, when there is one, and
    /// is otherwise reported as [`GameStart::Exited`]. A game that is up but whose container cannot be
    /// read is [`GameStart::Steady`] at once, since nothing could be told apart from it.
    ///
    /// # Errors
    /// [`RuntimeError::Io`] if `/proc` cannot be read and [`RuntimeError::GameWaitCancelled`] if
    /// `cancel` fires first.
    pub async fn settle(&self, cancel: &CancellationToken) -> Result<GameStart, RuntimeError> {
        let start = self.decide(cancel).await;
        if let Ok(start) = &start {
            self.settled
                .send_replace(Some(matches!(start, GameStart::Restarted { .. })));
        }
        start
    }

    async fn decide(&self, cancel: &CancellationToken) -> Result<GameStart, RuntimeError> {
        let resolved = self.game_pid();
        let original = match self.shared.origin() {
            Origin::Known(tracked) => tracked,
            Origin::Unreadable => {
                tracing::debug!("the game's container is unknown, so a restart cannot be followed");
                return Ok(GameStart::Steady);
            }
            Origin::Gone => match self.loader_session(resolved) {
                Some(standing_in) => standing_in,
                None => return Ok(GameStart::Exited),
            },
        };
        let settled = follow::settle(
            self.shared.table.as_ref(),
            &self.shared.comm,
            self.loader.as_deref(),
            &self.shared.prefix,
            original.clone(),
            cancel,
        )
        .await?;
        Ok(match settled {
            Settled::Steady => GameStart::Steady,
            Settled::Exited => GameStart::Exited,
            Settled::Restarted(next) => {
                self.shared.advance(
                    next.pid,
                    Origin::Known(Tracked {
                        pid: next.pid,
                        started: next.started,
                        container: original.container,
                    }),
                );
                GameStart::Restarted {
                    from: resolved,
                    to: next.pid,
                }
            }
        })
    }

    /// An identity to compare a replacement against when the resolved game was gone before its own
    /// could be read: the container its loader runs in, and the loader's start, since the game came
    /// after it. The newest loader in the prefix is this launch's.
    fn loader_session(&self, resolved: i32) -> Option<Tracked> {
        let loader = comm_target(self.loader.as_deref()?);
        let entries = self.shared.table.named(&loader).ok()?;
        let newest = entries
            .into_iter()
            .filter(|entry| {
                entry
                    .wineprefix
                    .as_deref()
                    .is_some_and(|declared| wineprefix_matches(declared, &self.shared.prefix))
            })
            .filter(|entry| entry.container.is_some())
            .max_by_key(|entry| entry.started)?;
        Some(Tracked {
            pid: resolved,
            started: newest.started,
            container: newest.container?,
        })
    }

    /// Resolve when the game exits, which is not when a loader does.
    ///
    /// Wine and Proton rename a loader to the PE basename, exec the game, and exit. Each time the
    /// tracked process goes, this looks for the successor it handed off to (in the same prefix, and
    /// in the same container when the tracked one's is known) and advances the tracked pid,
    /// returning only once no such process is left.
    ///
    /// # Errors
    /// [`RuntimeError::Io`] if the pidfd of a tracked process could not be polled for readiness.
    pub async fn wait(&self) -> Result<GameExit, RuntimeError> {
        // A wait begun with nothing settled means no settle is coming, so whatever is holding the
        // loader's report for that answer has it now.
        self.settled.send_if_modified(|settled| {
            let undecided = settled.is_none();
            if undecided {
                *settled = Some(false);
            }
            undecided
        });
        loop {
            let pid = self.game_pid();
            wait_exit(&watch_exit(pid)).await?;
            match self.successor(pid).await {
                Some((next, origin)) => self.shared.advance(next, origin),
                None => return Ok(GameExit {}),
            }
        }
    }

    /// Kill the current game process only, delivered through its pidfd where one could be opened
    /// and by pid otherwise.
    ///
    /// Nothing else in the prefix is touched; the broad stop is the separate, explicit
    /// [`Runtime::kill_prefix`](crate::Runtime::kill_prefix).
    ///
    /// # Errors
    /// None as it stands: the signal sends and the waits behind them are all discarded, so a
    /// process that was already gone still reports `Ok`.
    pub async fn kill(&self) -> Result<(), RuntimeError> {
        terminate_pid(self.game_pid()).await
    }

    /// The process a just-exited `prev` handed off to, if one shows up within [`SUCCESSOR_GRACE`],
    /// with its identity when it could be read.
    async fn successor(&self, prev: i32) -> Option<(i32, Origin)> {
        let start = tokio::time::Instant::now();
        loop {
            if let Ok(entries) = self.shared.table.named(&self.shared.comm)
                && let Some(found) = self.shared.successor_in(entries, prev)
            {
                return Some(found);
            }
            if start.elapsed() >= SUCCESSOR_GRACE {
                return None;
            }
            tokio::time::sleep(SUCCESSOR_POLL).await;
        }
    }
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

impl fmt::Debug for GameSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GameSession")
            .field("game_pid", &self.game_pid())
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::RunnerKind;
    use crate::follow::tests::{Scripted, entry};
    use crate::plan::RunnerHandle;

    const GAME: &str = "ffxiv_dx11.exe";
    const LOADER: &str = "Dalamud.Injecto";

    fn prefix() -> Prefix {
        let runner = RunnerHandle::for_test(
            PathBuf::from("/nonexistent/runners/proton"),
            RunnerKind::ProtonUmu,
            "GE-Proton",
            "11-12",
        );
        Prefix::new(PathBuf::from("/nonexistent/prefixes/play"), runner)
    }

    fn session(
        pid: i32,
        loader: bool,
        readings: Vec<Vec<(&str, ProcessEntry)>>,
    ) -> (GameSession, watch::Receiver<Option<bool>>) {
        let (tx, rx) = watch::channel(None);
        let session = GameSession::with_table(
            pid,
            GAME,
            prefix(),
            loader.then(|| "Dalamud.Injector.exe".to_owned()),
            tx,
            Arc::new(Scripted::new(GAME, readings)),
        );
        (session, rx)
    }

    /// A pid that names no live process: a child of this test, reaped. Its number comes back only
    /// once the kernel wraps around, which no test here lives long enough to see.
    fn dead_pid() -> i32 {
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn true");
        let pid = child.id().cast_signed();
        let _ = child.wait();
        pid
    }

    /// The whole of it over a scripted table, on a paused clock: the game a launch resolved goes, a
    /// fresh copy comes up in its session while the loader is still waiting on the first, and from
    /// then on the session tracks the copy. Whatever holds the loader's report is told it belongs to
    /// a restart.
    #[tokio::test(start_paused = true)]
    async fn a_session_follows_the_copy_that_replaced_its_game() {
        let (session, settled) = session(
            100,
            true,
            vec![
                // Read when the session is built: the resolved copy.
                vec![(GAME, entry(100, 5_000))],
                vec![(LOADER, entry(90, 4_900)), (GAME, entry(100, 5_000))],
                vec![(LOADER, entry(90, 4_900))],
                vec![(LOADER, entry(90, 4_900)), (GAME, entry(180, 5_150))],
            ],
        );

        let start = session.settle(&CancellationToken::new()).await;

        assert_eq!(
            start.ok(),
            Some(GameStart::Restarted { from: 100, to: 180 })
        );
        assert_eq!(session.game_pid(), 180);
        assert_eq!(session.tracker().started(), Some(5_150));
        assert_eq!(*settled.borrow(), Some(true));
    }

    /// The copy the launch resolved had already gone when the session read it. Its loader is still
    /// in the session, so the replacement is compared against the loader's container and followed,
    /// rather than the dead pid being reported as a steady game.
    #[tokio::test(start_paused = true)]
    async fn a_game_gone_before_its_identity_was_read_is_still_followed() {
        let (session, _settled) = session(
            100,
            true,
            vec![
                vec![(LOADER, entry(90, 4_900))],
                vec![(LOADER, entry(90, 4_900))],
                vec![(LOADER, entry(90, 4_900)), (GAME, entry(180, 5_150))],
            ],
        );

        let start = session.settle(&CancellationToken::new()).await;

        assert_eq!(
            start.ok(),
            Some(GameStart::Restarted { from: 100, to: 180 })
        );
        assert_eq!(session.game_pid(), 180);
    }

    /// The same with no loader to say where the session is: nothing can be told apart, and the dead
    /// pid is reported as gone rather than as the game.
    #[tokio::test(start_paused = true)]
    async fn a_game_gone_before_its_identity_was_read_with_no_loader_is_an_exit() {
        let (session, _settled) =
            session(100, false, vec![vec![], vec![(GAME, entry(180, 5_150))]]);
        let start = session.settle(&CancellationToken::new()).await;
        assert_eq!(start.ok(), Some(GameStart::Exited));
        assert_eq!(session.game_pid(), 100);
    }

    /// A game that is up but whose container could not be read is not followed anywhere: with no
    /// container to compare, a copy elsewhere could not be told from this one.
    #[tokio::test(start_paused = true)]
    async fn a_game_with_no_readable_container_is_not_followed() {
        let unreadable = ProcessEntry {
            container: None,
            ..entry(100, 5_000)
        };
        let (session, _settled) = session(
            100,
            false,
            vec![vec![(GAME, unreadable)], vec![(GAME, entry(180, 5_150))]],
        );

        let start = session.settle(&CancellationToken::new()).await;

        assert_eq!(start.ok(), Some(GameStart::Steady));
        assert_eq!(session.game_pid(), 100);
    }

    /// A stop asked for while the game's first moments are watched ends the watch as a stop, and
    /// decides nothing for whatever is holding the loader's report.
    #[tokio::test(start_paused = true)]
    async fn a_settle_stopped_partway_is_a_cancellation() {
        let (session, settled) = session(100, false, vec![vec![(GAME, entry(100, 5_000))]]);
        let cancel = CancellationToken::new();
        let stopper = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            stopper.cancel();
        });

        let start = session.settle(&cancel).await;

        assert!(
            matches!(start, Err(RuntimeError::GameWaitCancelled { .. })),
            "{start:?}"
        );
        assert_eq!(*settled.borrow(), None, "nothing was decided");
    }

    /// Supervision follows a handoff only within the tracked game's session: a newer copy in another
    /// container, listed first, is passed over for the one in the game's own.
    #[tokio::test(start_paused = true)]
    async fn the_wait_follows_a_handoff_only_inside_the_games_container() {
        let first = dead_pid();
        let handed = dead_pid();
        let elsewhere = ProcessEntry {
            container: Some(1),
            ..entry(handed + 1, 6_000)
        };
        let (session, _settled) = session(
            first,
            false,
            vec![
                vec![(GAME, entry(first, 5_000))],
                vec![(GAME, elsewhere), (GAME, entry(handed, 6_000))],
            ],
        );

        session.wait().await.expect("the wait ends");

        assert_eq!(session.game_pid(), handed);
    }

    /// The limit, pinned: a game that replaces itself after its first moments were judged steady is
    /// followed by supervision, which keeps tracking it to its exit, and by nothing else. The settle
    /// said steady and stays said; whatever was aimed at the first copy is not re-aimed.
    #[tokio::test(start_paused = true)]
    async fn a_restart_after_the_settle_is_followed_by_supervision_only() {
        let first = dead_pid();
        let later = dead_pid();
        let (session, settled) = session(
            first,
            true,
            vec![
                vec![(GAME, entry(first, 5_000))],
                vec![(LOADER, entry(90, 4_900)), (GAME, entry(first, 5_000))],
                // The loader hands off while the game is up: steady.
                vec![(GAME, entry(first, 5_000))],
                // Then the game replaces itself.
                vec![(GAME, entry(later, 7_000))],
                vec![],
            ],
        );

        let start = session.settle(&CancellationToken::new()).await;
        assert_eq!(start.ok(), Some(GameStart::Steady));
        assert_eq!(*settled.borrow(), Some(false));

        session.wait().await.expect("the wait ends");
        assert_eq!(session.game_pid(), later);
    }

    /// A tracker asked again after the game replaced itself answers with the copy now running in the
    /// same session, passing over one in another container, and moves the session with it.
    #[test]
    fn a_tracker_refreshed_after_a_restart_answers_with_the_new_copy() {
        let (session, _settled) = session(
            100,
            false,
            vec![
                vec![(GAME, entry(100, 5_000))],
                vec![
                    (
                        GAME,
                        ProcessEntry {
                            container: Some(1),
                            ..entry(170, 5_100)
                        },
                    ),
                    (GAME, entry(180, 5_150)),
                ],
            ],
        );
        let tracker = session.tracker();
        assert_eq!(tracker.refresh(), Some(180));
        assert_eq!(session.game_pid(), 180);
        assert_eq!(tracker.started(), Some(5_150));
    }
}
