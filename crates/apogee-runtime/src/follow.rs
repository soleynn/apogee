//! Following the game across a restart it performs itself.
//!
//! The client can end the copy a launch started and bring up a fresh one within a second or two. The
//! fresh copy carries the same name, so the only thing that says it is *this* launch's game rather
//! than another one is where it runs: the prefix it declares and the container it is in. Both are
//! compared, never the name alone. Two copies with the same prefix and the same mount namespace are
//! necessarily clients of the same wine server, because the server's socket lives under the
//! container's private `/tmp` and is keyed on the prefix; so matching both is matching the wine
//! session, and a game running from another profile's prefix, or a stale container left on this one,
//! is never taken for the game.
//!
//! The process table is a seam ([`ProcessTable`]) so the decision is tested over scripted tables
//! rather than over a running game.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::error::RuntimeError;
use crate::supervise::{comm_target, find_env, wineprefix_matches};

/// How long the resolved process must stay up before it is taken as the game for good, when a loader
/// started it and has not yet handed off. The loader leaving while the game is up settles it sooner;
/// this is the bound for a loader that is slow to.
pub(crate) const STEADY: Duration = Duration::from_secs(8);
/// The same for a launch with no loader, where nothing but time can settle it. The restart seen live
/// came 1.5 seconds after the first copy started; anything that holds companions back on a launch
/// where nothing is wrong has to stay close to that.
pub(crate) const STEADY_ALONE: Duration = Duration::from_secs(3);
/// How long after the resolved process exits a replacement is waited for. The one observed came up
/// within the same second; this is the bound past which an absence is an exit.
pub(crate) const REPLACEMENT_WAIT: Duration = Duration::from_secs(5);
/// How long two candidates are given to narrow to one before the newer is taken. A runner's loader
/// that wears the game's name hands off in milliseconds.
pub(crate) const NARROW: Duration = Duration::from_secs(1);
/// How long to wait between table reads.
const POLL: Duration = Duration::from_millis(150);

/// One live process, as much of it as following the game needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessEntry {
    /// Its pid.
    pub(crate) pid: i32,
    /// When it started, in clock ticks since boot. With the pid, an identity no reuse can fake.
    pub(crate) started: u64,
    /// The `WINEPREFIX` it declares for itself, as written.
    pub(crate) wineprefix: Option<PathBuf>,
    /// Its mount namespace, which is the container it runs in. `None` when it could not be read.
    pub(crate) container: Option<u64>,
}

/// Where the processes come from.
pub(crate) trait ProcessTable: Send + Sync {
    /// The live (not zombie) processes whose kernel-visible name is `comm`.
    ///
    /// # Errors
    /// The I/O error of reading the table itself. A process that races away mid-read is skipped.
    fn named(&self, comm: &str) -> std::io::Result<Vec<ProcessEntry>>;
}

/// The process table the kernel publishes under `/proc`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProcTable;

impl ProcessTable for ProcTable {
    fn named(&self, comm: &str) -> std::io::Result<Vec<ProcessEntry>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/proc")? {
            let Some(pid) = entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
            else {
                continue;
            };
            let Ok(name) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
                continue;
            };
            if name.trim_end_matches('\n') != comm {
                continue;
            }
            let Some((state, started)) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .as_deref()
                .and_then(parse_stat)
            else {
                continue;
            };
            // A zombie has ended; it only waits for its parent to collect it.
            if state == "Z" {
                continue;
            }
            let wineprefix = std::fs::read(format!("/proc/{pid}/environ"))
                .ok()
                .and_then(|environ| find_env(&environ, b"WINEPREFIX"));
            found.push(ProcessEntry {
                pid,
                started,
                wineprefix,
                container: mount_namespace(pid),
            });
        }
        Ok(found)
    }
}

/// A process's state letter and start time, from the text of its `/proc/<pid>/stat`, whose command
/// name may itself hold spaces and parentheses.
pub(crate) fn parse_stat(text: &str) -> Option<(String, u64)> {
    let fields: Vec<&str> = text
        .get(text.rfind(')')? + 1..)?
        .split_whitespace()
        .collect();
    Some(((*fields.first()?).to_owned(), fields.get(19)?.parse().ok()?))
}

/// The inode of a process's mount namespace, from the `mnt:[<inode>]` its namespace link reads as.
fn mount_namespace(pid: i32) -> Option<u64> {
    let link = std::fs::read_link(format!("/proc/{pid}/ns/mnt")).ok()?;
    parse_namespace(&link.to_string_lossy())
}

fn parse_namespace(link: &str) -> Option<u64> {
    link.strip_prefix("mnt:[")?.strip_suffix(']')?.parse().ok()
}

/// The game a launch is tracking: which process, since when, and in which container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tracked {
    pub(crate) pid: i32,
    pub(crate) started: u64,
    pub(crate) container: u64,
}

impl Tracked {
    /// Whether `entry` is this process, rather than another one that reused its pid.
    fn is(&self, entry: &ProcessEntry) -> bool {
        entry.pid == self.pid && entry.started == self.started
    }

    /// Whether `entry` runs in this one's wine session: the same prefix and the same container.
    pub(crate) fn shares_session(&self, entry: &ProcessEntry, prefix: &Path) -> bool {
        entry.container == Some(self.container)
            && entry
                .wineprefix
                .as_deref()
                .is_some_and(|declared| wineprefix_matches(declared, prefix))
    }

    /// Whether `entry` could have come after this one in its session: another process, started no
    /// earlier, in the same prefix and container. Anything older was there before this game and is
    /// not what it handed off to.
    pub(crate) fn could_succeed(&self, entry: &ProcessEntry, prefix: &Path) -> bool {
        entry.pid != self.pid && entry.started >= self.started && self.shares_session(entry, prefix)
    }
}

/// What a settle came to: the game as it was, a replacement, or nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Settled {
    Steady,
    Restarted(ProcessEntry),
    Exited,
}

/// The decision, fed one reading of the table at a time.
///
/// Pure so the orderings that matter can be stated as tests: the replacement arriving before or after
/// the loader gives up on the first copy, two candidates, and none.
#[derive(Debug)]
pub(crate) struct Settle {
    original: Tracked,
    prefix: PathBuf,
    /// How long the original must stay up to be taken as the game, short of its loader settling it.
    steady_after: Duration,
    /// Whether the loader that started the game has been seen running in its session. Its going is
    /// only news once it has been seen: a loader whose name the table never shows is not one that
    /// exited.
    loader_seen: bool,
    /// When the original was first seen gone.
    gone_since: Option<Duration>,
}

impl Settle {
    /// `loader` says whether a loader started the game, which decides how long the original must
    /// stay up: [`STEADY`] when the loader leaving can settle it sooner, [`STEADY_ALONE`] otherwise.
    pub(crate) fn new(original: Tracked, prefix: &Path, loader: bool) -> Self {
        Self {
            original,
            prefix: prefix.to_path_buf(),
            steady_after: if loader { STEADY } else { STEADY_ALONE },
            loader_seen: false,
            gone_since: None,
        }
    }

    /// Take one reading, `at` into the settle: the live processes wearing the game's name, and whether
    /// the loader is running in the game's session (`None` for a launch with no loader).
    ///
    /// The loader must be read *before* the game. A loader that gives up on the game does so after
    /// it saw the game exit, so reading it first means a loader found gone with the game found alive
    /// is one that handed off while the game was up, which is the loader's own word that the game
    /// came up. Its going never ends the wait for a replacement: the copy that replaces the game is
    /// started by the game, not by the loader, and arrives on its own schedule.
    pub(crate) fn observe(
        &mut self,
        at: Duration,
        games: &[ProcessEntry],
        loader_running: Option<bool>,
    ) -> Option<Settled> {
        let loader_left = match loader_running {
            Some(true) => {
                self.loader_seen = true;
                false
            }
            Some(false) => self.loader_seen,
            None => false,
        };
        if games.iter().any(|entry| self.original.is(entry)) {
            // A loader never seen by the time a launch without one would settle had left before the
            // first reading, with the game up: that is a handoff too.
            let unseen_loader = !self.loader_seen && at >= STEADY_ALONE;
            return (loader_left || unseen_loader || at >= self.steady_after)
                .then_some(Settled::Steady);
        }
        let gone_since = *self.gone_since.get_or_insert(at);
        let mut candidates: Vec<&ProcessEntry> = games
            .iter()
            .filter(|entry| self.original.could_succeed(entry, &self.prefix))
            .collect();
        match candidates.len() {
            0 => (at.saturating_sub(gone_since) >= REPLACEMENT_WAIT).then_some(Settled::Exited),
            1 => candidates.pop().cloned().map(Settled::Restarted),
            // Two copies in the session: wait for a loader's handoff to settle it, then take the one
            // that started last, which is the most recent restart.
            _ if at.saturating_sub(gone_since) < NARROW => None,
            _ => candidates
                .into_iter()
                .max_by_key(|entry| (entry.started, entry.pid))
                .cloned()
                .map(Settled::Restarted),
        }
    }
}

/// Read `table` until [`Settle`] decides.
///
/// # Errors
/// [`RuntimeError::Io`] if the table cannot be read and [`RuntimeError::GameWaitCancelled`] if
/// `cancel` fires first.
pub(crate) async fn settle(
    table: &dyn ProcessTable,
    game: &str,
    loader: Option<&str>,
    prefix: &Path,
    original: Tracked,
    cancel: &CancellationToken,
) -> Result<Settled, RuntimeError> {
    let game_comm = comm_target(game);
    let loader_comm = loader.map(comm_target);
    let io = |source| RuntimeError::Io {
        path: PathBuf::from("/proc"),
        source,
    };
    let start = tokio::time::Instant::now();
    let mut decision = Settle::new(original.clone(), prefix, loader.is_some());
    loop {
        let loader_running = match &loader_comm {
            Some(comm) => Some(
                table
                    .named(comm)
                    .map_err(io)?
                    .iter()
                    .any(|entry| original.shares_session(entry, prefix)),
            ),
            None => None,
        };
        let games = table.named(&game_comm).map_err(io)?;
        if let Some(settled) = decision.observe(start.elapsed(), &games, loader_running) {
            return Ok(settled);
        }
        tokio::select! {
            () = tokio::time::sleep(POLL) => {}
            () = cancel.cancelled() => {
                return Err(RuntimeError::GameWaitCancelled {
                    program: game.to_owned(),
                    waited: start.elapsed(),
                });
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;

    const PREFIX: &str = "/nonexistent/prefixes/play";
    const CONTAINER: u64 = 4_026_532_900;

    pub(crate) fn entry(pid: i32, started: u64) -> ProcessEntry {
        ProcessEntry {
            pid,
            started,
            // Proton's relocation, which is what a game under umu declares.
            wineprefix: Some(PathBuf::from(format!("{PREFIX}/pfx"))),
            container: Some(CONTAINER),
        }
    }

    fn original() -> Tracked {
        Tracked {
            pid: 100,
            started: 5_000,
            container: CONTAINER,
        }
    }

    fn settle() -> Settle {
        Settle::new(original(), Path::new(PREFIX), true)
    }

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    /// The order seen live: the injector is still waiting on the first copy when the game replaces
    /// itself, and gives up on it only afterwards.
    #[test]
    fn a_restart_seen_before_the_loader_gives_up_is_followed() {
        let mut s = settle();
        assert_eq!(s.observe(secs(0.0), &[entry(100, 5_000)], Some(true)), None);
        assert_eq!(
            s.observe(secs(1.5), &[entry(180, 5_150)], Some(true)),
            Some(Settled::Restarted(entry(180, 5_150)))
        );
    }

    /// The other order: the loader has already reported the game gone when the replacement shows up.
    /// Its report is about the copy it started, so it must neither end the wait nor read as the game
    /// coming up.
    #[test]
    fn a_restart_seen_after_the_loader_gives_up_is_still_followed() {
        let mut s = settle();
        assert_eq!(s.observe(secs(0.0), &[entry(100, 5_000)], Some(true)), None);
        assert_eq!(s.observe(secs(1.5), &[], Some(false)), None);
        assert_eq!(s.observe(secs(3.0), &[], Some(false)), None);
        assert_eq!(
            s.observe(secs(3.2), &[entry(180, 5_300)], Some(false)),
            Some(Settled::Restarted(entry(180, 5_300)))
        );
    }

    /// A loader that leaves while the game it started is still up handed off, which settles it early.
    /// One the table never showed has not left anything: a name that does not match is not an exit.
    #[test]
    fn only_a_loader_that_was_seen_settles_the_game_by_leaving() {
        let mut seen = settle();
        assert_eq!(
            seen.observe(secs(0.0), &[entry(100, 5_000)], Some(true)),
            None
        );
        assert_eq!(
            seen.observe(secs(2.0), &[entry(100, 5_000)], Some(false)),
            Some(Settled::Steady)
        );

        let mut never_seen = settle();
        let up = [entry(100, 5_000)];
        assert_eq!(never_seen.observe(secs(0.0), &up, Some(false)), None);
        assert_eq!(never_seen.observe(secs(2.9), &up, Some(false)), None);
        assert_eq!(
            never_seen.observe(STEADY_ALONE, &up, Some(false)),
            Some(Settled::Steady)
        );

        // Seen and still there: the longer bound holds, since the loader may yet give up on it.
        let mut waiting = settle();
        assert_eq!(waiting.observe(secs(0.0), &up, Some(true)), None);
        assert_eq!(waiting.observe(secs(7.9), &up, Some(true)), None);
        assert_eq!(
            waiting.observe(STEADY, &up, Some(true)),
            Some(Settled::Steady)
        );
    }

    /// Two copies in the session after the first went: neither is guessed at while they may still
    /// narrow, and if they do not, the one that started last is the game.
    #[test]
    fn two_candidates_wait_to_narrow_and_then_the_newer_is_taken() {
        let both = [entry(180, 5_150), entry(190, 5_160)];
        let mut s = settle();
        assert_eq!(s.observe(secs(1.5), &both, None), None);
        assert_eq!(s.observe(secs(2.0), &both, None), None);
        assert_eq!(
            s.observe(secs(2.5), &both, None),
            Some(Settled::Restarted(entry(190, 5_160)))
        );

        let mut narrowing = settle();
        assert_eq!(narrowing.observe(secs(1.5), &both, None), None);
        assert_eq!(
            narrowing.observe(secs(1.8), &[entry(180, 5_150)], None),
            Some(Settled::Restarted(entry(180, 5_150)))
        );
    }

    /// Nothing replaced the game: an exit, reported once the wait is out and not before, so a slow
    /// restart is not cut off and a real exit is not held open.
    #[test]
    fn a_replacement_that_never_comes_is_an_exit_once_the_wait_is_out() {
        let mut s = settle();
        assert_eq!(s.observe(secs(1.0), &[], Some(false)), None);
        assert_eq!(
            s.observe(secs(1.0) + REPLACEMENT_WAIT - secs(0.1), &[], None),
            None
        );
        assert_eq!(
            s.observe(secs(1.0) + REPLACEMENT_WAIT, &[], None),
            Some(Settled::Exited)
        );
    }

    /// The copies that wear the game's name and are not this session's: another profile's prefix, the
    /// same prefix in another container, a process older than the game, and a process that reused the
    /// game's pid. None is followed, so the game that went is an exit.
    #[test]
    fn a_copy_outside_the_session_is_never_followed() {
        let other_prefix = ProcessEntry {
            wineprefix: Some(PathBuf::from("/nonexistent/prefixes/other/pfx")),
            ..entry(200, 5_200)
        };
        let other_container = ProcessEntry {
            container: Some(CONTAINER + 1),
            ..entry(201, 5_200)
        };
        let unreadable_container = ProcessEntry {
            container: None,
            ..entry(202, 5_200)
        };
        let no_prefix = ProcessEntry {
            wineprefix: None,
            ..entry(203, 5_200)
        };
        let older = entry(204, 4_000);
        let reused_pid = entry(100, 5_900);
        let foreign = [
            other_prefix,
            other_container,
            unreadable_container,
            no_prefix,
            older,
            reused_pid,
        ];

        let mut s = settle();
        assert_eq!(s.observe(secs(1.0), &foreign, None), None);
        assert_eq!(
            s.observe(secs(1.0) + REPLACEMENT_WAIT, &foreign, None),
            Some(Settled::Exited)
        );

        // And with the real replacement among them, it is the one taken.
        let mut mixed = settle();
        let mut with_real = foreign.to_vec();
        with_real.push(entry(250, 5_400));
        assert_eq!(
            mixed.observe(secs(1.0), &with_real, None),
            Some(Settled::Restarted(entry(250, 5_400)))
        );
    }

    /// A launch with no loader has nothing but time to settle it, and is held back only briefly: a
    /// game that stays up past the short grace is the game, and one that goes inside it is followed.
    #[test]
    fn a_launch_with_no_loader_settles_after_the_short_grace() {
        let mut up = Settle::new(original(), Path::new(PREFIX), false);
        assert_eq!(up.observe(secs(0.0), &[entry(100, 5_000)], None), None);
        assert_eq!(
            up.observe(STEADY_ALONE, &[entry(100, 5_000)], None),
            Some(Settled::Steady)
        );

        let mut restarting = Settle::new(original(), Path::new(PREFIX), false);
        assert_eq!(
            restarting.observe(secs(0.0), &[entry(100, 5_000)], None),
            None
        );
        assert_eq!(
            restarting.observe(secs(1.5), &[entry(180, 5_150)], None),
            Some(Settled::Restarted(entry(180, 5_150)))
        );
    }

    /// The command name sits in parentheses and may hold both spaces and parentheses itself, so the
    /// fields are counted from the last closing one: the state, then the start time as the 20th
    /// field after it.
    #[test]
    fn a_stat_line_is_read_past_a_command_name_with_spaces_and_parentheses() {
        let line = "4242 (ffxiv (dx11) .exe) S 1 4242 4242 0 -1 4194560 2 0 0 0 1 2 0 0 20 0 1 0 \
                    987654 1000 10 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";
        assert_eq!(parse_stat(line), Some(("S".to_owned(), 987_654)));
        assert_eq!(parse_stat("4242 (zombie) Z"), None);
        assert_eq!(parse_stat("no parentheses at all"), None);
    }

    /// The table against the kernel's own: a child of this test is found under its name, with a
    /// start time and the container this test runs in.
    #[test]
    fn the_kernel_table_finds_a_live_process_with_its_start_and_container() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id().cast_signed();
        let own = mount_namespace(std::process::id().cast_signed());
        let found = (0..200).find_map(|_| {
            let hit = ProcTable
                .named("sleep")
                .ok()?
                .into_iter()
                .find(|entry| entry.pid == pid);
            if hit.is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            hit
        });
        let _ = child.kill();
        let _ = child.wait();
        let found = found.expect("the child was not in the table");
        assert!(found.started > 0, "{found:?}");
        assert_eq!(found.container, own);
        assert!(own.is_some());
    }

    #[test]
    fn a_mount_namespace_link_reads_as_its_inode() {
        assert_eq!(parse_namespace("mnt:[4026531841]"), Some(4_026_531_841));
        assert_eq!(parse_namespace("net:[4026531841]"), None);
        assert_eq!(parse_namespace("mnt:[]"), None);
    }

    type Reading = Vec<(String, ProcessEntry)>;

    /// A table that answers from a script of readings, holding the last one once the script runs out.
    ///
    /// A poll asks for the loader (if any) and then for the game, so asking for the game is what
    /// moves the script on, and anything asked before it sees the reading the game is about to.
    pub(crate) struct Scripted {
        state: Mutex<(VecDeque<Reading>, Reading)>,
        game: String,
    }

    impl Scripted {
        pub(crate) fn new(game: &str, readings: Vec<Vec<(&str, ProcessEntry)>>) -> Self {
            let readings = readings
                .into_iter()
                .map(|r| r.into_iter().map(|(c, e)| (c.to_owned(), e)).collect())
                .collect();
            Self {
                state: Mutex::new((readings, Vec::new())),
                game: comm_target(game),
            }
        }
    }

    impl ProcessTable for Scripted {
        fn named(&self, comm: &str) -> std::io::Result<Vec<ProcessEntry>> {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (pending, last) = &mut *state;
            let reading = if comm == self.game {
                if let Some(next) = pending.pop_front() {
                    *last = next;
                }
                last.clone()
            } else {
                pending.front().unwrap_or(last).clone()
            };
            Ok(reading
                .into_iter()
                .filter(|(name, _)| name == comm)
                .map(|(_, entry)| entry)
                .collect())
        }
    }
}
