//! Running the user's own tools alongside the game.
//!
//! One pass over the configured list starts everything that runs with the game and hands back an
//! [`AddonSession`] that owns them. The launch is never blocked by a helper: an entry that cannot be
//! run is recorded against its own index and reported, and the game still starts.
//!
//! # Examples
//!
//! ```
//! # use apogee_addons::{AddonEvents, ExternalAddon, GameContext};
//! # use apogee_runtime::Runtime;
//! # use tokio_util::sync::CancellationToken;
//! # async fn demo(
//! #     runtime: &Runtime,
//! #     tools: &[ExternalAddon],
//! #     cancel: &CancellationToken,
//! # ) -> apogee_addons::Result<()> {
//! let events = AddonEvents::none();
//! let game = GameContext::new(4321)?;
//! let session = apogee_addons::external::start(runtime, tools, &game, &events).await;
//!
//! // ... the game runs ...
//!
//! let report = session.game_closed(cancel, &events).await;
//!
//! // What each entry came to, one line per tool, already narrated onto `events`.
//! let lines: Vec<String> = report
//!     .outcomes
//!     .iter()
//!     .map(|entry| format!("{}: {}", entry.program.display(), entry.outcome))
//!     .collect();
//! # Ok(())
//! # }
//! ```

mod addon;
mod event;
mod identity;
mod session;

use std::path::PathBuf;
use std::time::Duration;

use apogee_runtime::{CompanionSpec, Prefix, Runtime};

pub use addon::{ExternalAddon, ExternalAddonProblem, RunIn, Trigger};
pub use event::{AddonEvent, AddonEvents};
// Not public: every function that produces one is crate-private, so a caller outside could name the
// type and never obtain one.
pub(crate) use identity::Running;
pub use session::{AddonOutcome, AddonReport, AddonSession, Outcome};

use crate::{AddonError, Result};
use session::Held;

/// How long an after-game tool runs before the wait is reported as still going.
const STILL_WAITING_AFTER: Duration = Duration::from_secs(30);

/// The running game, as plain values: its process id, and the prefix it was launched into.
///
/// Not the runtime's own session type, whose constructor is private to that crate: a lifecycle test
/// living outside it could then build no game at all to start companions against.
///
/// # Examples
///
/// ```
/// # fn main() -> apogee_addons::Result<()> {
/// use apogee_addons::GameContext;
///
/// let game = GameContext::new(4321)?;
/// assert_eq!(game.game_pid(), 4321);
/// assert!(game.prefix().is_none());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct GameContext {
    pid: i32,
    prefix: Option<Prefix>,
    launch_env: std::collections::BTreeMap<String, String>,
    join_container: bool,
    /// Where the game is now, for a context that outlives the moment its pid was read.
    tracker: Option<apogee_runtime::GameTracker>,
}

impl GameContext {
    /// A launch with no prefix. A prefix tool against this context fails that entry.
    ///
    /// # Errors
    ///
    /// Returns [`AddonError::InvalidAddon`] if `game_pid` is not positive. The pid is handed to the
    /// child so a wrapper can signal it, and zero means "my whole process group" while minus one
    /// means "everything this user owns".
    ///
    /// # Examples
    ///
    /// ```
    /// use apogee_addons::{AddonError, GameContext};
    ///
    /// assert!(matches!(
    ///     GameContext::new(0),
    ///     Err(AddonError::InvalidAddon { .. })
    /// ));
    /// ```
    pub fn new(game_pid: i32) -> Result<Self> {
        if game_pid <= 0 {
            return Err(AddonError::InvalidAddon {
                program: PathBuf::new(),
                index: 0,
                reason: "the game process id must be positive",
            });
        }
        Ok(Self {
            pid: game_pid,
            prefix: None,
            launch_env: std::collections::BTreeMap::new(),
            join_container: false,
            tracker: None,
        })
    }

    /// A launch into `prefix`, which is what a prefix tool is run through.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use apogee_addons::GameContext;
    /// # use apogee_runtime::Prefix;
    /// # fn demo(prefix: &Prefix) -> apogee_addons::Result<()> {
    /// let game = GameContext::in_prefix(4321, prefix)?;
    /// assert!(game.prefix().is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn in_prefix(game_pid: i32, prefix: &Prefix) -> Result<Self> {
        Ok(Self {
            prefix: Some(prefix.clone()),
            ..Self::new(game_pid)?
        })
    }

    /// The process id of the game when the companions started.
    ///
    /// A hint for reporting, not a handle to attach to: a runner renames a short-lived loader to the
    /// executable's own name and hands off, so this can be the pre-handoff loader, correct when it
    /// was read and expected to die.
    #[must_use]
    pub const fn game_pid(&self) -> i32 {
        self.pid
    }

    /// The prefix, if the launch has one.
    #[must_use]
    pub const fn prefix(&self) -> Option<&Prefix> {
        self.prefix.as_ref()
    }

    /// The same launch, with variables from the game's own environment that a companion started
    /// inside its prefix must share with it.
    ///
    /// What belongs here is what makes a companion a client of the game's wine session rather than
    /// the start of a second one: the synchronization settings the game was launched with
    /// (`WINEFSYNC`, `WINEESYNC`), since a client whose settings differ from the server's is a known
    /// way to hang both, and under Proton `UMU_CONTAINER_NSENTER`, which joins the game's container.
    /// Never the launch plan's whole environment. A host companion is not given these.
    ///
    /// A `WINEDLLOVERRIDES` here is the game's, and a companion's own override list is appended to it
    /// rather than replacing it; a companion override naming one of these libraries is refused, and
    /// so is every companion override when this value is not one wine's override grammar reads.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> apogee_addons::Result<()> {
    /// use apogee_addons::GameContext;
    /// use std::collections::BTreeMap;
    ///
    /// let sync = BTreeMap::from([("WINEFSYNC".to_owned(), "1".to_owned())]);
    /// let game = GameContext::new(4321)?.with_launch_env(sync);
    /// assert_eq!(game.launch_env().get("WINEFSYNC").map(String::as_str), Some("1"));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_launch_env(mut self, env: std::collections::BTreeMap<String, String>) -> Self {
        self.launch_env = env;
        self
    }

    /// The game environment shared with companions in its prefix.
    #[must_use]
    pub const fn launch_env(&self) -> &std::collections::BTreeMap<String, String> {
        &self.launch_env
    }

    /// The same launch, with companions inside the prefix started in the container the game process
    /// runs in, entered through that process, rather than through the runner's launcher.
    ///
    /// For a game whose container no longer takes programs in through the runner: under umu, one
    /// whose first program was a loader that has since left, or a game that replaced itself. Started
    /// through the runner there, a companion would land in a second container with a wine server of
    /// its own, out of the game's reach. The pid is the game's, so this belongs on a context built
    /// for the process the game is now.
    ///
    /// # Examples
    ///
    /// ```
    /// # use apogee_addons::GameContext;
    /// # use apogee_runtime::Prefix;
    /// # fn demo(prefix: &Prefix) -> apogee_addons::Result<()> {
    /// let game = GameContext::in_prefix(4321, prefix)?.joining_container();
    /// assert!(game.joins_container());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn joining_container(mut self) -> Self {
        self.join_container = true;
        self
    }

    /// Whether companions inside the prefix enter the game's container through its process.
    #[must_use]
    pub const fn joins_container(&self) -> bool {
        self.join_container
    }

    /// The same launch, asking `tracker` where the game is each time a companion is placed into its
    /// container, rather than reusing the pid read when the context was built.
    ///
    /// The pid companions are told about stays the one given at construction; this decides only which
    /// process's container is entered, and checks that process is still the one that was meant.
    #[must_use]
    pub fn with_tracker(mut self, tracker: apogee_runtime::GameTracker) -> Self {
        self.tracker = Some(tracker);
        self
    }

    /// `spec` as a companion of this game: entering its container when [`Self::joins_container`],
    /// and unchanged otherwise.
    pub(crate) fn place(&self, spec: CompanionSpec) -> CompanionSpec {
        if self.join_container && spec.prefix().is_some() {
            match &self.tracker {
                Some(tracker) => {
                    let pid = tracker.refresh().unwrap_or_else(|| tracker.pid());
                    spec.joining(pid, tracker.started())
                }
                None => spec.joining(self.pid, None),
            }
        } else {
            spec
        }
    }

    /// The libraries the game's shared environment overrides, which a companion may not override.
    ///
    /// A value that does not parse is reported as unreadable rather than as no overrides, so a
    /// companion's own list is refused instead of being checked against nothing.
    fn game_overrides(&self) -> crate::env_rules::GameOverrides {
        crate::env_rules::GameOverrides::of(
            self.launch_env.get("WINEDLLOVERRIDES").map(String::as_str),
        )
    }
}

/// Start every companion that runs with the game.
///
/// Entries are considered in order. Each one that fails is recorded against its own index and the
/// rest continue, so one bad entry costs the user that tool rather than the launch. An entry that
/// runs after the game is validated here too, then kept for the returned [`AddonSession`].
///
/// # Examples
///
/// ```
/// # use apogee_addons::{AddonEvents, AddonSession, ExternalAddon, GameContext};
/// # use apogee_runtime::Runtime;
/// # async fn demo(
/// #     runtime: &Runtime,
/// #     tools: &[ExternalAddon],
/// #     game: &GameContext,
/// #     events: &AddonEvents,
/// # ) -> AddonSession {
/// let session = apogee_addons::external::start(runtime, tools, game, events).await;
///
/// // The launch carries on regardless; the report says what each entry came to.
/// let started = session.report().outcomes.len();
/// session
/// # }
/// ```
pub async fn start(
    runtime: &Runtime,
    addons: &[ExternalAddon],
    game: &GameContext,
    events: &AddonEvents,
) -> AddonSession {
    let mut held = Vec::new();
    let mut on_close = Vec::new();
    let mut report = AddonReport::default();

    for (index, addon) in addons.iter().enumerate() {
        let program = addon.program().to_path_buf();
        if !addon.enabled() {
            report.outcomes.push(AddonOutcome {
                index,
                program,
                outcome: Outcome::Disabled,
            });
            continue;
        }
        if let Err(err) =
            addon.validate_against(index, game.prefix().is_some(), &game.game_overrides())
        {
            report.outcomes.push(AddonOutcome {
                index,
                program: program.clone(),
                outcome: fail(&err, &program, events),
            });
            continue;
        }
        if addon.trigger() == Trigger::OnClose {
            // Nothing to do until the game exits, but the entry is validated now so a broken one is
            // reported while the user is still looking at the launch.
            on_close.push((index, addon.clone()));
            continue;
        }

        if let Some(running) = already_running(addon, game).await {
            // Something at a curated program's path that this launcher did not start is not the
            // pinned program as far as anything here can tell: identity is the path in a process's
            // arguments, which anything can carry.
            events.emit(addon.curated_program().map_or_else(
                || AddonEvent::AlreadyRunning {
                    program: program.clone(),
                    pid: running.pid,
                },
                |what| AddonEvent::RunningUnverified {
                    what: what.to_owned(),
                    program: program.clone(),
                    pid: running.pid,
                },
            ));
            report.outcomes.push(AddonOutcome {
                index,
                program,
                outcome: Outcome::AlreadyRunning { pid: running.pid },
            });
            continue;
        }

        match spawn(runtime, addon, game) {
            Ok(companion) => {
                let pid = companion.pid();
                events.emit(AddonEvent::Started {
                    program: program.clone(),
                    pid,
                });
                report.outcomes.push(AddonOutcome {
                    index,
                    program: program.clone(),
                    outcome: Outcome::Started { pid },
                });
                held.push(Held::new(index, program, companion, addon.trigger()));
            }
            Err(err) => {
                report.outcomes.push(AddonOutcome {
                    index,
                    program: program.clone(),
                    outcome: fail(&err, &program, events),
                });
            }
        }
    }

    AddonSession::new(
        runtime.clone(),
        game.prefix().map(|p| p.path().to_path_buf()),
        held,
        on_close,
        report,
    )
}

/// Report a failure and turn it into an outcome, so the two never disagree.
fn fail(err: &AddonError, program: &std::path::Path, events: &AddonEvents) -> Outcome {
    // Both reported and returned rather than swallowed: the launcher this takes its cues from drops
    // the failure and then logs that it launched, which is how a missing interpreter comes to look
    // exactly like a working tool.
    let reason = err.chain();
    events.emit(AddonEvent::Failed {
        program: program.to_path_buf(),
        reason: reason.clone(),
    });
    Outcome::Failed { reason }
}

/// Whether this tool is already running, by whichever relation fits where it runs.
async fn already_running(addon: &ExternalAddon, game: &GameContext) -> Option<Running> {
    match (addon.run_in(), game.prefix()) {
        (RunIn::Host, _) => identity::find_host(addon.program()),
        (RunIn::Prefix, Some(prefix)) => {
            let name = addon.program().file_name()?.to_str()?;
            // A candidate set keyed on a truncated name, narrowed by the full path below.
            let candidates = apogee_runtime::prefix_processes(prefix, name).await.ok()?;
            identity::find_in_prefix(&candidates, addon.program(), prefix, game.game_pid())
        }
        (RunIn::Prefix, None) => None,
    }
}

/// Build and spawn one companion.
fn spawn(
    runtime: &Runtime,
    addon: &ExternalAddon,
    game: &GameContext,
) -> Result<apogee_runtime::Companion> {
    let args = addon.args().to_vec();
    let mut spec = match (addon.run_in(), game.prefix()) {
        (RunIn::Host, _) => CompanionSpec::host(addon.program(), args),
        (RunIn::Prefix, Some(prefix)) => CompanionSpec::in_prefix(addon.program(), args, prefix),
        (RunIn::Prefix, None) => {
            return Err(AddonError::PrefixRequired {
                program: addon.program().to_path_buf(),
            });
        }
    };
    spec = game.place(spec).env(child_env(addon, game));
    // A tool that keeps its configuration beside its own binary needs to be started from there.
    if let Some(dir) = addon.program().parent() {
        spec = spec.working_dir(dir);
    }
    runtime
        .spawn_companion(&spec)
        .map_err(|source| AddonError::ExternalSpawn {
            program: addon.program().to_path_buf(),
            source: Box::new(source),
        })
}

/// What a companion is told about the launch: the game's process id, and the prefix if there is one.
///
/// Deliberately small and named, so a tool can find the game without the launcher inventing a
/// substitution language in the argument vector. A companion inside the prefix also gets the game's
/// shared environment and then its own allowlisted variables, its override list appended to the
/// game's; the launcher's own two variables are set last so nothing can rename the game.
fn child_env(
    addon: &ExternalAddon,
    game: &GameContext,
) -> std::collections::BTreeMap<String, String> {
    let mut env = std::collections::BTreeMap::new();
    if addon.run_in() == RunIn::Prefix && game.prefix().is_some() {
        env.extend(game.launch_env().clone());
    }
    for (key, value) in addon.env() {
        let value = if key == "WINEDLLOVERRIDES" {
            crate::env_rules::merge_overrides(env.get(key).map(String::as_str), value)
        } else {
            value.clone()
        };
        env.insert(key.clone(), value);
    }
    env.insert("APOGEE_GAME_PID".to_owned(), game.game_pid().to_string());
    if let Some(prefix) = game.prefix() {
        env.insert(
            "APOGEE_GAME_PREFIX".to_owned(),
            prefix.path().to_string_lossy().into_owned(),
        );
    }
    env
}

/// Run one after-game tool to completion, reporting once the wait is long enough that a launcher
/// still sitting there would otherwise look stuck.
///
/// `cancel` is the only thing that bounds this: the tool is somebody else's program and may never
/// exit. A cancelled wait stops the tool rather than walking away from it, because the launcher is
/// what started it and nothing else is left that knows it is there.
pub(crate) async fn run_to_completion(
    runtime: &Runtime,
    game_prefix: Option<&std::path::Path>,
    addon: &ExternalAddon,
    cancel: &tokio_util::sync::CancellationToken,
    events: &AddonEvents,
) -> Outcome {
    let program = addon.program().to_path_buf();
    let args = addon.args().to_vec();
    let mut spec = CompanionSpec::host(&program, args);
    // The prefix travels but the game's process id does not: it has already exited, so handing it
    // over would name a process that is gone or, worse, one that has reused the number.
    let mut env = std::collections::BTreeMap::new();
    if let Some(prefix) = game_prefix {
        env.insert(
            "APOGEE_GAME_PREFIX".to_owned(),
            prefix.to_string_lossy().into_owned(),
        );
    }
    spec = spec.env(env);
    if let Some(dir) = program.parent() {
        spec = spec.working_dir(dir);
    }
    // An after-game tool runs on the host: the prefix it would have used is being torn down.
    let mut companion = match runtime.spawn_companion(&spec) {
        Ok(companion) => companion,
        Err(source) => {
            let err = AddonError::ExternalSpawn {
                program: program.clone(),
                source: Box::new(source),
            };
            return fail(&err, &program, events);
        }
    };

    // Scoped so the wait's borrow of the companion ends before the tool is stopped below.
    let waited = {
        let wait = companion.wait_group();
        tokio::pin!(wait);
        let mut elapsed = 0_u64;
        loop {
            tokio::select! {
                result = &mut wait => break Some(result),
                () = cancel.cancelled() => break None,
                () = tokio::time::sleep(STILL_WAITING_AFTER) => {
                    elapsed += STILL_WAITING_AFTER.as_secs();
                    events.emit(AddonEvent::StillWaiting {
                        program: program.clone(),
                        seconds: elapsed,
                    });
                }
            }
        }
    };

    match waited {
        Some(Ok(exit)) => Outcome::Completed { code: exit.code },
        Some(Err(err)) => Outcome::Failed {
            reason: crate::chain_of(&err),
        },
        // Stopped rather than left behind, and the failure to stop it is dropped: what a caller asked
        // for is to stop waiting, and a tool that ignores a signal is not something to report as a
        // teardown failure to somebody who is already quitting.
        None => {
            let _ = companion.stop(session::STOP_GRACE).await;
            Outcome::Cancelled
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// The override list a launch with the NVIDIA companion turned off carries, as the runtime
    /// spells it.
    const GAME_OVERRIDES: &str = "d3d10core,d3d11,d3d9,dxgi=native;nvapi,nvapi64,nvofapi64=";

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// A companion inside the prefix shares the game's session variables, adds its own override list
    /// behind the game's rather than replacing it, and cannot rename the game: the launcher's own
    /// variables are written last. A host companion is given none of the game's environment.
    #[test]
    fn a_companion_in_the_prefix_joins_the_games_environment_and_cannot_rename_the_game() {
        let dir = tempfile::tempdir().expect("tempdir");
        let prefix = Prefix::for_testing(
            dir.path(),
            dir.path().join("runner"),
            apogee_runtime::RunnerKind::ProtonUmu,
            "GE-Proton",
            "11-12",
        );
        let game = GameContext::in_prefix(4321, &prefix)
            .expect("context")
            .with_launch_env(env(&[
                ("WINEFSYNC", "1"),
                ("UMU_CONTAINER_NSENTER", "1"),
                ("WINEDLLOVERRIDES", GAME_OVERRIDES),
                ("APOGEE_GAME_PID", "1"),
            ]));
        let trigger = Trigger::WithGame {
            keep_after_close: false,
        };
        let program = dir.path().join("act.exe");
        let inside = ExternalAddon::new(&program, vec![], RunIn::Prefix, trigger)
            .expect("addon")
            .with_env(env(&[("WINEDLLOVERRIDES", "mscoree=b")]));

        let got = child_env(&inside, &game);
        assert_eq!(got["WINEFSYNC"], "1");
        assert_eq!(got["UMU_CONTAINER_NSENTER"], "1");
        assert_eq!(
            got["WINEDLLOVERRIDES"],
            format!("{GAME_OVERRIDES};mscoree=b")
        );
        assert_eq!(got["APOGEE_GAME_PID"], "4321");

        // The game's own list is read as the runtime spells it, the group it disables included, so
        // a companion cannot turn back on a library the launch turned off.
        let decided = game.game_overrides();
        let names = [
            "d3d10core",
            "d3d11",
            "d3d9",
            "dxgi",
            "nvapi",
            "nvapi64",
            "nvofapi64",
        ];
        assert_eq!(
            decided,
            crate::env_rules::GameOverrides::Named(names.map(str::to_owned).to_vec())
        );
        for clash in ["mscoree=b;D3D11=b", "nvofapi64=n"] {
            let clash = inside.clone().with_env(env(&[("WINEDLLOVERRIDES", clash)]));
            assert!(clash.validate_against(0, true, &decided).is_err());
        }
        assert!(inside.validate_against(0, true, &decided).is_ok());

        // A game value that cannot be read refuses the companion's override rather than letting it
        // through unchecked.
        let unreadable = game
            .clone()
            .with_launch_env(env(&[("WINEDLLOVERRIDES", "d3d11=native;dxgi")]));
        let refused = inside
            .validate_against(0, true, &unreadable.game_overrides())
            .expect_err("an override beside an unreadable game list");
        assert!(matches!(refused, AddonError::InvalidAddon { .. }));

        let host = ExternalAddon::new(&program, vec![], RunIn::Host, trigger).expect("addon");
        let got = child_env(&host, &game);
        assert!(!got.contains_key("WINEFSYNC") && !got.contains_key("WINEDLLOVERRIDES"));
    }
}
