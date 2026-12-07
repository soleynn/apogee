//! The Windows launch arm: the game is spawned directly, with no prefix and no runner.
//!
//! There is nothing to manage on this target, so a launch is a process the launcher started. The
//! argument string reaches the game as its own single token, the environment is the launcher's own
//! plus the plan's and the compatibility layers below, and supervision is the child handle the
//! operating system already
//! hands back: nothing is scanned for and nothing is resolved, because the process that was spawned
//! *is* the game.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::process::{Child, Command};
use tokio::sync::{Notify, watch};

use crate::error::RuntimeError;
use crate::plan::LaunchPlan;
use crate::progress::{Progress, RuntimeEvent};

/// The variable the Windows application-compatibility engine reads its layers out of. Both layers a
/// launch applies travel in this one variable, space-separated.
// The engine re-spells each layer it applied the way its own database names it, so `HighDPIAware`
// reaches the game as `HighDpiAware` (measured on Windows 11 25H2). Anything asserting on the value
// as the *child* sees it has to compare case-insensitively; the tests below read the command before
// it is spawned, where the value is still what was written.
const COMPAT_LAYER: &str = "__COMPAT_LAYER";

/// Runs the game on the launcher's own token rather than letting it ask for one of its own, so a
/// game started from an un-elevated launcher cannot silently elevate itself.
// It does not de-elevate a launcher that is already elevated: that half is the user's to get right
// by not starting the launcher as an administrator.
const RUN_AS_INVOKER: &str = "RunAsInvoker";

/// The game declares its own DPI awareness to Windows and is left to scale itself.
const HIGH_DPI_AWARE: &str = "HighDPIAware";

/// Windows scales the game's output for it.
// Named explicitly rather than left out, because with no DPI layer at all the executable's manifest
// decides, which is a third behaviour and not what asking for an unaware launch means.
const DPI_UNAWARE: &str = "DPIUnaware";

/// Hide the short PowerShell process query in GUI launches.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The client executable the patch guard narrows to inside an install.
const GAME_EXE: &str = "ffxiv_dx11.exe";

/// Query a client's executable path without parsing localized command output. The script's exit code
/// is the whole interface: found, absent, or unable to inspect a candidate safely.
const GAME_RUNNING_QUERY: &str = r#"
$expected = [IO.Path]::GetFullPath($env:APOGEE_GAME_EXE)
foreach ($attempt in 1..3) {
    $inspectionFailed = $false
    $candidates = @(Get-Process -Name 'ffxiv_dx11' -ErrorAction SilentlyContinue)
    foreach ($candidate in $candidates) {
        try { $actual = $candidate.Path } catch { $inspectionFailed = $true; continue }
        if ([string]::IsNullOrEmpty($actual)) { $inspectionFailed = $true; continue }
        if ([IO.Path]::GetFullPath($actual) -ieq $expected) { Write-Output $candidate.Id; exit 0 }
    }
    if (-not $inspectionFailed) { exit 1 }
    if ($attempt -lt 3) { Start-Sleep -Milliseconds 25 }
}
exit 2
"#;

/// Whether the native game client is running from `game_root`.
///
/// The process name first bounds the candidate set, then each candidate's executable path is
/// compared case-insensitively with this install's `game/ffxiv_dx11.exe`. That keeps another install
/// from blocking this one. PowerShell supplies the safe system-process API already used by the core
/// clock boundary, avoiding an unsafe Win32 call in this crate.
///
/// # Errors
/// [`RuntimeError::Io`] when PowerShell cannot be started or cannot inspect a candidate process.
pub fn game_running(game_root: &Path) -> Result<bool, RuntimeError> {
    Ok(running_game(game_root)?.is_some())
}

/// Resolve the native game process currently reading from `game_root`.
pub fn running_game(game_root: &Path) -> Result<Option<crate::RunningGame>, RuntimeError> {
    use std::os::windows::process::CommandExt as _;

    let expected = game_root.join("game").join(GAME_EXE);
    let mut command = std::process::Command::new("powershell.exe");
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            GAME_RUNNING_QUERY,
        ])
        .env("APOGEE_GAME_EXE", &expected)
        .creation_flags(CREATE_NO_WINDOW);
    let output = command.output().map_err(|source| RuntimeError::Io {
        path: PathBuf::from("powershell.exe"),
        source,
    })?;
    match output.status.code() {
        Some(0) => {
            let text = String::from_utf8_lossy(&output.stdout);
            let pid = text
                .trim()
                .parse::<u32>()
                .map_err(|source| RuntimeError::Io {
                    path: expected,
                    source: std::io::Error::new(std::io::ErrorKind::InvalidData, source),
                })?;
            Ok(Some(crate::RunningGame {
                executable: GAME_EXE.to_owned(),
                pid,
            }))
        }
        Some(1) => Ok(None),
        code => Err(RuntimeError::Io {
            path: expected,
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("the Windows process query failed with exit code {code:?}"),
            ),
        }),
    }
}

/// The compatibility layers a launch runs under: the privilege one always, then the DPI one
/// `dpi_aware` selects.
fn compat_layers(dpi_aware: bool) -> String {
    let dpi = if dpi_aware {
        HIGH_DPI_AWARE
    } else {
        DPI_UNAWARE
    };
    format!("{RUN_AS_INVOKER} {dpi}")
}

/// Build the process command for `plan`.
///
/// The argument string is one argv token: the game parses that string itself, so anything an
/// injectable inserted goes ahead of it rather than appended to it.
///
/// # Errors
/// [`RuntimeError::InvalidLaunchPlan`] for a plan this arm cannot honour: one carrying wrappers, or
/// one naming another process to supervise.
pub(crate) fn build_command(plan: &LaunchPlan) -> Result<Command, RuntimeError> {
    // Wrappers compose *around* the launch, which would make the spawned process something other than
    // the game. Supervision here is the child handle, so accepting one would mean reporting a wrapper's
    // exit as the game's. The two wrappers this launcher composes (gamescope, gamemode) are Linux
    // programs besides.
    if !plan.wrappers().is_empty() {
        return Err(RuntimeError::InvalidLaunchPlan {
            reason: "launch wrappers cannot be composed around a direct spawn",
        });
    }
    // A plan that names another process to supervise is one something redirected through a loader, and
    // the loader starts the game and exits. The child handle would then be the loader's, and its exit
    // would be read as the end of a session that is still running. Refused rather than mis-supervised:
    // following that handoff is a Windows process-table walk nothing here does.
    if plan.supervised().is_some() {
        return Err(RuntimeError::InvalidLaunchPlan {
            reason: "supervising a process other than the one spawned is not supported here",
        });
    }

    let mut command = Command::new(plan.program());
    command.args(plan.inserted_args());
    if !plan.args().is_empty() {
        command.arg(plan.args());
    }
    // Set before the plan's own variables, on the same terms as the prefix variables on the Linux path:
    // what the caller hands in is merged last and wins.
    command.env(COMPAT_LAYER, compat_layers(plan.is_dpi_aware()));
    for (key, value) in plan.env() {
        command.env(key, value);
    }
    if let Some(working_dir) = plan.working_dir() {
        command.current_dir(working_dir);
    }
    // The session owns the stop. Dropping the handle, or the runtime it was spawned on going away, must
    // not take the game with it.
    command.kill_on_drop(false);
    Ok(command)
}

/// Spawn `plan` and supervise the process it started.
///
/// # Errors
/// [`RuntimeError::Spawn`] if the process could not be started, [`RuntimeError::InvalidLaunchPlan`]
/// from [`build_command`] or if the process exited before its id could be read.
pub(crate) fn launch(plan: &LaunchPlan, progress: &Progress) -> Result<GameSession, RuntimeError> {
    let mut command = build_command(plan)?;
    let program = plan.program().to_owned();
    let child = command.spawn().map_err(|source| RuntimeError::Spawn {
        program: program.clone(),
        source,
    })?;
    let pid = child
        .id()
        .ok_or(RuntimeError::InvalidLaunchPlan {
            reason: "the game exited before its process id could be read",
        })?
        .cast_signed();
    progress.emit(RuntimeEvent::GameResolved { pid });
    Ok(GameSession::supervising(child, program, pid))
}

/// An opaque marker that the game process exited.
// Carries no status on purpose: reporting one here and nothing on the target that cannot reap a
// status at all would describe the launcher's own implementation rather than the game.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GameExit {}

/// A running game process.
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
// The child handle lives in a task rather than in this struct, because both verbs take `&self` and
// both need the handle: a shared lock would have `kill` waiting on the `wait` that is holding it.
// The task owns the handle, `kill` asks it to stop the process, and `wait` reads what it publishes.
pub struct GameSession {
    pid: i32,
    program: String,
    /// Raised by `kill`, once per call; the task consumes each and terminates the process.
    stop: Arc<Notify>,
    /// `true` once the wait ended, whether or not the process could be reaped. Watched rather than
    /// awaited, so any number of callers can wait and a caller that arrives late still sees it.
    exited: watch::Receiver<bool>,
}

impl GameSession {
    /// Take ownership of `child` in a supervising task.
    fn supervising(child: Child, program: String, pid: i32) -> Self {
        let stop = Arc::new(Notify::new());
        let (done, exited) = watch::channel(false);
        tokio::spawn(reap(child, program.clone(), Arc::clone(&stop), done));
        Self {
            pid,
            program,
            stop,
            exited,
        }
    }

    /// The process id of the game.
    #[must_use]
    pub fn game_pid(&self) -> i32 {
        self.pid
    }

    /// Watch the game through its first moments. The game is this launch's own child here, with no
    /// process table between it and the launcher, so there is nothing to follow and it is always
    /// [`GameStart::Steady`](crate::GameStart::Steady).
    ///
    /// # Errors
    /// None on this target.
    pub async fn settle(
        &self,
        _cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<crate::GameStart, RuntimeError> {
        Ok(crate::GameStart::Steady)
    }

    /// Resolve when the game process exits.
    ///
    /// # Errors
    /// [`RuntimeError::SupervisionLost`] if the supervising task went away without reporting at
    /// all, which is the async runtime it was spawned on going away. A process that could not be
    /// reaped is not this: the task reports the wait as ended either way.
    pub async fn wait(&self) -> Result<GameExit, RuntimeError> {
        let mut exited = self.exited.clone();
        exited
            .wait_for(|done| *done)
            .await
            .map_err(|_| RuntimeError::SupervisionLost {
                program: self.program.clone(),
            })?;
        Ok(GameExit {})
    }

    /// Stop the game process, resolving once it is gone.
    ///
    /// Only the process that was spawned is reached, and nothing else was started: there is no
    /// prefix here, so no second process holds the session open. A game that has already exited is
    /// not an error, the request is dropped and the exit that already happened is what comes back.
    ///
    /// # Errors
    /// As [`Self::wait`].
    pub async fn kill(&self) -> Result<(), RuntimeError> {
        // A permit rather than a wake: the task may not be parked on the request yet, and a wake nobody
        // was waiting for would leave the process running with the caller waiting for it to stop.
        self.stop.notify_one();
        self.wait().await?;
        Ok(())
    }
}

impl std::fmt::Debug for GameSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GameSession")
            .field("game_pid", &self.pid)
            .field("program", &self.program)
            .finish_non_exhaustive()
    }
}

/// Own the child handle: reap it, stopping it first if asked, and publish that it is gone.
async fn reap(mut child: Child, program: String, stop: Arc<Notify>, done: watch::Sender<bool>) {
    let reaped = loop {
        tokio::select! {
            reaped = child.wait() => break reaped,
            // Re-armed rather than final, so a stop that the operating system refuses does not leave
            // the process unsupervised and a second request unheard.
            () = stop.notified() => {
                if let Err(source) = child.start_kill() {
                    tracing::warn!(program, %source, "the game process could not be stopped");
                }
            }
        }
    };
    match reaped {
        Ok(status) => tracing::debug!(program, code = status.code(), "the game process exited"),
        Err(source) => tracing::warn!(program, %source, "the game process could not be reaped"),
    }
    // Sent whichever way the wait ended: a process that cannot be reaped is one nothing further will
    // ever learn about, and holding every waiter open for it would hang the launch instead.
    let _ = done.send(true);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// The value of `key` in the command's environment, or `None` if it sets no such variable.
    fn env_of(command: &Command, key: &str) -> Option<String> {
        command
            .as_std()
            .get_envs()
            .find(|(name, _)| *name == key)
            .and_then(|(_, value)| value)
            .map(|value| value.to_string_lossy().into_owned())
    }

    fn plan() -> LaunchPlan {
        LaunchPlan::new(
            r"C:\games\FINAL FANTASY XIV\game\ffxiv_dx11.exe",
            "//**sqex0003redacted**//",
            BTreeMap::new(),
        )
    }

    /// Both layers travel in the one variable: the privilege one that keeps the game on the
    /// launcher's token, and the DPI one the plan selected.
    #[test]
    fn a_launch_carries_both_compatibility_layers() {
        let command = build_command(&plan()).expect("build");
        assert_eq!(
            env_of(&command, "__COMPAT_LAYER").as_deref(),
            Some("RunAsInvoker HighDPIAware")
        );
    }

    /// Turning DPI awareness off names the unaware layer rather than dropping the token: with
    /// neither named the executable's manifest decides, which is not what off means.
    #[test]
    fn an_unaware_launch_names_the_unaware_layer() {
        let command = build_command(&plan().dpi_aware(false)).expect("build");
        assert_eq!(
            env_of(&command, "__COMPAT_LAYER").as_deref(),
            Some("RunAsInvoker DPIUnaware")
        );
    }

    /// Nothing that places a program in a prefix is set on this platform, where there is no prefix
    /// for one to name. This pins what the launch sets, not what it inherits: the child is not given
    /// a cleared environment, so a variable already in the launcher's own still reaches the game.
    #[test]
    fn no_prefix_variables_reach_the_game() {
        let command = build_command(&plan()).expect("build");
        for variable in ["WINEPREFIX", "GAMEID", "PROTONPATH"] {
            assert_eq!(
                env_of(&command, variable),
                None,
                "{variable} has no meaning without a prefix"
            );
        }
    }

    /// The plan's own environment reaches the game, merged after the layers, so a caller that sets
    /// the variable itself is the one that decides.
    #[test]
    fn the_callers_environment_is_merged_last() {
        let mut env = BTreeMap::new();
        env.insert("FFXIV_LANGUAGE".to_owned(), "1".to_owned());
        env.insert("__COMPAT_LAYER".to_owned(), "RunAsInvoker".to_owned());
        let command = build_command(&LaunchPlan::new("ffxiv_dx11.exe", "", env)).expect("build");

        assert_eq!(env_of(&command, "FFXIV_LANGUAGE").as_deref(), Some("1"));
        assert_eq!(
            env_of(&command, "__COMPAT_LAYER").as_deref(),
            Some("RunAsInvoker")
        );
    }

    /// The program is spawned as itself, with a loader's flags ahead of the argument string the game
    /// parses on its own.
    #[test]
    fn the_argument_string_stays_one_token_after_the_inserted_flags() {
        let mut plan = plan();
        plan.set_inserted_args(vec!["--mode=inject".to_owned()]);
        let command = build_command(&plan).expect("build");

        assert_eq!(
            command.as_std().get_program(),
            r"C:\games\FINAL FANTASY XIV\game\ffxiv_dx11.exe"
        );
        let args: Vec<_> = command.as_std().get_args().collect();
        assert_eq!(args, ["--mode=inject", "//**sqex0003redacted**//"]);
    }

    /// The game runs from its own install directory, so it resolves its data paths relative to the
    /// exe.
    #[test]
    fn the_working_directory_is_the_plans() {
        let command =
            build_command(&plan().in_directory(r"C:\games\FINAL FANTASY XIV\game")).expect("build");
        assert_eq!(
            command.as_std().get_current_dir(),
            Some(std::path::Path::new(r"C:\games\FINAL FANTASY XIV\game"))
        );
    }

    /// A wrapper would make the spawned process something other than the game, and the spawned
    /// process is the whole of the supervision here.
    #[test]
    fn a_wrapped_launch_is_refused() {
        let plan = plan().with_wrappers(vec!["gamemoderun".to_owned()]);
        assert!(matches!(
            build_command(&plan),
            Err(RuntimeError::InvalidLaunchPlan { .. })
        ));
    }

    /// A redirected launch names the game as the process to supervise while spawning the loader that
    /// starts it. Tracking the loader would report the session as over seconds after it began.
    #[test]
    fn a_redirected_launch_is_refused() {
        let mut plan = plan();
        plan.set_supervised("ffxiv_dx11.exe");
        assert!(matches!(
            build_command(&plan),
            Err(RuntimeError::InvalidLaunchPlan { .. })
        ));
    }
}
