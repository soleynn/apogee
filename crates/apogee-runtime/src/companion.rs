//! A companion program run alongside the game: a native tool on the host, or a Windows one run
//! inside a prefix through the runner.
//!
//! The game is supervised by scanning `/proc` for the process the runner renamed itself into
//! ([`crate::GameSession`]); a companion is not, because it is an ordinary child with an ordinary
//! exit status. What it does need is a stop that reaches the tool a launcher script backgrounded,
//! so every companion leads its own process group and the stop signals the group.
//!
//! Inside a Flatpak sandbox a host companion is relayed out through `flatpak-spawn`
//! ([`crate::flatpak`]), and the group stops being the whole story: it then holds the relay rather
//! than the tool. What survives is the graceful half. `SIGTERM` is forwarded across the boundary,
//! so an ordinary stop still reaches the tool and its exit status still comes back; the `SIGKILL`
//! that follows a grace reaches only the relay, so a host tool that ignores `SIGTERM` outlives it,
//! and a stopped launcher cannot see whatever the tool backgrounded.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};
use tokio::process::{Child, Command};

use crate::error::{HostTool, RuntimeError};
use crate::flatpak::{Confinement, Invocation, host_arguments, on_path};
use crate::plan::Prefix;
use crate::spawn::{prefix_env, prefix_launcher, resolve_umu};
use crate::supervise::{ExitWatch, wait_exit, watch_exit};

/// How often a process group is re-probed once its leader has gone.
const GROUP_POLL: Duration = Duration::from_millis(50);

/// What to run and where.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
///
/// use apogee_runtime::CompanionSpec;
///
/// let mut env = BTreeMap::new();
/// env.insert("APOGEE_GAME_PID".to_owned(), "4242".to_owned());
/// let spec = CompanionSpec::host("/opt/overlay/tool", vec!["--attach".to_owned()])
///     .env(env)
///     .working_dir("/opt/overlay");
///
/// assert!(spec.prefix().is_none());
/// ```
#[derive(Debug, Clone)]
pub struct CompanionSpec {
    program: PathBuf,
    args: Vec<String>,
    prefix: Option<Prefix>,
    env: BTreeMap<String, String>,
    working_dir: Option<PathBuf>,
    /// The game process whose container a prefix companion enters, rather than reaching the prefix
    /// through the runner's own launcher.
    join: Option<Join>,
}

impl CompanionSpec {
    /// A companion run directly on the host: a native binary and its argv.
    ///
    /// The arguments are passed through verbatim, with no shell, so no quoting rules and no word
    /// splitting apply.
    #[must_use]
    pub fn host(program: impl Into<PathBuf>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            prefix: None,
            env: BTreeMap::new(),
            working_dir: None,
            join: None,
        }
    }

    /// A companion run inside `prefix` through its runner, for a Windows executable.
    ///
    /// A prefix whose runner is umu runs the program inside a container that stays up for the whole
    /// session and consumes the program's status there, so [`Companion::wait`] then resolves at the
    /// end of the session with the container's status rather than the program's. An exit status is
    /// a usable report only on a plain wine runner.
    ///
    /// # Examples
    ///
    /// ```
    /// # use apogee_runtime::{CompanionSpec, Prefix};
    /// # fn demo(prefix: &Prefix) -> CompanionSpec {
    /// CompanionSpec::in_prefix("Z:\\tools\\overlay.exe", Vec::new(), prefix)
    /// # }
    /// ```
    #[must_use]
    pub fn in_prefix(program: impl Into<PathBuf>, args: Vec<String>, prefix: &Prefix) -> Self {
        Self {
            prefix: Some(prefix.clone()),
            ..Self::host(program, args)
        }
    }

    /// Set the environment variables for the child.
    ///
    /// Applied after the prefix variables, so a caller can override them.
    #[must_use]
    pub fn env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }

    /// Set the child's working directory.
    #[must_use]
    pub fn working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    /// Start a prefix companion inside the container `game_pid` runs in, as a client of that game's
    /// wine server, instead of through the runner's launcher.
    ///
    /// For a game whose container no longer takes programs in through its runner: umu's join goes
    /// through a service the container's first program hosts, and when that program is a loader that
    /// started the game and left, or a game copy that replaced itself, the service has gone with it
    /// and umu would quietly start a second container instead. Entering the namespaces of the game
    /// process itself reaches the container for as long as the game is in it.
    ///
    /// The companion runs under the wine the game runs under, with what of the game's environment a
    /// program in that container needs to be one (wine's, the container's and the desktop session's,
    /// never the game's own graphics, overlay or loader settings) and then this spec's. `started` is
    /// the game process's start time in clock ticks since boot, when it is known: the container is
    /// entered only while that pid is still that process. Its exit status is the program's own, as on
    /// a plain wine runner. A host companion ignores this.
    ///
    /// # Examples
    ///
    /// ```
    /// # use apogee_runtime::{CompanionSpec, Prefix};
    /// # fn demo(prefix: &Prefix, game_pid: i32) -> CompanionSpec {
    /// CompanionSpec::in_prefix("/prefix/drive_c/Tools/overlay.exe", Vec::new(), prefix)
    ///     .joining(game_pid, None)
    /// # }
    /// ```
    #[must_use]
    pub fn joining(mut self, game_pid: i32, started: Option<u64>) -> Self {
        self.join = Some(Join {
            pid: game_pid,
            started,
        });
        self
    }

    /// The prefix this companion runs in, or `None` for a host tool.
    #[must_use]
    pub fn prefix(&self) -> Option<&Prefix> {
        self.prefix.as_ref()
    }
}

/// How a companion process ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompanionExit {
    /// The exit status, or `None` when the process was ended by a signal.
    pub code: Option<i32>,
}

/// A running companion process and its process group.
///
/// # Examples
///
/// ```
/// # use std::time::Duration;
/// # use apogee_runtime::{Companion, RuntimeError};
/// # async fn demo(companion: &mut Companion) -> Result<(), RuntimeError> {
/// if companion.try_wait()?.is_none() {
///     companion.stop(Duration::from_secs(2)).await?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Companion {
    child: Child,
    pid: i32,
    name: String,
}

impl Companion {
    /// The unix pid of the spawned process, which is also its process-group id.
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Wait for the companion to exit, and reap it.
    ///
    /// # Errors
    /// [`RuntimeError::Spawn`] if the process could not be waited on.
    pub async fn wait(&mut self) -> Result<CompanionExit, RuntimeError> {
        let status = self
            .child
            .wait()
            .await
            .map_err(|source| RuntimeError::Spawn {
                program: self.name.clone(),
                source,
            })?;
        Ok(CompanionExit {
            code: status.code(),
        })
    }

    /// The companion's exit if it has already ended, without waiting. Reaps it when it has.
    ///
    /// # Errors
    /// [`RuntimeError::Spawn`] if the process could not be waited on.
    pub fn try_wait(&mut self) -> Result<Option<CompanionExit>, RuntimeError> {
        let status = self
            .child
            .try_wait()
            .map_err(|source| RuntimeError::Spawn {
                program: self.name.clone(),
                source,
            })?;
        Ok(status.map(|status| CompanionExit {
            code: status.code(),
        }))
    }

    /// Resolve once the companion and everything it started have exited.
    ///
    /// The leader is reaped for its status, then its process group is polled until nothing is left
    /// in it. A launcher script that backgrounds the real work and returns immediately would
    /// otherwise be reported as finished while the tool it started is still running. The surviving
    /// members hold the group id open, so a recycled pid cannot read as the group still being alive.
    ///
    /// # Errors
    /// [`RuntimeError::Spawn`] if the leader could not be reaped.
    pub async fn wait_group(&mut self) -> Result<CompanionExit, RuntimeError> {
        let exit = self.wait().await?;
        if let Some(pid) = Pid::from_raw(self.pid) {
            // Asks only whether the group still has a member to deliver to, without signalling it.
            while test_kill_process_group(pid).is_ok() {
                tokio::time::sleep(GROUP_POLL).await;
            }
        }
        Ok(exit)
    }

    /// Stop the companion and everything it started: `SIGTERM` to its process group, then `SIGKILL`
    /// to the group once `grace` has elapsed or the leader has exited.
    ///
    /// The leader is watched through a pidfd rather than reaped, so it stays a zombie for the whole
    /// sequence. That matters twice: it anchors the group id, so the final `SIGKILL` cannot land on
    /// a recycled one, and a launcher script that exits immediately after backgrounding the real
    /// tool does not end the sequence early. The group is signalled either way, so the backgrounded
    /// tool is reached rather than orphaned.
    ///
    /// # Errors
    /// [`RuntimeError::Spawn`] if the process could not be reaped after being signalled.
    pub async fn stop(&mut self, grace: Duration) -> Result<(), RuntimeError> {
        let Some(pid) = Pid::from_raw(self.pid) else {
            return self.reap().await;
        };
        // Opened before the first signal, so the exit cannot be missed between signalling and
        // watching.
        let watch = watch_exit(self.pid);
        let _ = kill_process_group(pid, Signal::TERM);
        if matches!(watch, ExitWatch::Pidfd(_)) {
            let _ = tokio::time::timeout(grace, wait_exit(&watch)).await;
        } else {
            // No pidfd: the leader cannot be watched without reaping it, so wait out the grace.
            tokio::time::sleep(grace).await;
        }
        // Unconditional: the group holds at most the zombie leader by now, and signalling a zombie
        // is a no-op, so this costs nothing when the companion stopped cleanly.
        let _ = kill_process_group(pid, Signal::KILL);
        self.reap().await
    }

    /// Reap the leader, discarding its status.
    async fn reap(&mut self) -> Result<(), RuntimeError> {
        self.child
            .wait()
            .await
            .map_err(|source| RuntimeError::Spawn {
                program: self.name.clone(),
                source,
            })?;
        Ok(())
    }
}

/// Spawn `spec`, resolving the runner launcher for a prefix companion from `tools_dir`.
///
/// # Errors
/// [`RuntimeError::MissingHostTool`] if a prefix companion has no resolvable runner launcher, or if
/// a host companion is being started from a sandbox that carries no `flatpak-spawn`;
/// [`RuntimeError::Spawn`] if the process could not be started; and
/// [`RuntimeError::InvalidLaunchPlan`] if it exited before its pid could be read.
pub(crate) fn spawn(
    spec: &CompanionSpec,
    tools_dir: &Path,
    confinement: &Confinement,
) -> Result<Companion, RuntimeError> {
    let name = spec
        .program
        .file_name()
        .map_or_else(|| spec.program.to_string_lossy(), |n| n.to_string_lossy())
        .into_owned();

    let mut command = compose(spec, tools_dir, confinement)?;
    // A companion is not the user's terminal session: its output would otherwise interleave with the
    // launcher's own, and a prompt on inherited stdin would block the launch.
    command.stdin(Stdio::null());
    command.stdout(Stdio::null());
    command.stderr(Stdio::null());
    // Its own group, so the stop reaches descendants and can never reach the game or another
    // companion. Zero means "use the child's own pid", which is what makes it the leader.
    command.process_group(0);
    // The handle owns the stop; dropping it must not kill a companion the caller still expects to
    // be running.
    command.kill_on_drop(false);

    let child = command.spawn().map_err(|source| RuntimeError::Spawn {
        program: name.clone(),
        source,
    })?;
    let pid = child
        .id()
        .ok_or(RuntimeError::InvalidLaunchPlan {
            reason: "companion exited before its pid could be read",
        })?
        .cast_signed();

    Ok(Companion { child, pid, name })
}

/// The command that starts `spec`, on whichever side of a sandbox boundary it belongs to.
///
/// A companion that runs inside a prefix goes through the runner and stays where the prefix is. A
/// host companion is the one invocation in this crate that is a host one by definition: the user
/// points at a program on their own machine, which a sandbox neither installed nor can see, so
/// under confinement it is relayed out through `flatpak-spawn` ([`crate::flatpak`]).
///
/// # Errors
/// [`RuntimeError::MissingHostTool`] if the prefix's runner launcher or the sandbox's
/// `flatpak-spawn` could not be resolved.
fn compose(
    spec: &CompanionSpec,
    tools_dir: &Path,
    confinement: &Confinement,
) -> Result<Command, RuntimeError> {
    if let (Some(_), Some(join)) = (spec.prefix.as_ref(), spec.join) {
        let nsenter = on_path("nsenter").ok_or(RuntimeError::MissingHostTool {
            tool: HostTool::Nsenter,
        })?;
        let container = Container::read(join)?;
        check_entry(&nsenter, &container, spec)?;
        return Ok(joined_command(&nsenter, &container, spec));
    }
    if let Some(prefix) = spec.prefix.as_ref() {
        let umu = resolve_umu(tools_dir);
        let mut command = prefix_launcher(prefix, umu.as_ref().map_err(|tool| *tool))?.command();
        command.arg(&spec.program);
        prefix_env(&mut command, prefix);
        inline_tail(&mut command, spec);
        return Ok(command);
    }
    if !confinement.runs_on_host(Invocation::HostTool) {
        let mut command = Command::new(&spec.program);
        inline_tail(&mut command, spec);
        return Ok(command);
    }
    // Nothing is set on this command beyond the argv: across the boundary the environment is not
    // inherited and the working directory is a flag, so both travel inside `host_arguments`.
    let mut command = Command::new(confinement.require_host_spawn()?);
    command.args(host_arguments(
        &spec.program,
        &spec.args,
        &spec.env,
        spec.working_dir.as_deref(),
    ));
    Ok(command)
}

/// The game process a joining companion enters through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Join {
    pid: i32,
    /// Its start time, to tell it from a later process that reused the pid.
    started: Option<u64>,
}

/// The variables of a game's environment a program entering its container takes, by exact name.
///
/// An allowlist rather than a denylist, because the game's environment is mostly the game's: its
/// graphics and overlay settings (`MANGOHUD`, `DXVK_HUD`, a PRIME offload), the loader's own runtime,
/// the user's custom variables for the game, and the request to join umu's container that this way
/// in replaces. What is kept makes the program a wine client in that container on that desktop: the
/// prefix and wine's own settings (synchronization has to match the server's), the container's
/// library and driver locations, and the session's display, audio and bus.
const INHERITED: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TERM",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "DBUS_SESSION_BUS_ADDRESS",
    "PULSE_SERVER",
    "PULSE_COOKIE",
    "PIPEWIRE_REMOTE",
    "LD_LIBRARY_PATH",
    "FONTCONFIG_FILE",
    "FONTCONFIG_PATH",
    "LIBGL_DRIVERS_PATH",
    "LIBVA_DRIVERS_PATH",
    "__EGL_VENDOR_LIBRARY_DIRS",
    "__EGL_VENDOR_LIBRARY_FILENAMES",
    "VK_ICD_FILENAMES",
    "VK_DRIVER_FILES",
    "WINEPREFIX",
    "WINEARCH",
    "WINEDLLPATH",
    "WINELOADER",
    "WINESERVER",
    "WINEDEBUG",
    "WINEDLLOVERRIDES",
    "WINEFSYNC",
    "WINEESYNC",
    "WINENTSYNC",
];

/// The same, by prefix: locale categories, and the container's and the compatibility layer's own
/// plumbing, which name where things are rather than how the game should behave.
const INHERITED_PREFIXES: &[&str] = &["LC_", "STEAM_COMPAT_", "PRESSURE_VESSEL_"];

/// Whether a program entering the game's container takes `key` from the game's environment.
fn inherited(key: &str) -> bool {
    INHERITED.contains(&key)
        || INHERITED_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

/// What entering a running game's container takes, read from the game process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Container {
    /// The game process whose namespaces are entered.
    pid: i32,
    /// What of its environment is [`inherited`].
    env: Vec<(String, String)>,
    /// The `wine` it runs under, as a path inside the container.
    wine: PathBuf,
}

impl Container {
    /// Read the joined process's environment and the wine it runs under.
    ///
    /// # Errors
    /// [`RuntimeError::ContainerUnreachable`] when the process is gone, is no longer the process that
    /// was meant (its pid now belongs to something started later), is not this user's, or runs under
    /// no wine that can be found.
    fn read(join: Join) -> Result<Self, RuntimeError> {
        let pid = join.pid;
        let unreachable = |reason| RuntimeError::ContainerUnreachable { pid, reason };
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|_| unreachable("it is no longer running"))?;
        if let Some(expected) = join.started
            && crate::follow::parse_stat(&stat).map(|(_, started)| started) != Some(expected)
        {
            return Err(unreachable("its pid now belongs to another process"));
        }
        let environ = std::fs::read(format!("/proc/{pid}/environ"))
            .map_err(|_| unreachable("its environment cannot be read"))?;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map_err(|_| unreachable("its executable cannot be read"))?;
        // Its own root, which is how a path inside its mount namespace is reached from outside it.
        let root = PathBuf::from(format!("/proc/{pid}/root"));
        let wine = wine_beside(&exe, |inside| is_file_in_root(&root, inside))
            .ok_or_else(|| unreachable("no wine was found beside the executable it runs"))?;
        Ok(Self {
            pid,
            env: inherited_env(&environ),
            wine,
        })
    }
}

/// The `bin/wine` nearest above `exe`, the binary a wine process runs (a preloader or the unix-side
/// loader, which sit a few directories under the build's root), checked with `exists`.
fn wine_beside(exe: &Path, exists: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("bin/wine"))
        .find(|wine| exists(wine))
}

/// How many links a path is followed through inside a root before it is given up on, as the kernel
/// does.
const MAX_LINKS: usize = 40;

/// Whether `inside`, an absolute path as a process under `root` sees it, is a regular file there.
///
/// Followed one component at a time, with every link resolved against `root` rather than against
/// this process's own: a container's `bin/wine` that is an absolute link names a file in the
/// container, and following it from here would answer for whatever the host has at that path.
fn is_file_in_root(root: &Path, inside: &Path) -> bool {
    resolve_in_root(root, inside).is_some_and(|resolved| {
        std::fs::symlink_metadata(root.join(resolved.strip_prefix("/").unwrap_or(&resolved)))
            .is_ok_and(|meta| meta.is_file())
    })
}

/// `inside` with every link resolved against `root`, as an absolute path under it, or `None` when
/// it leads nowhere or loops.
fn resolve_in_root(root: &Path, inside: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut pending: Vec<std::ffi::OsString> = inside
        .components()
        .rev()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut resolved = PathBuf::from("/");
    let mut links = 0;
    while let Some(name) = pending.pop() {
        if name == ".." {
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(&name);
        let on_disk = root.join(candidate.strip_prefix("/").ok()?);
        match std::fs::read_link(&on_disk) {
            Ok(target) => {
                links += 1;
                if links > MAX_LINKS {
                    return None;
                }
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                pending.extend(
                    target
                        .components()
                        .rev()
                        .filter_map(|component| match component {
                            Component::Normal(name) => Some(name.to_owned()),
                            Component::ParentDir => Some("..".into()),
                            _ => None,
                        }),
                );
            }
            Err(_) => resolved = candidate,
        }
    }
    Some(resolved)
}

/// The `KEY=value` records of a NUL-separated `environ` that a program entering the container takes
/// ([`inherited`]).
fn inherited_env(environ: &[u8]) -> Vec<(String, String)> {
    environ
        .split(|&byte| byte == 0)
        .filter_map(|record| std::str::from_utf8(record).ok())
        .filter_map(|record| record.split_once('='))
        .filter(|(key, _)| inherited(key))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

/// The environment a joining companion runs with: what it inherits from the game, then the spec's
/// variables over it. A DLL override list the spec sets is appended to the inherited one rather than
/// replacing it, the way a companion's list is merged with the game's everywhere else, since the
/// inherited list is what keeps the runner's own libraries working in that prefix.
fn joined_env(container: &Container, spec: &CompanionSpec) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = container.env.iter().cloned().collect();
    for (key, value) in &spec.env {
        let value = match (key.as_str(), env.get(key)) {
            ("WINEDLLOVERRIDES", Some(base)) if !base.is_empty() && !value.is_empty() => {
                format!("{base};{value}")
            }
            _ => value.clone(),
        };
        env.insert(key.clone(), value);
    }
    env
}

/// The `nsenter` arguments that enter `container`'s user and mount namespaces, working in `dir`.
fn entry_args(container: &Container, dir: &Path) -> Vec<std::ffi::OsString> {
    vec![
        format!("--target={}", container.pid).into(),
        "--user".into(),
        "--mount".into(),
        "--preserve-credentials".into(),
        format!("--wd={}", dir.display()).into(),
        "--".into(),
    ]
}

fn working_dir(spec: &CompanionSpec) -> &Path {
    spec.working_dir
        .as_deref()
        .unwrap_or_else(|| Path::new("/"))
}

/// Enter `container` the way the companion will and check its wine is there, before the companion
/// is started.
///
/// `nsenter` that cannot enter a namespace exits 1, which is a status the program could equally
/// return as its own answer (a game-access helper refusing, say), so a refused entry would read as
/// the program failing. Asking first, with a probe whose only failure is the entry or the wine
/// path, says which. What it cannot cover is the moment between the probe and the start: a game that
/// exits in it leaves the start's own exit 1 to be read as the program's.
///
/// # Errors
/// [`RuntimeError::ContainerUnreachable`] when the probe fails or cannot be run.
fn check_entry(
    nsenter: &Path,
    container: &Container,
    spec: &CompanionSpec,
) -> Result<(), RuntimeError> {
    let status = std::process::Command::new(nsenter)
        .args(entry_args(container, working_dir(spec)))
        .arg("test")
        .arg("-x")
        .arg(&container.wine)
        .env_clear()
        .envs(&container.env.iter().cloned().collect::<BTreeMap<_, _>>())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(status) if status.success() => Ok(()),
        _ => Err(RuntimeError::ContainerUnreachable {
            pid: container.pid,
            reason: "its namespaces could not be entered, or its wine is not there from inside",
        }),
    }
}

/// The command that starts `spec` inside `container`: `nsenter` into the game's user and mount
/// namespaces, then the container's own wine running the program.
///
/// The environment is replaced rather than extended, because this launcher's own is the host's and
/// the program runs in the container ([`joined_env`]). The working directory is set by `nsenter`
/// once inside, since a host directory may not exist there.
fn joined_command(nsenter: &Path, container: &Container, spec: &CompanionSpec) -> Command {
    let mut command = Command::new(nsenter);
    command
        .args(entry_args(container, working_dir(spec)))
        .arg(&container.wine)
        .arg(&spec.program)
        .args(&spec.args);
    command.env_clear();
    command.envs(joined_env(container, spec));
    command
}

/// The part of a command that is the same wherever it runs: its arguments, the caller's environment
/// and its working directory, all inherited by an ordinary child.
fn inline_tail(command: &mut Command, spec: &CompanionSpec) {
    command.args(&spec.args);
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    if let Some(dir) = &spec.working_dir {
        command.current_dir(dir);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::error::HostTool;
    use crate::shim::{PROBE, scripted_prefix, wait_until_runnable};

    /// A process that is not sandboxed, which is what every test here but the Flatpak ones composes
    /// for.
    fn unconfined() -> Confinement {
        Confinement::default()
    }

    /// A stand-in for `flatpak-spawn` that writes the argv it was handed, one token per line, and
    /// then stops. It relays nothing: what a test needs to read is exactly what crossed the
    /// boundary, and a real relay is the thing being stood in for.
    ///
    /// Written and then probed until it runs, because a sibling thread's fork can inherit the
    /// descriptor this file is still open on and make the first exec fail with `ETXTBSY`
    /// ([`crate::shim`]).
    fn fake_host_spawn(dir: &Path, record: &Path) -> PathBuf {
        let path = dir.join("flatpak-spawn");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\n[ \"$1\" = {PROBE} ] && exit 0\nprintf '%s\\n' \"$@\" > \"{}\"\n",
                record.display()
            ),
        )
        .expect("write the relay");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        wait_until_runnable(&path);
        path
    }

    /// A sandbox whose way out is `spawn`.
    fn confined(spawn: PathBuf) -> Confinement {
        Confinement {
            flatpak: true,
            host_spawn: Some(spawn),
        }
    }

    /// The tokens the relay recorded, or nothing if it was never run.
    fn recorded(record: &Path) -> Option<Vec<String>> {
        let text = std::fs::read_to_string(record).ok()?;
        Some(text.lines().map(str::to_owned).collect())
    }

    /// A host companion started from inside a sandbox goes out through the relay, with everything
    /// the caller set named as an argument.
    ///
    /// Measured on flatpak 1.16.6: a host command gets the host session's environment and none of
    /// the sandbox's, so a variable merely set on the child is one the tool never sees.
    #[tokio::test]
    async fn a_host_companion_under_confinement_is_relayed_with_its_environment_named() {
        let dir = tempfile::tempdir().expect("tempdir");
        let record = dir.path().join("argv");
        let relay = fake_host_spawn(dir.path(), &record);

        let mut env = BTreeMap::new();
        env.insert("APOGEE_GAME_PID".to_owned(), "4242".to_owned());
        let spec = CompanionSpec::host("/opt/overlay/tool", vec!["--attach".to_owned()])
            .env(env)
            .working_dir("/opt/overlay");

        let mut companion = spawn(&spec, dir.path(), &confined(relay)).expect("spawn");
        companion.wait().await.expect("wait");

        assert_eq!(
            recorded(&record).expect("the relay ran"),
            [
                "--host",
                "--directory=/opt/overlay",
                "--env=APOGEE_GAME_PID=4242",
                "--",
                "/opt/overlay/tool",
                "--attach",
            ]
        );
    }

    /// The other half of the matrix. A companion that runs inside a prefix goes through the runner
    /// wherever the launcher is, because the prefix and the wine processes it holds are the
    /// sandbox's; relaying it out would start a second wine against a prefix nothing else can see.
    #[tokio::test]
    async fn an_in_prefix_companion_is_not_relayed_out_of_the_sandbox() {
        let dir = tempfile::tempdir().expect("tempdir");
        let record = dir.path().join("argv");
        let relay = fake_host_spawn(dir.path(), &record);
        let (_runner_dir, prefix) = scripted_prefix("exit 0");

        let spec = CompanionSpec::in_prefix("overlay.exe", Vec::new(), &prefix);
        let mut companion = spawn(&spec, dir.path(), &confined(relay)).expect("spawn");
        companion.wait().await.expect("wait");

        assert!(
            recorded(&record).is_none(),
            "a program that belongs in the prefix was sent to the host"
        );
    }

    /// A sandbox with no relay cannot start a host tool. Reported rather than fallen back on: run
    /// inside the sandbox instead, the tool is missing from a runtime that never had it, and the
    /// failure would read as the user's own program being broken.
    #[test]
    fn a_confined_host_companion_with_no_relay_is_a_typed_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stranded = Confinement {
            flatpak: true,
            host_spawn: None,
        };
        let spec = CompanionSpec::host("/opt/overlay/tool", Vec::new());
        let err = spawn(&spec, dir.path(), &stranded).expect_err("there is no way out");
        assert!(
            matches!(
                err,
                RuntimeError::MissingHostTool {
                    tool: HostTool::FlatpakSpawn
                }
            ),
            "{err:?}"
        );
    }

    /// The group stop must reach a process the companion backgrounded and left behind. A shell that
    /// starts a sleeper and exits immediately is the shape that orphans a descendant when the stop
    /// only follows the direct child.
    #[tokio::test]
    async fn stopping_a_companion_reaches_a_process_it_backgrounded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("alive");
        // The leader backgrounds a loop that keeps recreating the marker, then exits at once.
        let spec = CompanionSpec::host(
            "/bin/sh",
            vec![
                "-c".into(),
                format!(
                    "while :; do : > {}; sleep 0.05; done & exit 0",
                    marker.display()
                ),
            ],
        );
        let mut companion = spawn(&spec, dir.path(), &unconfined()).expect("spawn");

        // The leader exits at once; the backgrounded loop keeps refreshing the marker.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(marker.exists(), "the backgrounded process ran");

        companion
            .stop(Duration::from_millis(100))
            .await
            .expect("stop");
        std::fs::remove_file(&marker).expect("clear the marker");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !marker.exists(),
            "the backgrounded process was stopped with the group, not orphaned"
        );
    }

    /// A companion that ignores `SIGTERM` is still stopped once the grace expires.
    #[tokio::test]
    async fn a_companion_that_ignores_the_first_signal_is_killed_after_the_grace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = CompanionSpec::host(
            "/bin/sh",
            vec![
                "-c".into(),
                "trap '' TERM; while :; do sleep 0.05; done".into(),
            ],
        );
        let mut companion = spawn(&spec, dir.path(), &unconfined()).expect("spawn");
        let pid = companion.pid();

        companion
            .stop(Duration::from_millis(150))
            .await
            .expect("stop");
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the companion was killed after ignoring the graceful stop"
        );
    }

    /// A host companion's own exit status comes back, which the game supervision path cannot report
    /// and which an in-prefix companion behind umu cannot either.
    #[tokio::test]
    async fn a_companion_reports_its_exit_status() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = CompanionSpec::host("/bin/sh", vec!["-c".into(), "exit 3".into()]);
        let mut companion = spawn(&spec, dir.path(), &unconfined()).expect("spawn");
        assert_eq!(companion.wait().await.expect("wait").code, Some(3));
    }

    /// A leader that backgrounds the real work and returns is the shape that makes waiting on the
    /// child alone report finished while the tool is still running.
    #[tokio::test]
    async fn waiting_on_the_group_outlasts_a_leader_that_returns_early() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("done");
        let spec = CompanionSpec::host(
            "/bin/sh",
            vec![
                "-c".into(),
                format!("(sleep 0.4; : > {}) & exit 0", marker.display()),
            ],
        );
        let mut companion = spawn(&spec, dir.path(), &unconfined()).expect("spawn");

        companion.wait_group().await.expect("wait_group");
        assert!(
            marker.exists(),
            "the group was reported done while its work was still running"
        );
    }

    /// Asking without waiting is what lets a caller notice a companion that quit on its own.
    #[tokio::test]
    async fn a_companion_still_running_reports_no_exit_yet() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = CompanionSpec::host("/bin/sh", vec!["-c".into(), "sleep 0.2".into()]);
        let mut companion = spawn(&spec, dir.path(), &unconfined()).expect("spawn");

        assert_eq!(companion.try_wait().expect("try_wait"), None);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            companion.try_wait().expect("try_wait"),
            Some(CompanionExit { code: Some(0) })
        );
    }

    /// Arguments reach the child verbatim: no shell, so a value with spaces or quotes stays one
    /// argument instead of being re-split on the way through.
    #[tokio::test]
    async fn arguments_are_passed_without_shell_splitting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("argv");
        let spec = CompanionSpec::host(
            "/bin/sh",
            vec![
                "-c".into(),
                format!("printf '%s\\n' \"$1\" > {}", out.display()),
                "sh".into(),
                "one two \"three\"".into(),
            ],
        );
        let mut companion = spawn(&spec, dir.path(), &unconfined()).expect("spawn");
        companion.wait().await.expect("wait");
        assert_eq!(
            std::fs::read_to_string(&out).expect("argv"),
            "one two \"three\"\n"
        );
    }

    /// A companion joining the game's container enters the game's namespaces and runs under the
    /// game's own wine, never the runner's launcher: under umu that launcher is what would start a
    /// second container. What it carries of the game's environment is what makes it a wine client
    /// there, never the game's overlay, graphics, offload, loader or custom settings nor the request
    /// to join through umu, then the caller's variables on top, with a DLL override list merged into
    /// the inherited one rather than replacing it.
    #[test]
    fn a_joining_companion_enters_the_game_container_with_the_game_environment() {
        let prefix = Prefix::new(
            PathBuf::from("/prefixes/play"),
            crate::plan::RunnerHandle::for_test(
                PathBuf::from("/runners/proton"),
                crate::catalog::RunnerKind::ProtonUmu,
                "GE-Proton",
                "11-12",
            ),
        );
        let container = Container {
            pid: 4242,
            env: inherited_env(
                b"WINEPREFIX=/prefixes/play/pfx\0WINESERVERSOCKET=7\0WINEFSYNC=1\0\
                  LD_PRELOAD=/overlay.so\0APOGEE_GAME_PID=1\0MANGOHUD=1\0DXVK_HUD=fps\0\
                  DRI_PRIME=1\0__NV_PRIME_RENDER_OFFLOAD=1\0UMU_CONTAINER_NSENTER=1\0\
                  DALAMUD_RUNTIME=Z:\\dalamud\0DOTNET_ROOT=Z:\\dalamud\0MY_GAME_TWEAK=on\0\
                  WINEDLLOVERRIDES=d3d11=n\0STEAM_COMPAT_DATA_PATH=/prefixes/play\0LC_ALL=C\0",
            ),
            wine: PathBuf::from("/runners/proton/files/bin/wine"),
        };
        let mut caller = BTreeMap::new();
        caller.insert("APOGEE_GAME_PID".to_owned(), "4242".to_owned());
        caller.insert("WINEDLLOVERRIDES".to_owned(), "mscoree=b".to_owned());
        let spec = CompanionSpec::in_prefix(
            "/prefixes/play/pfx/drive_c/Apogee/ACT/act.exe",
            vec!["-portable".to_owned()],
            &prefix,
        )
        .env(caller)
        .working_dir("/prefixes/play/pfx/drive_c/Apogee/ACT")
        .joining(4242, None);

        let command = joined_command(Path::new("/usr/bin/nsenter"), &container, &spec);
        let std = command.as_std();

        assert_eq!(std.get_program(), "/usr/bin/nsenter");
        let args: Vec<_> = std.get_args().map(|a| a.to_string_lossy()).collect();
        assert_eq!(
            args,
            [
                "--target=4242",
                "--user",
                "--mount",
                "--preserve-credentials",
                "--wd=/prefixes/play/pfx/drive_c/Apogee/ACT",
                "--",
                "/runners/proton/files/bin/wine",
                "/prefixes/play/pfx/drive_c/Apogee/ACT/act.exe",
                "-portable",
            ]
        );
        let env: BTreeMap<String, Option<String>> = std
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let set = |key: &str| env.get(key).cloned().flatten();
        assert_eq!(set("WINEPREFIX").as_deref(), Some("/prefixes/play/pfx"));
        assert_eq!(set("WINEFSYNC").as_deref(), Some("1"));
        assert_eq!(set("APOGEE_GAME_PID").as_deref(), Some("4242"));
        assert_eq!(
            set("STEAM_COMPAT_DATA_PATH").as_deref(),
            Some("/prefixes/play")
        );
        assert_eq!(set("LC_ALL").as_deref(), Some("C"));
        assert_eq!(
            set("WINEDLLOVERRIDES").as_deref(),
            Some("d3d11=n;mscoree=b")
        );
        for dropped in [
            "WINESERVERSOCKET",
            "LD_PRELOAD",
            "MANGOHUD",
            "DXVK_HUD",
            "DRI_PRIME",
            "__NV_PRIME_RENDER_OFFLOAD",
            "UMU_CONTAINER_NSENTER",
            "DALAMUD_RUNTIME",
            "DOTNET_ROOT",
            "MY_GAME_TWEAK",
        ] {
            assert_eq!(set(dropped), None, "{dropped} reached the companion");
        }
        // Not the runner's launcher variables either: nothing here goes through umu.
        assert_eq!(set("PROTONPATH"), None);
        assert_eq!(set("GAMEID"), None);
    }

    /// A container's wine that is an absolute link is followed inside the container's root: what the
    /// link names on the host is not what the container has there.
    #[test]
    fn a_link_inside_a_container_is_followed_against_its_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("files/bin")).expect("bin");
        std::fs::create_dir_all(root.join("real")).expect("real");
        std::fs::write(root.join("real/wine"), b"").expect("wine");
        std::os::unix::fs::symlink("/real/wine", root.join("files/bin/wine")).expect("link");
        // A link to something only the host has: a file that exists here and not under the root.
        let host_only = dir.path().join("host-only");
        std::fs::write(&host_only, b"").expect("host file");
        std::fs::create_dir_all(root.join("other/bin")).expect("other");
        std::os::unix::fs::symlink(&host_only, root.join("other/bin/wine")).expect("link");
        std::os::unix::fs::symlink("loop", root.join("loop")).expect("loop");

        assert!(is_file_in_root(root, Path::new("/files/bin/wine")));
        assert!(is_file_in_root(
            root,
            Path::new("/files/bin/../../real/wine")
        ));
        assert!(!is_file_in_root(root, Path::new("/other/bin/wine")));
        assert!(!is_file_in_root(root, Path::new("/loop")));
        assert!(!is_file_in_root(root, Path::new("/files/bin")));
    }

    /// An entry refused by the kernel is said as the container being unreachable, not left for the
    /// program's start to fail with the same exit status the program could give as its own answer.
    #[test]
    fn a_refused_entry_is_the_container_unreachable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = |name: &str, code: i32| {
            let path = dir.path().join(name);
            std::fs::write(
                &path,
                format!("#!/bin/sh\n[ \"$1\" = {PROBE} ] && exit 0\nexit {code}\n"),
            )
            .expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            wait_until_runnable(&path);
            path
        };
        let container = Container {
            pid: 4242,
            env: Vec::new(),
            wine: PathBuf::from("/runners/proton/files/bin/wine"),
        };
        let spec = CompanionSpec::host("/prefix/drive_c/act.exe", Vec::new());

        assert!(check_entry(&fake("entered", 0), &container, &spec).is_ok());
        assert!(matches!(
            check_entry(&fake("refused", 1), &container, &spec),
            Err(RuntimeError::ContainerUnreachable { pid: 4242, .. })
        ));
        assert!(matches!(
            check_entry(&dir.path().join("absent"), &container, &spec),
            Err(RuntimeError::ContainerUnreachable { .. })
        ));
    }

    /// A pid that now belongs to a process started after the one meant is not entered.
    #[test]
    fn a_reused_pid_is_not_entered() {
        let me = std::process::id().cast_signed();
        let err = Container::read(Join {
            pid: me,
            started: Some(1),
        });
        assert!(
            matches!(
                err,
                Err(RuntimeError::ContainerUnreachable {
                    reason: "its pid now belongs to another process",
                    ..
                })
            ),
            "{err:?}"
        );
    }

    /// The wine a game runs under is found from the binary its process runs, a few directories
    /// under the build's root in either layout a wine build ships.
    #[test]
    fn the_wine_beside_a_game_process_is_found_from_its_executable() {
        let root = "/runners/proton/files";
        let present = |path: &Path| path == Path::new("/runners/proton/files/bin/wine");
        for exe in [
            "/runners/proton/files/bin/wine64-preloader",
            "/runners/proton/files/lib/wine/x86_64-unix/wine",
        ] {
            assert_eq!(
                wine_beside(Path::new(exe), present),
                Some(PathBuf::from(format!("{root}/bin/wine"))),
                "{exe}"
            );
        }
        assert_eq!(wine_beside(Path::new("/usr/bin/sleep"), present), None);
    }
}
