//! Building the launch command for a runner (`umu-run` for Proton, or plain wine).

use std::path::{Path, PathBuf};

use tokio::process::Command;

use crate::catalog::RunnerKind;
use crate::error::{HostTool, RuntimeError};
use crate::flatpak::{Confinement, check_sandbox_tool, on_path};
use crate::plan::{LaunchPlan, Prefix};

/// The umu `GAMEID` every launch uses: the Steam Linux Runtime environment with no per-title protonfix
/// (no fix is keyed to `apogee`) and no Steam identity. Proton names every window in the container
/// after it (`steam_app_apogee`), which is the class the desktop matches the game's task by. A numeric
/// id would either collide with a real Steam app or, as `0`, share its class with every other game
/// launched the same way.
pub(crate) const DEFAULT_GAMEID: &str = "umu-apogee";

/// Programs that give what they run the FHS layout (`/usr/bin`, `/usr/lib`) a host without one lacks,
/// in the order they are tried.
///
/// umu's container is pressure-vessel, which starts by running `true` from the host's `/usr/bin` and
/// takes the host's graphics stack from `/usr/lib`. On a host laid out otherwise (NixOS) it dies before
/// Proton starts, so the managed `umu-run` has to run inside one of these.
const FHS_WRAPPERS: &[&str] = &["steam-run"];

/// The file whose absence marks a host without the FHS layout umu's container needs: the first thing
/// pressure-vessel runs.
const FHS_PROBE: &str = "/usr/bin/true";

/// Candidate relative paths to a runner's `wine` binary, most-specific first.
const WINE_CANDIDATES: &[&str] = &[
    "bin/wine64",
    "bin/wine",
    "files/bin/wine64",
    "files/bin/wine",
];
/// Candidate relative paths to a runner's `wineserver`.
const WINESERVER_CANDIDATES: &[&str] = &["bin/wineserver", "files/bin/wineserver"];

/// The runner's `wine` binary, or `None` if the layout has none where expected.
pub(crate) fn find_wine(runner_dir: &Path) -> Option<PathBuf> {
    find_binary(runner_dir, WINE_CANDIDATES)
}

/// The program that runs things inside a prefix, with whatever has to run it.
///
/// Usually one binary: `umu-run` or the runner's own `wine`. On a host without the FHS layout umu's
/// container needs, `umu-run` runs inside a wrapper that provides one, so the wrapper comes first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Launcher {
    wrapper: Option<PathBuf>,
    program: PathBuf,
}

impl Launcher {
    /// A launcher that is the program alone.
    pub(crate) fn plain(program: PathBuf) -> Self {
        Self {
            wrapper: None,
            program,
        }
    }

    /// A launcher that runs `program` inside `wrapper`.
    pub(crate) fn wrapped(wrapper: PathBuf, program: PathBuf) -> Self {
        Self {
            wrapper: Some(wrapper),
            program,
        }
    }

    /// The command that runs this launcher, ready for the program to run and its arguments.
    ///
    /// A wrapped launcher starts in `/`. The wrapper changes into the caller's working directory
    /// inside the layout it builds, which does not carry every host directory (`steam-run` mounts its
    /// own `/tmp`), so a caller started from one of those would fail before umu ran. A caller that
    /// needs a working directory sets one afterwards, which replaces this.
    pub(crate) fn command(&self) -> Command {
        match &self.wrapper {
            Some(wrapper) => {
                let mut command = Command::new(wrapper);
                command.arg(&self.program);
                command.current_dir("/");
                command
            }
            None => Command::new(&self.program),
        }
    }

    /// The launcher as the leading words of an argv.
    pub(crate) fn argv(&self) -> Vec<String> {
        self.wrapper
            .iter()
            .chain(std::iter::once(&self.program))
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    }

    /// Whether a wrapper runs the program, which decides the working directory a command needs.
    pub(crate) fn is_wrapped(&self) -> bool {
        self.wrapper.is_some()
    }
}

/// What runs a program inside `prefix`: `umu-run` for a Proton runner, the runner's own `wine`
/// otherwise.
///
/// `umu` is the already-resolved umu launcher, or the tool that kept one from resolving. It is
/// consulted only for a Proton runner.
///
/// # Errors
///
/// [`RuntimeError::MissingHostTool`] naming the tool in `umu` when a Proton runner has no usable
/// `umu-run`, or [`HostTool::Wine`] when the runner directory holds no `wine` binary.
pub(crate) fn prefix_launcher(
    prefix: &Prefix,
    umu: Result<&Launcher, HostTool>,
) -> Result<Launcher, RuntimeError> {
    let runner = prefix.runner();
    match runner.kind() {
        RunnerKind::ProtonUmu => umu
            .cloned()
            .map_err(|tool| RuntimeError::MissingHostTool { tool }),
        RunnerKind::Wine | RunnerKind::Custom => find_binary(runner.dir(), WINE_CANDIDATES)
            .map(Launcher::plain)
            .ok_or(RuntimeError::MissingHostTool {
                tool: HostTool::Wine,
            }),
    }
}

/// Set the variables that place a program in `prefix`.
pub(crate) fn prefix_env(cmd: &mut Command, prefix: &Prefix) {
    cmd.env("WINEPREFIX", prefix.path());
    if prefix.runner().kind() == RunnerKind::ProtonUmu {
        cmd.env("GAMEID", DEFAULT_GAMEID);
        cmd.env("PROTONPATH", prefix.runner().dir());
    }
}

/// Build the process command for `plan`, which must carry a prefix.
///
/// `umu` is the already-resolved umu launcher for a Proton runner. The whole invocation runs on
/// one side of a sandbox boundary and that side is the sandbox, so `confinement` decides nothing
/// about composition here. What it does decide is whether the outermost wrapper is pre-flighted:
/// inside a sandbox, a wrapper the build does not ship fails as itself rather than as an `ENOENT`
/// naming a path the user has never seen.
///
/// # Errors
///
/// [`RuntimeError::InvalidLaunchPlan`] if the plan names no prefix, or if the assembled argv is
/// empty. [`RuntimeError::MissingHostTool`] if the runner's launcher cannot be resolved, or if the
/// outermost wrapper is one a confined build does not carry.
pub(crate) fn build_command(
    plan: &LaunchPlan,
    umu: Result<&Launcher, HostTool>,
    confinement: &Confinement,
) -> Result<Command, RuntimeError> {
    let prefix = plan.prefix().ok_or(RuntimeError::InvalidLaunchPlan {
        reason: "launch plan has no prefix",
    })?;
    // The runner invocation: the launcher binary, the program, whatever an injectable inserted, then
    // the opaque args. The inserted tokens go before the argument string rather than after it, because
    // that string is the game's own single argument: anything appended would be read by the game
    // rather than by the loader that asked for it.
    let launcher = prefix_launcher(prefix, umu)?;
    let mut invocation: Vec<String> = launcher.argv();
    invocation.push(plan.program().to_owned());
    invocation.extend(plan.inserted_args().iter().cloned());
    if !plan.args().is_empty() {
        invocation.push(plan.args().to_owned());
    }

    // Wrappers (gamescope/gamemode/...) wrap the whole invocation.
    let mut argv: Vec<String> = Vec::with_capacity(plan.wrappers().len() + invocation.len());
    argv.extend(plan.wrappers().iter().cloned());
    argv.extend(invocation);

    // Unreachable as the argv is assembled above, which always starts with the launcher; kept so the
    // split has an answer that is not a panic if a later change makes the wrappers the only source.
    let (exe, rest) = argv.split_first().ok_or(RuntimeError::InvalidLaunchPlan {
        reason: "empty launch command",
    })?;
    check_sandbox_tool(confinement, exe)?;
    let mut cmd = Command::new(exe);
    cmd.args(rest);
    apply_env(&mut cmd, plan, prefix);
    if let Some(working_dir) = plan.working_dir() {
        cmd.current_dir(working_dir);
    } else if launcher.is_wrapped() {
        // See [`Launcher::command`]: the wrapper cannot enter every directory this process might
        // have been started from.
        cmd.current_dir("/");
    }
    cmd.kill_on_drop(false);
    Ok(cmd)
}

/// Kill everything in a prefix: the separate, explicit broad stop.
///
/// # Errors
///
/// [`RuntimeError::MissingHostTool`] if the tool that performs the stop cannot be resolved, and
/// [`RuntimeError::Spawn`] if it cannot be run.
pub(crate) async fn kill_prefix(
    prefix: &Prefix,
    umu: Result<&Launcher, HostTool>,
) -> Result<(), RuntimeError> {
    let mut cmd = kill_command(prefix, umu)?;
    // A non-zero status (nothing to kill) is not an error.
    cmd.status().await.map_err(|source| RuntimeError::Spawn {
        program: prefix.runner().name().to_owned(),
        source,
    })?;
    Ok(())
}

/// Compose the broad-stop command for `prefix`: `wineserver -k` for a wine runner, `wineboot -k`
/// through umu for a Proton one.
///
/// # Errors
///
/// [`RuntimeError::MissingHostTool`] naming the tool in `umu` when a Proton runner has no usable
/// `umu-run`, or [`HostTool::Wine`] when the runner directory holds no `wineserver`.
fn kill_command(
    prefix: &Prefix,
    umu: Result<&Launcher, HostTool>,
) -> Result<Command, RuntimeError> {
    let runner = prefix.runner();
    match runner.kind() {
        RunnerKind::ProtonUmu => {
            let mut cmd = umu
                .map_err(|tool| RuntimeError::MissingHostTool { tool })?
                .command();
            // `wineboot -k`, not `wineserver -k`: umu runs a program inside the prefix, and bare
            // `wineserver` does not resolve there (it exits nonzero having killed nothing).
            cmd.arg("wineboot").arg("-k");
            // The prefix root, never `<prefix>/pfx`: umu owns that relocation, and handing it the
            // relocated path makes it nest another one (leaving a `pfx -> .` loop behind).
            cmd.env("WINEPREFIX", prefix.path());
            cmd.env("GAMEID", DEFAULT_GAMEID);
            cmd.env("PROTONPATH", runner.dir());
            // Join the container a session is still running in, when there is one, so the stop
            // reaches it. A stop started in a fresh container would instead wait on that session's
            // wine server before running, which is the opposite of stopping it. With no such
            // container umu starts one as before.
            cmd.env("UMU_CONTAINER_NSENTER", "1");
            Ok(cmd)
        }
        RunnerKind::Wine | RunnerKind::Custom => {
            let wineserver = find_binary(runner.dir(), WINESERVER_CANDIDATES).ok_or(
                RuntimeError::MissingHostTool {
                    tool: HostTool::Wine,
                },
            )?;
            let mut cmd = Command::new(wineserver);
            cmd.arg("-k");
            cmd.env("WINEPREFIX", prefix.path());
            Ok(cmd)
        }
    }
}

/// Set the launch environment: prefix and runner variables first, then the plan's own, merged last so
/// they win. The plan's variables are already resolved (synchronization, graphics, the user's
/// overrides), so nothing is decided here.
fn apply_env(cmd: &mut Command, plan: &LaunchPlan, prefix: &Prefix) {
    prefix_env(cmd, prefix);
    for (key, value) in plan.env() {
        cmd.env(key, value);
    }
}

/// The first existing file among `root/<candidate>`.
fn find_binary(root: &Path, candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(|c| root.join(c))
        .find(|p| p.is_file())
}

/// Resolve how this host runs `umu-run`.
///
/// A managed install under `tools_dir` first, else one on `PATH`. On a host without the FHS layout
/// umu's container needs, the managed install runs inside an FHS wrapper when one is on `PATH`;
/// failing that, a `PATH` `umu-run` is taken as the one the host packaged to work there (nixpkgs
/// ships it already wrapped).
///
/// # Errors
///
/// [`HostTool::FhsWrapper`] on a host without the FHS layout where only the managed umu is present,
/// which would fail inside its container with no word of why, and [`HostTool::Umu`] where there is no
/// `umu-run` at all.
pub(crate) fn resolve_umu(tools_dir: &Path) -> Result<Launcher, HostTool> {
    choose_umu(
        managed_umu(tools_dir),
        Path::new(FHS_PROBE).is_file(),
        || FHS_WRAPPERS.iter().find_map(|name| on_path(name)),
        // Inside a sandbox this is the sandbox's `PATH`, which is the right answer: a host umu-run
        // would start the game on the far side of the boundary supervision cannot read across.
        || on_path("umu-run"),
    )
}

/// The choice [`resolve_umu`] makes, given what it found. The two lookups on `PATH` run only when the
/// choice needs them.
fn choose_umu(
    managed: Option<PathBuf>,
    host_is_fhs: bool,
    wrapper: impl FnOnce() -> Option<PathBuf>,
    on_path: impl FnOnce() -> Option<PathBuf>,
) -> Result<Launcher, HostTool> {
    if host_is_fhs {
        return managed
            .or_else(on_path)
            .map(Launcher::plain)
            .ok_or(HostTool::Umu);
    }
    // The managed umu stays first even here: it is the pinned, verified one, and wrapping it keeps
    // the umu every other host runs.
    if let Some(managed) = &managed
        && let Some(wrapper) = wrapper()
    {
        return Ok(Launcher::wrapped(wrapper, managed.clone()));
    }
    if let Some(packaged) = on_path() {
        return Ok(Launcher::plain(packaged));
    }
    Err(if managed.is_some() {
        HostTool::FhsWrapper
    } else {
        HostTool::Umu
    })
}

/// A managed `umu-run` under `tools_dir`.
fn managed_umu(tools_dir: &Path) -> Option<PathBuf> {
    if let Ok(entries) = std::fs::read_dir(tools_dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("umu-launcher")
            {
                for candidate in ["umu-run", "bin/umu-run"] {
                    let path = entry.path().join(candidate);
                    if path.is_file() {
                        return Some(path);
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::plan::{Prefix, RunnerHandle};

    /// A working directory the plan carries reaches the spawned command, which is what makes the game
    /// resolve its data paths relative to its own install directory.
    #[test]
    fn build_command_sets_the_working_directory() {
        let tmp = tempfile::tempdir().unwrap();

        // A custom runner needs a resolvable `wine` binary for the command to build.
        let runner_dir = tmp.path().join("runner");
        std::fs::create_dir_all(runner_dir.join("bin")).unwrap();
        let wine = runner_dir.join("bin/wine");
        std::fs::write(&wine, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o755)).unwrap();

        let working = tmp.path().join("game");
        std::fs::create_dir_all(&working).unwrap();

        let runner = RunnerHandle::new(runner_dir, RunnerKind::Custom, "test", "custom");
        let prefix = Prefix::new(tmp.path().join("prefix"), runner);
        let plan = LaunchPlan::new("ffxiv_dx11.exe", "", BTreeMap::new())
            .in_prefix(&prefix)
            .in_directory(&working);

        let cmd = build_command(&plan, Err(HostTool::Umu), &Confinement::default()).unwrap();
        assert_eq!(cmd.as_std().get_current_dir(), Some(working.as_path()));
    }

    /// Through umu the broad stop must be `wineboot -k` against the prefix *root*. `wineserver -k`
    /// does not resolve as a program inside the prefix, and `<prefix>/pfx` makes umu nest a second
    /// relocation; either way the stop exits nonzero having killed nothing.
    #[test]
    fn kill_command_runs_wineboot_against_the_umu_prefix_root() {
        let tmp = tempfile::tempdir().unwrap();
        let prefix_dir = tmp.path().join("prefix");
        let runner = RunnerHandle::new(
            tmp.path().join("runner"),
            RunnerKind::ProtonUmu,
            "GE-Proton",
            "11-1",
        );
        let prefix = Prefix::new(prefix_dir.clone(), runner);

        let cmd = kill_command(
            &prefix,
            Ok(&Launcher::plain(PathBuf::from("/usr/bin/umu-run"))),
        )
        .unwrap();
        let args: Vec<_> = cmd.as_std().get_args().collect();
        assert_eq!(args, ["wineboot", "-k"]);
        let wineprefix = cmd
            .as_std()
            .get_envs()
            .find(|(k, _)| *k == "WINEPREFIX")
            .and_then(|(_, v)| v)
            .unwrap();
        assert_eq!(Path::new(wineprefix), prefix_dir);
    }

    /// A plan that names no directory leaves the child inheriting the launcher's own, rather than
    /// being given a default this crate invented.
    #[test]
    fn build_command_leaves_the_working_directory_unset_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let runner_dir = tmp.path().join("runner");
        std::fs::create_dir_all(runner_dir.join("bin")).unwrap();
        let wine = runner_dir.join("bin/wine");
        std::fs::write(&wine, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o755)).unwrap();

        let runner = RunnerHandle::new(runner_dir, RunnerKind::Custom, "test", "custom");
        let prefix = Prefix::new(tmp.path().join("prefix"), runner);
        let plan = LaunchPlan::new("ffxiv_dx11.exe", "", BTreeMap::new()).in_prefix(&prefix);

        let cmd = build_command(&plan, Err(HostTool::Umu), &Confinement::default()).unwrap();
        assert_eq!(cmd.as_std().get_current_dir(), None);
    }

    /// A loader's own flags go between the program and the argument string. Appending them instead
    /// would hand them to the game, which parses that string itself and would see the loader's flags
    /// as its own; the loader would see none of them.
    #[test]
    fn inserted_args_land_between_the_program_and_the_argument_string() {
        let tmp = tempfile::tempdir().unwrap();
        let runner_dir = tmp.path().join("runner");
        std::fs::create_dir_all(runner_dir.join("bin")).unwrap();
        let wine = runner_dir.join("bin/wine");
        std::fs::write(&wine, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o755)).unwrap();

        let runner = RunnerHandle::new(runner_dir, RunnerKind::Custom, "test", "custom");
        let prefix = Prefix::new(tmp.path().join("prefix"), runner);
        let mut plan = LaunchPlan::new("/loader/Injector.exe", "//**sqex0003**//", BTreeMap::new())
            .in_prefix(&prefix);
        plan.set_inserted_args(vec!["launch".to_owned(), "--mode=inject".to_owned()]);

        let cmd = build_command(&plan, Err(HostTool::Umu), &Confinement::default()).unwrap();
        let args: Vec<_> = cmd.as_std().get_args().collect();
        assert_eq!(
            args,
            [
                "/loader/Injector.exe",
                "launch",
                "--mode=inject",
                "//**sqex0003**//"
            ],
            "the loader's flags belong ahead of the game's own argument"
        );
    }

    /// Inside a sandbox a wrapper the build does not ship is named, and the launch it would have
    /// wrapped is refused before anything starts. The runner underneath it is an absolute path the
    /// caller already resolved, so the same pre-flight leaves an unwrapped launch alone.
    #[test]
    fn a_confined_launch_names_the_wrapper_its_sandbox_does_not_carry() {
        let tmp = tempfile::tempdir().unwrap();
        let runner_dir = tmp.path().join("runner");
        std::fs::create_dir_all(runner_dir.join("bin")).unwrap();
        let wine = runner_dir.join("bin/wine");
        std::fs::write(&wine, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o755)).unwrap();

        let runner = RunnerHandle::new(runner_dir, RunnerKind::Custom, "test", "custom");
        let prefix = Prefix::new(tmp.path().join("prefix"), runner);
        let confined = Confinement {
            flatpak: true,
            host_spawn: Some(PathBuf::from("/usr/bin/flatpak-spawn")),
        };

        // `gamescope` is not in any Flatpak runtime, so a sandbox that did not bundle it resolves
        // nothing. The name is pinned in the matrix precisely so this failure can be told apart from
        // the program itself refusing to start.
        let wrapped = LaunchPlan::new("ffxiv_dx11.exe", "", BTreeMap::new())
            .in_prefix(&prefix)
            .with_wrappers(vec!["gamescope".to_owned(), "--".to_owned()]);
        let err = build_command(&wrapped, Err(HostTool::Umu), &confined)
            .expect_err("a wrapper the sandbox does not carry is not a launch");
        assert!(
            matches!(
                err,
                RuntimeError::MissingHostTool {
                    tool: HostTool::Gamescope
                }
            ),
            "{err:?}"
        );

        let plain = LaunchPlan::new("ffxiv_dx11.exe", "", BTreeMap::new()).in_prefix(&prefix);
        build_command(&plain, Err(HostTool::Umu), &confined)
            .expect("the runner is a resolved path, not a name to vet");
    }

    /// Nothing is inserted unless an injectable asked for it, and the supervised process defaults to
    /// the program itself.
    #[test]
    fn a_plan_nobody_touched_inserts_nothing_and_names_no_other_process() {
        let plan = LaunchPlan::new("ffxiv_dx11.exe", "", BTreeMap::new());
        assert!(plan.inserted_args().is_empty());
        assert_eq!(plan.supervised(), None);
    }

    /// On an FHS host nothing changes: the managed umu, else the one on `PATH`, run as themselves,
    /// and no wrapper is looked for.
    #[test]
    fn an_fhs_host_runs_umu_unwrapped() {
        let managed = PathBuf::from("/tools/umu-launcher-1.4.1/umu-run");
        let packaged = PathBuf::from("/usr/bin/umu-run");
        let no_wrapper_wanted = || -> Option<PathBuf> { panic!("an FHS host needs no wrapper") };

        assert_eq!(
            choose_umu(Some(managed.clone()), true, no_wrapper_wanted, || Some(
                packaged.clone()
            )),
            Ok(Launcher::plain(managed))
        );
        assert_eq!(
            choose_umu(None, true, no_wrapper_wanted, || Some(packaged.clone())),
            Ok(Launcher::plain(packaged))
        );
        assert_eq!(
            choose_umu(None, true, no_wrapper_wanted, || None),
            Err(HostTool::Umu)
        );
    }

    /// Without the FHS layout the managed umu runs inside the wrapper, ahead of a packaged one, so
    /// the pinned umu is still the one that runs.
    #[test]
    fn a_host_without_fhs_wraps_the_managed_umu() {
        let managed = PathBuf::from("/tools/umu-launcher-1.4.1/umu-run");
        let wrapper = PathBuf::from("/run/current-system/sw/bin/steam-run");
        let chosen = choose_umu(
            Some(managed.clone()),
            false,
            || Some(wrapper.clone()),
            || Some(PathBuf::from("/run/current-system/sw/bin/umu-run")),
        );
        assert_eq!(chosen, Ok(Launcher::wrapped(wrapper, managed)));
    }

    /// With no wrapper, a `PATH` umu is the one the host packaged to work there; with neither, the
    /// failure names what is missing rather than letting umu's container die unexplained.
    #[test]
    fn a_host_without_fhs_and_without_a_wrapper_falls_back_or_says_so() {
        let managed = PathBuf::from("/tools/umu-launcher-1.4.1/umu-run");
        let packaged = PathBuf::from("/run/current-system/sw/bin/umu-run");

        assert_eq!(
            choose_umu(
                Some(managed.clone()),
                false,
                || None,
                || Some(packaged.clone())
            ),
            Ok(Launcher::plain(packaged))
        );
        assert_eq!(
            choose_umu(Some(managed), false, || None, || None),
            Err(HostTool::FhsWrapper)
        );
        assert_eq!(
            choose_umu(None, false, || None, || None),
            Err(HostTool::Umu)
        );
    }

    /// A wrapped umu puts the wrapper first and starts in `/`, which every wrapper can enter, unless
    /// the plan names its own directory.
    #[test]
    fn a_wrapped_umu_leads_the_argv_and_starts_somewhere_the_wrapper_can_enter() {
        let tmp = tempfile::tempdir().unwrap();
        let runner = RunnerHandle::new(
            tmp.path().join("runner"),
            RunnerKind::ProtonUmu,
            "GE-Proton",
            "11-2",
        );
        let prefix = Prefix::new(tmp.path().join("prefix"), runner);
        let umu = Launcher::wrapped(
            PathBuf::from("/bin/steam-run"),
            PathBuf::from("/tools/umu-run"),
        );

        let plan = LaunchPlan::new("ffxiv_dx11.exe", "", BTreeMap::new()).in_prefix(&prefix);
        let cmd = build_command(&plan, Ok(&umu), &Confinement::default()).unwrap();
        assert_eq!(cmd.as_std().get_program(), "/bin/steam-run");
        let args: Vec<_> = cmd.as_std().get_args().collect();
        assert_eq!(args, ["/tools/umu-run", "ffxiv_dx11.exe"]);
        assert_eq!(cmd.as_std().get_current_dir(), Some(Path::new("/")));

        let game = tmp.path().join("game");
        let plan = plan.in_directory(&game);
        let cmd = build_command(&plan, Ok(&umu), &Confinement::default()).unwrap();
        assert_eq!(cmd.as_std().get_current_dir(), Some(game.as_path()));

        let stop = kill_command(&prefix, Ok(&umu)).unwrap();
        assert_eq!(stop.as_std().get_program(), "/bin/steam-run");
        let args: Vec<_> = stop.as_std().get_args().collect();
        assert_eq!(args, ["/tools/umu-run", "wineboot", "-k"]);
        assert_eq!(stop.as_std().get_current_dir(), Some(Path::new("/")));
    }
}
