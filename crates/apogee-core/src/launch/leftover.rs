//! The game session a launch leaves behind it, found and ended by its process tree.
//!
//! A companion that outlives its game, or a launcher that dies mid-session, can leave the game's
//! container running. Asking wine to end it is not enough: `wineboot -k` closes ordinary windows but
//! not every program, and under umu each container has a private `/tmp`, so a second launch cannot
//! even reach the first one's wine server and starts another on the same prefix. What every
//! namespace can see is the process tree (parent links in `/proc/<pid>/stat` are world-readable) and
//! what the kernel lets one user do to their own processes anywhere (signal them). So each launch
//! records the root of the game's tree, with its start time so a reused pid is never mistaken for it,
//! and the next launch ends that tree when it is still alive and the game is not.

use std::path::{Path, PathBuf};
use std::time::Duration;

fn record_path(prefix: &Path) -> PathBuf {
    prefix.join("apogee-session")
}

/// The fields of `/proc/<pid>/stat` after the command name, which may itself hold spaces and parens.
fn stat_fields(pid: i32) -> Option<Vec<String>> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    Some(rest.split_whitespace().map(str::to_owned).collect())
}

fn parent(pid: i32) -> Option<i32> {
    stat_fields(pid)?.get(1)?.parse().ok()
}

/// When the process started, in clock ticks since boot: with the pid, an identity no reuse can fake.
fn start_time(pid: i32) -> Option<u64> {
    stat_fields(pid)?.get(19)?.parse().ok()
}

/// The ancestor of `game_pid` this launcher spawned: the root of everything the launch started.
fn launch_root(game_pid: i32, launcher_pid: i32) -> Option<i32> {
    let mut current = game_pid;
    for _ in 0..64 {
        let up = parent(current)?;
        if up == launcher_pid {
            return Some(current);
        }
        if up <= 1 {
            return None;
        }
        current = up;
    }
    None
}

/// Record the root of the launch that started `game_pid` in `prefix`. Best effort: without a record
/// the next launch falls back to asking wine.
pub(crate) fn record(prefix: &Path, game_pid: i32) {
    let Some(root) = launch_root(game_pid, std::process::id().cast_signed()) else {
        return;
    };
    let Some(started) = start_time(root) else {
        return;
    };
    if let Err(error) = std::fs::write(record_path(prefix), format!("{root} {started}\n")) {
        tracing::warn!(%error, "the game session was not recorded");
    }
}

/// The recorded root, when it is still the same live process.
fn live_root(prefix: &Path) -> Option<i32> {
    let text = std::fs::read_to_string(record_path(prefix)).ok()?;
    let mut parts = text.split_whitespace();
    let pid: i32 = parts.next()?.parse().ok()?;
    let started: u64 = parts.next()?.parse().ok()?;
    // A zombie has ended; it only waits for its parent to collect it.
    let running = stat_fields(pid).is_some_and(|f| f.first().is_some_and(|state| state != "Z"));
    (pid > 1 && running && start_time(pid) == Some(started)).then_some(pid)
}

/// `root` and every process below it.
fn tree(root: i32) -> Vec<i32> {
    let mut parents: Vec<(i32, i32)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
                && let Some(up) = parent(pid)
            {
                parents.push((pid, up));
            }
        }
    }
    let mut found = vec![root];
    let mut index = 0;
    while let Some(&current) = found.get(index) {
        found.extend(
            parents
                .iter()
                .filter(|&&(_, up)| up == current)
                .map(|&(pid, _)| pid),
        );
        index += 1;
    }
    found
}

fn signal(pids: &[i32], signal: rustix::process::Signal) {
    for &pid in pids {
        if let Some(pid) = rustix::process::Pid::from_raw(pid) {
            let _ = rustix::process::kill_process(pid, signal);
        }
    }
}

/// The host pid of the game in the session recorded in `prefix`, while that session and the game in
/// it are running.
///
/// Found by the process tree rather than by the game's install, because the tree is what every
/// namespace can read: from inside a container, or an FHS environment such as NixOS's, the game's
/// working directory is unreadable and its command line holds a wine drive path.
pub(crate) fn session_game(prefix: &Path) -> Option<i32> {
    let root = live_root(prefix)?;
    tree(root).into_iter().find(|&pid| {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .is_ok_and(|name| name.trim_end() == "ffxiv_dx11.exe")
            && stat_fields(pid).is_some_and(|f| f.first().is_some_and(|state| state != "Z"))
    })
}

/// The host pid of a process in the session recorded in `prefix` that is running `program`, a path
/// under the prefix's `C:`.
///
/// Matched on the process's own first argument, in either spelling a runner leaves there: the host
/// path, or the Windows one under `C:`. Separators and case are folded, as Windows paths are
/// case-insensitive. Scoped to the session's tree, which every namespace can read, so it answers
/// where reading the process's environment for its prefix cannot.
pub(crate) fn session_runs(prefix: &Path, drive_c: &Path, program: &Path) -> Option<i32> {
    let root = live_root(prefix)?;
    tree(root).into_iter().find(|&pid| {
        std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|raw| {
            raw.split(|&byte| byte == 0)
                .next()
                .is_some_and(|first| names(&String::from_utf8_lossy(first), drive_c, program))
        })
    })
}

/// Whether a process's first argument `first` names `program`, in its host or its `C:` spelling.
fn names(first: &str, drive_c: &Path, program: &Path) -> bool {
    let fold = |text: &str| text.replace('\\', "/").to_lowercase();
    let folded = fold(first);
    if folded == fold(&program.to_string_lossy()) {
        return true;
    }
    if program
        .strip_prefix(drive_c)
        .is_ok_and(|rest| folded == fold(&format!("c:/{}", rest.to_string_lossy())))
    {
        return true;
    }
    // A host spelling through a link, such as a prefix's `pfx` link to itself.
    std::fs::canonicalize(first)
        .ok()
        .zip(std::fs::canonicalize(program).ok())
        .is_some_and(|(a, b)| a == b)
}

/// End the recorded session in `prefix`, when it is still running. Returns whether there was one.
///
/// Never while the game is in it: a session with a live game is someone's game being played, not
/// something left behind, however the caller came to think the game had gone.
pub(crate) async fn end_recorded(prefix: &Path) -> bool {
    let Some(root) = live_root(prefix) else {
        return false;
    };
    if session_game(prefix).is_some() {
        tracing::info!(root, "the recorded session still runs the game; leaving it");
        return false;
    }
    tracing::info!(root, "ending the session a previous launch left running");
    signal(&tree(root), rustix::process::Signal::TERM);
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if live_root(prefix).is_none() {
            return true;
        }
    }
    signal(&tree(root), rustix::process::Signal::KILL);
    true
}

/// A game session recorded in a prefix, as a launch leaves one: a process tree with a process named
/// as the game in it, its root written to the prefix's record. The tree is ended when this is dropped.
#[cfg(test)]
pub(crate) struct RecordedGame {
    root: std::process::Child,
    _script: tempfile::TempDir,
}

#[cfg(test)]
impl RecordedGame {
    /// Start one and record it in `prefix`, which is created if it is not there. Returns once the game
    /// can be found in the session.
    pub(crate) async fn start(prefix: &Path) -> Self {
        let script = tempfile::tempdir().unwrap();
        // A script, so the process carries the game's name whatever the system's `sleep` is built
        // as; it stays the script's own process because something follows the sleep.
        let shell = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|dir| dir.join("sh"))
            .find(|path| path.is_file())
            .unwrap();
        let game = script.path().join("ffxiv_dx11.exe");
        std::fs::write(&game, format!("#!{}\nsleep 30\ntrue\n", shell.display())).unwrap();
        std::fs::set_permissions(&game, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let root = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("'{}' & wait", game.display()))
            .spawn()
            .unwrap();
        let recorded = Self {
            root,
            _script: script,
        };
        let root_pid = recorded.root_pid();
        std::fs::create_dir_all(prefix).unwrap();
        for _ in 0..50 {
            if let Some(started) = start_time(root_pid) {
                std::fs::write(record_path(prefix), format!("{root_pid} {started}\n")).unwrap();
                if session_game(prefix).is_some() {
                    return recorded;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the recorded game never came up");
    }

    pub(crate) fn root_pid(&self) -> i32 {
        self.root.id().cast_signed()
    }
}

#[cfg(test)]
impl Drop for RecordedGame {
    fn drop(&mut self) {
        signal(&tree(self.root_pid()), rustix::process::Signal::KILL);
        let _ = self.root.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A recorded session is ended with everything under it, and a record naming a process that has
    /// since gone, or a reused pid, ends nothing.
    #[tokio::test]
    async fn a_recorded_tree_is_ended_and_a_stale_record_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        // A root with a child of its own, standing in for umu and the programs under it.
        let mut root = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .spawn()
            .unwrap();
        let root_pid = root.id().cast_signed();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = start_time(root_pid).unwrap();
        std::fs::write(record_path(dir.path()), format!("{root_pid} {started}\n")).unwrap();
        let below = tree(root_pid);
        assert!(below.len() >= 2, "{below:?}");

        assert!(end_recorded(dir.path()).await);
        let _ = root.wait();
        let running =
            |pid: i32| stat_fields(pid).is_some_and(|f| f.first().is_some_and(|s| s != "Z"));
        assert!(below.iter().all(|&pid| !running(pid)), "{below:?}");
        assert!(live_root(dir.path()).is_none());

        // The same pid with a different start time is someone else's process now.
        std::fs::write(
            record_path(dir.path()),
            format!("{} 1\n", std::process::id()),
        )
        .unwrap();
        assert!(!end_recorded(dir.path()).await);
    }

    /// A program is recognized in either spelling a runner leaves in its first argument, through a
    /// link, and not by a name that only shares its file name.
    #[test]
    fn a_program_is_named_by_either_spelling_of_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let drive_c = dir.path().join("drive_c");
        let program = drive_c.join("Apogee/ACT/Advanced Combat Tracker.exe");
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, b"").unwrap();
        std::os::unix::fs::symlink(".", dir.path().join("pfx")).unwrap();

        assert!(names(&program.to_string_lossy(), &drive_c, &program));
        assert!(names(
            r"C:\Apogee\ACT\Advanced Combat Tracker.exe",
            &drive_c,
            &program
        ));
        let linked = dir
            .path()
            .join("pfx/drive_c/Apogee/ACT/Advanced Combat Tracker.exe");
        assert!(names(&linked.to_string_lossy(), &drive_c, &program));
        assert!(!names(
            r"C:\Other\Advanced Combat Tracker.exe",
            &drive_c,
            &program
        ));
    }

    /// The game is found inside the recorded session by its process name, and a session the game is
    /// still running in is never ended.
    #[tokio::test]
    async fn a_session_with_the_game_in_it_is_found_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let game = RecordedGame::start(dir.path()).await;
        let root_pid = game.root_pid();

        let found = session_game(dir.path()).expect("the game in the session");
        assert_ne!(found, root_pid);
        assert!(!end_recorded(dir.path()).await);
        assert!(live_root(dir.path()).is_some());

        drop(game);
        assert_eq!(session_game(dir.path()), None);
    }
}
