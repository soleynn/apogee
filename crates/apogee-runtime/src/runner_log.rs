//! Where a runner's own output goes, and the end of it that explains a failure.
//!
//! A runner that fails says why in its last few lines, and nowhere else: umu's container dying for
//! want of the host's `/usr/bin/true` reaches this crate as exit status 1 and a line on stderr. So
//! what `wineboot` and a launch write goes to a log at the prefix root, and a failure carries the end
//! of it as [`RunnerFailure`].
//!
//! A file rather than a pipe. Wine's server outlives the program that started it and inherits its
//! descriptors, so a pipe would hold a wait open until the server left, and would break under a game
//! still writing after the launcher has gone.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};

use crate::error::RunnerFailure;

/// The log `wineboot` writes into, at the prefix root.
pub(crate) const WINEBOOT_LOG: &str = "wineboot.log";

/// The log a launch's runner writes into, at the prefix root.
pub(crate) const LAUNCH_LOG: &str = "launch.log";

/// How many lines of a log a failure carries.
const LAST_LINES: usize = 10;

/// How much of the end of a log is read to find them, so a long session's log is not read whole.
const TAIL_BYTES: u64 = 16 * 1024;

/// A runner log: created empty for each run, and read back if the run fails.
#[derive(Debug, Clone)]
pub(crate) struct RunnerLog {
    path: PathBuf,
}

impl RunnerLog {
    /// The log named `name` at the prefix root `dir`.
    pub(crate) fn new(dir: &Path, name: &str) -> Self {
        Self {
            path: dir.join(name),
        }
    }

    /// Standard output and standard error, both writing into the log from its start.
    ///
    /// Null where the log cannot be made, because a missing log is a worse error message, not a
    /// reason to refuse the run. The prefix is a directory Windows programs write into, so a link
    /// left at the log's name is refused rather than followed and truncated.
    pub(crate) fn outputs(&self) -> (Stdio, Stdio) {
        match self.create() {
            Ok(file) => match file.try_clone() {
                Ok(other) => (Stdio::from(file), Stdio::from(other)),
                Err(_) => (Stdio::from(file), Stdio::null()),
            },
            Err(_) => (Stdio::null(), Stdio::null()),
        }
    }

    /// A failure of `what`, which exited with `status`, carrying what the log ends with.
    pub(crate) fn failure(&self, what: &str, status: ExitStatus) -> RunnerFailure {
        RunnerFailure::new(
            what.to_owned(),
            status,
            self.last_lines().unwrap_or_default(),
            self.path.clone(),
        )
    }

    fn create(&self) -> io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt;

        #[allow(clippy::cast_possible_wrap)]
        let no_follow = rustix::fs::OFlags::NOFOLLOW.bits() as i32;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(no_follow)
            .open(&self.path)
    }

    /// The last non-blank lines of the log, oldest first.
    fn last_lines(&self) -> io::Result<Vec<String>> {
        use std::os::unix::fs::OpenOptionsExt;

        #[allow(clippy::cast_possible_wrap)]
        let no_follow = rustix::fs::OFlags::NOFOLLOW.bits() as i32;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(no_follow)
            .open(&self.path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(TAIL_BYTES)))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(tail(&bytes, len > TAIL_BYTES))
    }
}

/// The last [`LAST_LINES`] non-blank lines of `bytes`. When `cut` says the read started mid-file,
/// its first line is a fragment and is dropped.
fn tail(bytes: &[u8], cut: bool) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if cut && !lines.is_empty() {
        lines.remove(0);
    }
    let kept: Vec<String> = lines
        .into_iter()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    kept[kept.len().saturating_sub(LAST_LINES)..].to_vec()
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;

    use super::*;

    /// What a failure carries is the end of the log, blank lines dropped, oldest first.
    #[test]
    fn a_failure_carries_the_last_lines_the_runner_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let log = RunnerLog::new(dir.path(), WINEBOOT_LOG);
        let (stdout, _stderr) = log.outputs();
        drop(stdout);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join(WINEBOOT_LOG))
            .unwrap();
        for n in 0..20 {
            writeln!(file, "line {n}").unwrap();
        }
        writeln!(
            file,
            "\npressure-vessel-wrap: E: bwrap: execvp true: No such file or directory\n"
        )
        .unwrap();

        let failure = log.failure("wineboot", ExitStatus::from_raw(1 << 8));
        let lines = failure.last_lines();
        assert_eq!(lines.len(), LAST_LINES);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("pressure-vessel-wrap: E: bwrap: execvp true: No such file or directory")
        );
        assert_eq!(lines.first().map(String::as_str), Some("line 11"));
    }

    /// Each run starts its log over, so a failure is never explained by a run before it.
    #[test]
    fn each_run_starts_its_log_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(LAUNCH_LOG), "an old run's complaint\n").unwrap();
        let log = RunnerLog::new(dir.path(), LAUNCH_LOG);
        drop(log.outputs());
        let failure = log.failure("ffxiv_dx11.exe", ExitStatus::from_raw(1 << 8));
        assert!(failure.last_lines().is_empty(), "{failure}");
    }

    /// A link planted at the log's name is not followed: whatever it points at is left alone, and
    /// the run goes ahead with no log.
    #[test]
    fn a_link_at_the_log_name_is_not_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("precious");
        std::fs::write(&target, "keep me\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(WINEBOOT_LOG)).unwrap();

        let log = RunnerLog::new(dir.path(), WINEBOOT_LOG);
        drop(log.outputs());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me\n");
        let failure = log.failure("wineboot", ExitStatus::from_raw(1 << 8));
        assert!(failure.last_lines().is_empty());
    }

    /// A read that began mid-file drops the fragment it began in.
    #[test]
    fn a_cut_read_drops_its_first_partial_line() {
        assert_eq!(tail(b"ial line\nwhole\n", true), ["whole"]);
        assert_eq!(tail(b"first\nsecond\n", false), ["first", "second"]);
    }
}
