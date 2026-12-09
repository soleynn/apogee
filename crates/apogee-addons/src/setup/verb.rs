//! Applying one curated prefix-setup step.
//!
//! Every op kind is idempotent on its own: a registry write overwrites rather than adds, a removal
//! treats "it was not there" as success, a file placement overwrites, and a winetricks verb the
//! prefix already has is not run again (umu's winetricks refuses one, and fails). That is deliberate rather
//! than incidental, and it is what the verb list is curated around. The prefix's own record
//! short-circuits a verb that has already run, but a record can be lost and a run can be interrupted
//! halfway, so the ops have to converge when they are repeated instead of relying on never being
//! repeated.
//!
//! A verb's effect is checked rather than assumed. Its ops returning success is not evidence that
//! anything landed, and what it wrote can be undone from outside by a runner upgrade. So a verb
//! states what should exist afterwards ([`Verb::verify`]), that is what decides whether the apply
//! succeeded, and the same evidence is what makes a later run notice the effect has gone.
//!
//! **What a verb states and what it can be asked are not the same set**, and the two checks here are
//! different because of it. A [`VerbOp::Files`] can only be checked against `verify`: the
//! destination is a directory, and its existing says nothing about what was supposed to be inside
//! it. A registry op needs nothing stated, because it already declares its own key, name and value,
//! so [`stale`] derives the question from the op and asks the prefix's registry files directly.
//!
//! The post-apply check ([`apply`]) is the paths only, and deliberately so. Wine flushes its
//! registry asynchronously, some time after the program that wrote it exits, so reading the file
//! straight after `reg add` returns would report a value that landed as missing. What evidences the
//! write at that moment is `reg add`'s own exit status, which `registry_set` already reads. By the
//! time [`stale`] runs, on the next launch, nothing has run in the prefix and the file is the
//! answer.

use std::path::{Path, PathBuf};

use apogee_fetch::Fetcher;
use apogee_runtime::{Prefix, RegistryEffect, Runtime};
use tokio_util::sync::CancellationToken;

use crate::manifest::{Verb, VerbOp};
use crate::program::record::PlacedFile;
use crate::{AddonError, Result};

use super::artifact;
use super::event::SetupEvents;

/// Apply every op in `verb` against `prefix`, in order, then check what it claimed would exist.
///
/// `work` is a scratch directory for any download an op needs; the caller owns removing it.
///
/// # Errors
/// [`AddonError::VerbFailed`] wrapping whatever a registry op failed with, whatever a files op
/// failed with (passed through rather than wrapped, since [`artifact::install`] already reports
/// against the verb's name), or [`AddonError::VerbIncomplete`] naming the first path `verb` promised
/// that is not there once every op has reported success.
///
/// `staged` places a files op's archive through staging and returns every file it placed, which is
/// what a program step does so its install can be checked file by file when a launch is planned. A
/// base verb places straight into its destination and returns nothing.
#[allow(clippy::too_many_arguments)]
pub(super) async fn apply(
    runtime: &Runtime,
    fetcher: &Fetcher,
    prefix: &Prefix,
    verb: &Verb,
    work: &Path,
    staged: bool,
    cancel: &CancellationToken,
    events: &SetupEvents,
) -> Result<Vec<PlacedFile>> {
    let mut placed = Vec::new();
    for op in &verb.ops {
        placed.extend(
            run_op(
                runtime, fetcher, prefix, verb, op, work, staged, cancel, events,
            )
            .await?,
        );
    }
    if let Some(missing) = missing(prefix, verb) {
        return Err(AddonError::VerbIncomplete {
            verb: verb.name.clone(),
            missing,
        });
    }
    Ok(placed)
}

/// The first path `verb` promised that is not there, or `None` when every one of them is.
///
/// A verb naming nothing has no path to check, which is every verb whose effect is a registry value:
/// there is no file to look for. Those are answered by [`stale`] instead, off the ops themselves.
///
/// A path whose root this prefix cannot resolve counts as not there, since nothing can be found at
/// it.
pub(super) fn missing(prefix: &Prefix, verb: &Verb) -> Option<PathBuf> {
    let drive_c = prefix.drive_c();
    verb.verify.iter().find_map(|path| {
        match crate::program::under_drive_c(prefix, path, &verb.name) {
            Ok(rel) if drive_c.join(&rel).exists() => None,
            Ok(rel) => Some(rel),
            Err(_) => Some(path.as_path().to_path_buf()),
        }
    })
}

/// Why `verb` needs applying again despite the prefix recording it, or `None` when nothing says it
/// does.
///
/// Two sources of evidence, and only one of them is stated in the manifest. The paths `verb` names
/// are checked as [`missing`] checks them, and every registry op is checked against the prefix's own
/// registry files. Anything that cannot be answered leaves the record standing: an unreadable prefix
/// reported as an absence would reapply the same verb on every launch forever.
///
/// A [`VerbOp::Files`] contributes nothing. It names a destination directory rather than what
/// belongs in it, so a directory that outlived its contents would read as intact; `verify` is what
/// makes a placement checkable, which is what it is for.
pub(super) fn stale(prefix: &Prefix, verb: &Verb) -> Option<String> {
    if let Some(path) = missing(prefix, verb) {
        return Some(format!("{} is not there", path.display()));
    }
    verb.ops.iter().find_map(|op| undone(prefix, op))
}

/// How `op`'s effect has been undone, or `None` when it is intact or unanswerable.
fn undone(prefix: &Prefix, op: &VerbOp) -> Option<String> {
    let gone = |effect: RegistryEffect| effect == RegistryEffect::Absent;
    match op {
        VerbOp::Registry(edit) => gone(prefix.registry_effect(edit))
            .then(|| format!("{}\\{} no longer holds what it wrote", edit.key, edit.name)),
        VerbOp::RegistryDelete(delete) => gone(prefix.registry_removal_effect(delete)).then(|| {
            delete.name.as_ref().map_or_else(
                || format!("{} is back in the registry", delete.key),
                |name| format!("{}\\{name} is back in the registry", delete.key),
            )
        }),
        // Both decided by the verb's `verify` paths, above.
        VerbOp::Files { .. } | VerbOp::Winetricks { .. } => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_op(
    runtime: &Runtime,
    fetcher: &Fetcher,
    prefix: &Prefix,
    verb: &Verb,
    op: &VerbOp,
    work: &Path,
    staged: bool,
    cancel: &CancellationToken,
    events: &SetupEvents,
) -> Result<Vec<PlacedFile>> {
    let failed = |source: Box<dyn std::error::Error + Send + Sync>| AddonError::VerbFailed {
        verb: verb.name.clone(),
        source,
    };
    match op {
        VerbOp::Registry(edit) => runtime
            .registry_set(prefix, edit, cancel)
            .await
            .map(|()| Vec::new())
            .map_err(|source| failed(Box::new(source))),
        VerbOp::RegistryDelete(delete) => runtime
            .registry_delete(prefix, delete, cancel)
            .await
            .map(|()| Vec::new())
            .map_err(|source| failed(Box::new(source))),
        VerbOp::Winetricks { verb: name } => {
            if prefix.runner().kind() != apogee_runtime::RunnerKind::ProtonUmu {
                return Err(failed(
                    "winetricks runs through a Proton runner, and this prefix has none".into(),
                ));
            }
            // umu's winetricks fails on a verb the prefix already lists, so a step that runs again,
            // because the row it belongs to changed in some other way, would never get past it.
            if winetricks_listed(&prefix.path().join("winetricks.log"), name) {
                return Ok(Vec::new());
            }
            let program = apogee_runtime::ProgramInPrefix::new(
                "winetricks",
                vec!["-q".to_owned(), name.clone()],
            )
            // .NET Framework alone takes minutes under wine on a fast machine.
            .timeout(std::time::Duration::from_secs(30 * 60));
            let run = runtime
                .run_in_prefix(prefix, &program, cancel)
                .await
                .map_err(|source| failed(Box::new(source)))?;
            if !run.ok() {
                return Err(failed(
                    format!(
                        "winetricks {name} exited with {:?}: {}",
                        run.code,
                        last_lines(&run.stderr, 4)
                    )
                    .into(),
                ));
            }
            Ok(Vec::new())
        }
        VerbOp::Files {
            artifact: art,
            into,
        } => {
            // Under the prefix's C: drive, never the prefix root: the root holds `prefix.json` and the
            // runner's own relocation, and neither is a verb's business.
            //
            // Passed through rather than wrapped: `install` is already told the verb's name and reports
            // against it, so wrapping would produce a chain that names the verb twice and says nothing
            // more the second time.
            let rel = crate::program::under_drive_c(prefix, into, &verb.name)?;
            let drive_c = prefix.drive_c();
            if staged {
                artifact::install_staged(
                    fetcher, art, &verb.name, work, &drive_c, &rel, cancel, events,
                )
                .await
            } else {
                artifact::install(
                    fetcher, art, &verb.name, work, &drive_c, &rel, cancel, events,
                )
                .await
                .map(|_entries| Vec::new())
            }
        }
    }
}

/// Whether the prefix's winetricks log, at `log`, records `verb` as installed: one verb per line,
/// which is what winetricks appends and what umu checks before running one. An unreadable log lists
/// nothing, so the verb runs.
fn winetricks_listed(log: &Path, verb: &str) -> bool {
    std::fs::read_to_string(log).is_ok_and(|text| text.lines().any(|line| line.trim() == verb))
}

/// The last `count` non-empty lines of `text`, joined, for an error that has to say why.
fn last_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(count)..].join(" / ")
}

#[cfg(test)]
mod winetricks_tests {
    use super::*;

    /// A verb the log lists is installed; one it only names inside another line, or a log that is
    /// not there, is not.
    #[test]
    fn a_verb_counts_as_installed_only_when_the_log_lists_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("winetricks.log");
        assert!(!winetricks_listed(&log, "dotnet48"));
        std::fs::write(&log, "remove_mono internal\nwinxp\ndotnet40\ndotnet48\n").unwrap();
        assert!(winetricks_listed(&log, "dotnet48"));
        assert!(!winetricks_listed(&log, "dotnet4"));
        assert!(!winetricks_listed(&log, "internal"));
    }

    #[test]
    fn an_error_keeps_the_last_lines_of_what_winetricks_said() {
        assert_eq!(last_lines("a\n\nb\nc\n", 2), "b / c");
        assert_eq!(last_lines("only\n", 4), "only");
    }
}
