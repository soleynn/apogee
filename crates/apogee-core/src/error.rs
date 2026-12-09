//! The launcher core's aggregate error type.
//!
//! Every subsystem keeps its own typed failures; the core wraps each so a shell receives one
//! exhaustive enum and can always tell which layer failed. No variant carries user-facing prose:
//! the shell maps a variant to a localized message.

use std::path::PathBuf;

use thiserror::Error;
use uuid::Uuid;

use crate::store::StoreError;

/// Anything the core can fail with, aggregated from every subsystem.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CoreError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("protocol: {0}")]
    Proto(#[from] sqex_proto::ProtoError),
    #[error("download: {0}")]
    Fetch(#[from] apogee_fetch::FetchError),
    #[error("patch: {0}")]
    Patch(#[source] Box<apogee_patcher::PatchError>),
    #[error("game is running{process}", process = running_game_suffix(.process.as_ref()))]
    GameRunning {
        process: Option<apogee_runtime::RunningGame>,
    },
    #[error("runtime: {0}")]
    Runtime(#[from] apogee_runtime::RuntimeError),
    #[error("addons: {0}")]
    Addons(#[from] apogee_addons::AddonError),
    #[error("companion tool {program:?} failed: {reason}")]
    Addon { program: PathBuf, reason: String },
    #[error("{var} could not be resolved: {reason}")]
    Config { var: String, reason: &'static str },
    #[error("secrets: {0}")]
    Secrets(#[from] apogee_secrets::SecretsError),
    #[error("otp: {0}")]
    Otp(#[from] apogee_otp::OtpError),
    /// Obfuscating the Steam authentication ticket failed. The launch-argument half of that crate
    /// cannot fail, so this only ever comes from the ticket.
    #[error("authentication ticket: {0}")]
    Crypto(#[from] sqex_crypto::CryptoError),
    /// A Steam service account was asked to log in on a build that cannot reach a Steam client. The
    /// account is fine; this launcher has no way to mint the ticket it needs.
    #[error("this build cannot obtain a Steam authentication ticket")]
    NoSteam,
    /// The host exposes no clock the game will re-derive its launch-argument key from. The game reads
    /// `GetTickCount`, which Wine maps onto the host `CLOCK_MONOTONIC_RAW`; where the game is not a
    /// Wine process, no host clock is known to match it.
    #[error("this host has no tick source the game can re-derive its launch key from")]
    NoTickSource,
    #[error("no profile with id {0}")]
    NoProfile(Uuid),
    /// The profile has no runner chosen yet. Nothing that needs a prefix can run until it has one;
    /// the profile's next action names the choice to make.
    #[error("profile {profile} has no runner chosen")]
    RunnerUnchosen { profile: Uuid },
    /// The profile names a runner this build no longer launches. The profile itself is intact; the
    /// way forward is choosing a managed runner, which its next action offers.
    #[error("profile {profile} names the runner {runner:?}, which this build does not launch")]
    RunnerUnsupported { profile: Uuid, runner: String },
    #[error("no account with id {0}")]
    NoAccount(Uuid),
    /// A profile write would let code run beside the game that the stored profile does not, and the
    /// caller did not carry the user's consent for it. `what` is the program switch or the companion
    /// row's program that needs it. Nothing was written.
    #[error("turning on {what} for profile {profile} needs the user's consent")]
    ConsentRequired { profile: Uuid, what: String },
    #[error("profile removal changed while awaiting confirmation for {profile}")]
    RemovalPlanChanged { profile: Uuid },
    #[error("the account password is not valid text")]
    InvalidCredential,
    #[error("import from {path:?} failed: {detail}")]
    Import { path: PathBuf, detail: String },
    #[error("configuration import: {0}")]
    XivImport(#[from] crate::xiv_import::XivImportError),
    #[error("support bundle: {0}")]
    Support(#[from] crate::support::SupportError),
    #[error("first-run setup: {0}")]
    FirstRun(#[from] crate::FirstRunTransitionError),
    #[error("initialization failed: {detail}")]
    Init { detail: String },
    #[error("preparing the launch failed: {detail}")]
    Launch { detail: String },
    #[error("the patch flow could not bring the install current: {detail}")]
    PatchIncomplete { detail: String },
    #[error("preparing the repair failed: {detail}")]
    Repair { detail: String },
    #[error("no public display link with id {id}")]
    FrontierLink { id: String },
    /// The command shape is reserved, but this build does not implement its flow yet. Keeping it a
    /// typed failure preserves the stream contract instead of panicking or closing without an outcome.
    #[error("{command} is not available in this build")]
    Unavailable { command: &'static str },
    /// The profile does not install `program`, so there is nothing to open.
    #[error("profile {profile} does not install {program}")]
    ProgramOff { profile: Uuid, program: String },
    /// `program` only works loaded with the game, so it cannot be opened into one already running.
    #[error("{program} starts only with the game")]
    ProgramNotOpenable { program: String },
    /// `program` was not installed. `missing` names the steps still missing afterwards; `None` is the
    /// signed catalog being unreadable, so nothing could be installed. Why is on the event stream
    /// before this.
    #[error("{program} was not installed: {}", not_installed(missing.as_deref()))]
    ProgramNotInstalled {
        program: String,
        missing: Option<Vec<String>>,
    },
    /// `program` was not started; why is on the event stream before this.
    #[error("{program} was not started")]
    ProgramNotOpened { program: String },
    /// Another open of `program` into this profile's game is already under way, waiting for the
    /// game or starting the program, so this one does nothing: two would start two copies.
    #[error("{program} is already being opened")]
    ProgramAlreadyOpening { program: String },
    /// Opening a program into the game needs the game running.
    #[error("the game is not running")]
    GameNotRunning,
    /// The running game's session cannot take another program in. Restarting the game with a
    /// program installed to open later makes it joinable.
    #[error("the running game's session cannot be joined")]
    SessionNotJoinable,
}

fn not_installed(missing: Option<&[String]>) -> String {
    match missing {
        None => "no signed catalog could be read".to_owned(),
        Some(steps) => format!("{} still missing", steps.join(", ")),
    }
}

fn running_game_suffix(process: Option<&apogee_runtime::RunningGame>) -> String {
    process.map_or_else(String::new, |process| {
        format!(" ({}, pid {})", process.executable, process.pid)
    })
}

impl From<apogee_patcher::PatchError> for CoreError {
    fn from(error: apogee_patcher::PatchError) -> Self {
        Self::Patch(Box::new(error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_game_error_names_the_process_when_it_was_resolved() {
        let error = CoreError::GameRunning {
            process: Some(apogee_runtime::RunningGame {
                executable: "ffxiv_dx11.exe".to_owned(),
                pid: 41_207,
            }),
        };

        assert_eq!(
            error.to_string(),
            "game is running (ffxiv_dx11.exe, pid 41207)"
        );
    }
}
