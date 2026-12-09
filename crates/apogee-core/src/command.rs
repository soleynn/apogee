//! The command/event surface both shells drive.
//!
//! A shell issues a [`Command`] and renders the [`Event`]s it yields; it never branches on business
//! rules. Dispositions a user must act on (needs a one-time password, terms not accepted, service
//! down) are [`FlowState`] values the shell narrates, not failures.

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use apogee_fetch::Recoveries;
use apogee_otp::OtpSource;
use apogee_patcher::{PatchProgress, Repo};
use apogee_secrets::Secret;
use uuid::Uuid;

use crate::error::CoreError;
use crate::{FirstRunAction, FirstRunCheckpoint, ImportApplyReport, ImportPlan, ImportScan};

/// A request from a shell to the core.
///
/// These are the async, event-emitting flows. Synchronous store CRUD (list/save/delete profiles,
/// load/save settings) is the direct methods on [`Core`](crate::Core), not a command.
///
/// `Debug` is hand-written to redact the credential-bearing fields: the write-only [`Secret`]
/// password and the one-time-password code can never reach a log through `{:?}`.
#[non_exhaustive]
pub enum Command {
    /// Authenticate the profile's account and register the session, caching the result. Does not
    /// launch. The password is either provided write-only for this run or resolved from the
    /// account-scoped store inside core; the one-time password is sourced as specified.
    Login {
        profile: Uuid,
        password: PasswordSource,
        otp: OtpSource,
    },
    /// Launch the profile's game from a still-valid cached session, skipping authentication. Emits
    /// [`FlowState::NeedsLogin`] when no valid session is cached.
    Launch {
        profile: Uuid,
    },
    /// Authenticate (or reuse a cached session), register, apply any pending patches, and launch the
    /// game in one flow.
    PatchAndPlay {
        profile: Uuid,
        password: PasswordSource,
        otp: OtpSource,
    },
    /// Authenticate, register, and apply any pending boot and game patches, bringing the install
    /// current. Does not launch. The credential-bearing sibling of [`Command::PatchAndPlay`] without
    /// the final launch.
    Patch {
        profile: Uuid,
        password: PasswordSource,
        otp: OtpSource,
    },
    /// Install the game from nothing into the profile's (empty) game directory: register at the base
    /// sentinel so Square Enix returns the full boot and game chain, apply it, then launch. The same
    /// patch flow as [`Command::PatchAndPlay`], started from the sentinel version.
    Install {
        profile: Uuid,
        password: PasswordSource,
        otp: OtpSource,
    },
    /// Verify the profile's install against its signed block indexes and re-fetch only the broken
    /// byte ranges, quarantining strays. Does not launch.
    Repair {
        profile: Uuid,
        /// Per-repo `.apzi` files to read instead of resolving those repos through the hosted
        /// catalog; repos not named here still resolve through it. The escape hatch for a catalog
        /// host that is down, or an index the user rebuilt from kept patch files (the index is
        /// reproducible, so a rebuilt one is byte-equal to the hosted one). Not a trust bypass: the
        /// index's own recorded version is still cross-checked against the repo's installed
        /// version, and a mismatch is a typed error. Naming a repo that is not installed is an
        /// error rather than a silent skip, so a mistyped repo cannot leave the intended one
        /// quietly resolving through the catalog being avoided.
        local_indexes: Vec<(Repo, PathBuf)>,
    },
    /// Work on the profile's prefix without launching anything.
    ///
    /// Deliberately its own command rather than a step inside a launch. The drift a check can find
    /// includes one no targeted fix resolves, whose only resolution discards the prefix and
    /// everything installed into it, and a launch is not where a user should be asked about that.
    ///
    /// Every action but a check is refused with [`crate::CoreError::GameRunning`] while the
    /// profile's game is running, since each runs wine in the prefix the game's wine server owns.
    Prefix {
        profile: Uuid,
        action: PrefixAction,
    },
    /// Install a program the profile has on into its prefix now, with no game around it, creating
    /// the prefix if there is none yet, and give an application its desktop entry. What switching a
    /// program on does next, so a program is ready the moment its box is ticked.
    ///
    /// Refused with [`crate::CoreError::GameRunning`] while the profile's game is running; the
    /// program stays on, and the next launch installs it.
    InstallProgram {
        profile: Uuid,
        program: crate::ProgramName,
    },
    /// Open an installed program into the profile's game, as the program's application-menu entry
    /// does. Starts no game: with none running it waits for one, until the game starts or the run is
    /// stopped.
    OpenProgram {
        profile: Uuid,
        program: crate::ProgramName,
    },
    FirstRun(FirstRunRequest),
    ImportXivLauncher(ImportXivLauncher),
    /// Fetch pre-login display data (news, gate status, banners).
    Frontier(FrontierQuery),
    SupportBundle {
        profile: Option<Uuid>,
        facts: Vec<(String, String)>,
    },
}

/// Read or advance the persisted initial-setup checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FirstRunRequest {
    Read,
    Advance(FirstRunAction),
}

/// Preview or apply an XIVLauncher configuration import.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportXivLauncher {
    Scan(PathBuf),
    Apply(ImportPlan),
}

/// The result of one import command.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportData {
    Scan(ImportScan),
    Applied(ImportApplyReport),
}

/// A fully encoded, redacted support archive.
#[derive(Clone)]
pub struct SupportBundleData(Vec<u8>);

impl SupportBundleData {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Atomically publish this already-redacted archive without replacing an existing file.
    pub fn write_to(
        &self,
        destination: impl AsRef<std::path::Path>,
    ) -> Result<(), crate::SupportError> {
        crate::support::write_encoded_support_bundle(destination.as_ref(), &self.0)
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for SupportBundleData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupportBundleData")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// Where a credentialed flow obtains the account password.
///
/// A shell can provide a password once, but it can never read one back out of the credential store.
/// [`Stored`](Self::Stored) therefore carries no secret material: the core resolves it at the point
/// of use, and answers with [`FlowState::NeedsPassword`] when the store has none.
pub enum PasswordSource {
    /// Read the account-scoped password inside the core.
    Stored,
    /// Use this write-only password for this run without persisting it.
    Provided(Secret),
}

impl fmt::Debug for PasswordSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stored => f.write_str("Stored"),
            Self::Provided(_) => f.write_str("Provided(<redacted>)"),
        }
    }
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Command::Login { profile, otp, .. } => f
                .debug_struct("Login")
                .field("profile", profile)
                .field("password", &"<redacted>")
                .field("otp", &otp.label())
                .finish(),
            Command::Launch { profile } => {
                f.debug_struct("Launch").field("profile", profile).finish()
            }
            Command::InstallProgram { profile, program } => f
                .debug_struct("InstallProgram")
                .field("profile", profile)
                .field("program", program)
                .finish(),
            Command::OpenProgram { profile, program } => f
                .debug_struct("OpenProgram")
                .field("profile", profile)
                .field("program", program)
                .finish(),
            Command::PatchAndPlay { profile, otp, .. } => f
                .debug_struct("PatchAndPlay")
                .field("profile", profile)
                .field("password", &"<redacted>")
                .field("otp", &otp.label())
                .finish(),
            Command::Patch { profile, otp, .. } => f
                .debug_struct("Patch")
                .field("profile", profile)
                .field("password", &"<redacted>")
                .field("otp", &otp.label())
                .finish(),
            Command::Install { profile, otp, .. } => f
                .debug_struct("Install")
                .field("profile", profile)
                .field("password", &"<redacted>")
                .field("otp", &otp.label())
                .finish(),
            Command::Repair {
                profile,
                local_indexes,
            } => f
                .debug_struct("Repair")
                .field("profile", profile)
                .field("local_indexes", local_indexes)
                .finish(),
            Command::Prefix { profile, action } => f
                .debug_struct("Prefix")
                .field("profile", profile)
                .field("action", action)
                .finish(),
            Command::FirstRun(step) => f.debug_tuple("FirstRun").field(step).finish(),
            Command::ImportXivLauncher(command) => {
                f.debug_tuple("ImportXivLauncher").field(command).finish()
            }
            Command::Frontier(query) => f.debug_tuple("Frontier").field(query).finish(),
            Command::SupportBundle { profile, facts } => f
                .debug_struct("SupportBundle")
                .field("profile", profile)
                .field(
                    "facts",
                    &facts.iter().map(|(name, _)| name).collect::<Vec<_>>(),
                )
                .finish(),
        }
    }
}

/// What a [`Command::Prefix`] does to the prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrefixAction {
    /// Create the prefix if it is not there, and bring it up to what a prepared one has. What a
    /// launch does first, on its own.
    Create,
    /// Report what has drifted and what setup the prefix is missing, changing nothing.
    Check,
    /// Apply a targeted fix for each problem that has one, apply the setup the check reports missing,
    /// and report what is left. Never deletes.
    Fix,
    /// Delete the prefix and build it again, optionally capturing the game's settings first.
    ///
    /// The destructive one, and the only resolution for drift no targeted fix covers. Everything
    /// installed into the prefix goes with it, including the game's own settings, so it is asked for
    /// explicitly and never chosen on a user's behalf.
    Recreate { backup_config: bool },
}

/// A message emitted while a [`Command`] runs.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    State(FlowState),
    Progress(Progress),
    /// A patch or repair progress frame relayed verbatim from `apogee-patcher` (download slots, apply
    /// progress, repair phases). The shell renders it; tests consume it identically.
    Patch(PatchProgress),
    /// One of the user's own tools started, stopped, or failed. Relayed verbatim, like `Patch`.
    Addon(apogee_addons::AddonEvent),
    /// The prefix being brought up to what a managed one should have, or an injectable being installed.
    /// Relayed verbatim; the caveats in particular are the reason this is a stream rather than a report,
    /// since they are only useful while the thing is being set up.
    Setup(apogee_addons::SetupEvent),
    Frontier(FrontierData),
    FirstRun(Box<FirstRunCheckpoint>),
    Import(ImportData),
    SupportBundle(SupportBundleData),
    /// What a prefix check found.
    ///
    /// A report rather than a stream of findings: the whole point is the list a user decides about,
    /// and a list arriving one item at a time is one a shell has to reassemble before it can ask.
    Prefix(PrefixReport),
    /// Something true and worth saying that the run has already worked around.
    ///
    /// Its own variant rather than a [`FlowState`] because a flow is never *in* one of these: nothing
    /// waits on it, the next step follows regardless, and a shell binding a status line to the last
    /// state would sit on a notice the run moved past a moment later.
    Notice(Notice),
    /// The program a launch was spawned as reported its exit status, for a launch something redirected.
    LaunchProgramExited(LaunchProgramExit),
    Error(CoreError),
    /// The authoritative result of this run. Exactly one is emitted, and it is always the final
    /// frame, so a shell never has to infer success from a channel closing.
    Outcome(RunOutcome),
}

/// The authoritative result of one command stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunOutcome {
    /// The command completed without a failure. A benign disposition such as
    /// [`FlowState::NeedsPassword`] is still a successfully answered command.
    Succeeded,
    /// The command ended in [`Event::Error`].
    Failed,
    /// The caller's cancellation token stopped the command.
    Cancelled,
}

/// What the program a launch was spawned as reported when it exited.
///
/// Only raised for a launch something redirected, where that program is a loader and the game is a
/// separate process it started. The status is then the loader's own report about whether it did its
/// job, and it is the only one it makes: the game is running either way, so nothing else tells a
/// companion that loaded from one that did not.
///
/// Carried uninterpreted. Which non-zero code means what belongs to whatever put the program on the
/// launch, and the loaders that redirect one number their own failures; deciding here would be guessing
/// on their behalf, and wrong the next time either of them renumbered.
///
/// Arrives whenever that program happens to exit, which is not tied to the launch: a loader that starts
/// the game and returns reports seconds in, a container-style runner not until the session is over. One
/// that lands after the flow has said the launch ended is dropped rather than waited for, because what
/// it answers is only worth acting on while the session is still running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchProgramExit {
    /// The program as it was spawned. It is what names the report, since nothing else can: the layer
    /// that knows which companion redirected the launch is not the one that reaps it.
    pub program: String,
    /// Its raw status.
    pub status: apogee_runtime::ProgramStatus,
    /// Whether the game replaced itself in its first moments, in which case a loader's failure here
    /// is it giving up on the copy that went: the same event the restart report describes, not a
    /// second thing that went wrong. Held until that is decided, so it is never told the wrong way.
    pub game_restarted: bool,
}

/// Everything wrong with one prefix, from both of the layers that have a view of it.
///
/// Composed here because neither layer can hold the other's half: what a prefix *is* belongs to
/// `apogee-runtime`, the setup a prefix should have belongs to `apogee-addons`, and the addon layer
/// sits on top of the runtime rather than beside it. Wiring the two together is the one thing this
/// crate is for, so the composed answer is its type rather than a variant smuggled into either.
#[derive(Debug, Clone, Default)]
pub struct PrefixReport {
    /// The runtime's own diagnosis: the skeleton, the drive maps, the runner it records, the graphics
    /// translation it records. Empty is a prefix whose *structure* is intact.
    pub health: apogee_runtime::PrefixHealth,
    /// The prefix-setup verbs the signed catalog publishes that this prefix does not have, in the
    /// catalog's own order.
    ///
    /// `None` is the catalog being unreadable, which is a question left unanswered rather than an
    /// answer of "none": a prefix missing every verb and a launcher that could not find out what the
    /// verbs are must not report the same thing. Why it could not be read arrives separately, as the
    /// addon layer's own [`Event::Setup`].
    pub missing_setup: Option<Vec<String>>,
}

impl PrefixReport {
    /// Whether the prefix is intact, has every published verb, and nothing went unanswered.
    ///
    /// An unanswered half is deliberately not "nothing wrong". A check that could not look is the one
    /// report a user must never read as a clean bill.
    #[must_use]
    pub fn nothing_wrong(&self) -> bool {
        self.health.is_healthy() && self.missing_setup.as_ref().is_some_and(Vec::is_empty)
    }
}

/// An advisory a run raises in passing: true, actionable by the user later, and not something the run
/// is waiting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// This host's clock and the login server's disagree by more than the launcher is willing to pass
    /// over. `seconds` is how far the server is ahead, negative when it is behind.
    ///
    /// Raised by a login that generates its own one-time code, which is the one that has both clocks
    /// in hand and the one the drift would otherwise break. That login is unaffected: the code was
    /// derived against the server's own reading, which is the clock it gets checked against. It is
    /// said out loud anyway, because a clock this far out is a fact about the machine rather than
    /// about the login, and silently working around it leaves the user with no idea it is wrong.
    ClockSkew { seconds: i64 },
    /// Something on the network spent the one-time-password listener's attempt budget while a login
    /// was waiting for a code.
    ///
    /// `from` is the source the limiter shut off first rather than "the flood's source", since a
    /// flood may have several; `refused` is how many connections the wait turned away in total. The
    /// login was unaffected, which is what makes this a notice rather than a state: the budget a
    /// flood can spend and the budget a real code needs are separate, so nothing reachable for free
    /// consumes the second.
    ///
    /// Raised once per wait, not once per refusal. A notice per refusal is itself a flood, and the
    /// channel a shell reads is unbounded.
    OtpListenerFlood { from: IpAddr, refused: u32 },
    /// A companion is configured on the launching profile, and this account's password and
    /// one-time-password seed sit in the platform's credential store, which is unlocked for the whole
    /// session and readable by anything running in it, the companion included.
    ///
    /// Raised before the launch, for an account that keeps its secrets at all. The launch
    /// goes ahead: the way to narrow this is moving the account's secrets into the passphrase-sealed
    /// file, which is the user's decision.
    CompanionCanReadKeyring,
    /// A companion is configured on the launching profile and the one-time-code listener admits any
    /// source, so pushed codes are off for this login and the code is asked for instead.
    ///
    /// A companion can bind the listener's port or reach it from this machine. Pinning the listener
    /// to the phone's address is what turns pushed codes back on while a companion is configured.
    PushedCodesNeedAPinnedSource,
    /// The one-time-code listener's port is already held by something else on this machine.
    ///
    /// Raised beside the failure, because what it means is urgent and is not what the failure says:
    /// whatever holds `port` would receive a code pushed now, so the code must not be sent.
    OtpPortHeld { port: u16 },
}

/// Where a login-to-play flow currently stands. The shell narrates these; none is a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlowState {
    /// A stored password was requested, but the account has none in the selected credential store.
    NeedsPassword,
    /// A one-time password is required but none was usable.
    NeedsOtp,
    /// The code this account generates cannot be sent as it stands, either because the server has
    /// already seen it or because its window is nearly over, so the flow is holding until the next
    /// one is current. `seconds` is how long that is: a few seconds in the ordinary case, and at
    /// most the handful of windows the reuse guard steps over when codes repeat.
    WaitingForOtpWindow { seconds: u64 },
    /// The local listener is open and nothing has pushed a code to it yet.
    ///
    /// `port` is what was actually bound, so a shell can name a reachable address rather than guess
    /// one; `seconds` is the deadline, so a shell can count down. Named after
    /// [`WaitingForOtpWindow`](Self::WaitingForOtpWindow), which is the existing shape for "the flow
    /// is parked and here is how long for".
    ///
    /// The port and not the whole address, because the usual bind is every interface, which renders
    /// as something nobody can type into a phone. Turning that into a dialable address means
    /// enumerating this host's interfaces, which belongs to whatever presents it.
    WaitingForPushedCode { port: u16, seconds: u64 },
    /// A code arrived at the local listener, from this address.
    ///
    /// The address and never the digits. Said out loud because the first well-formed code wins
    /// whoever sent it, so a user who sees one arrive from something that is not their phone learns
    /// something no other signal carries.
    PushedCodeReceived { from: IpAddr },
    /// The account must accept the terms of service before playing.
    NeedsTerms,
    /// No active service on the account, or the login server is closed.
    NoService,
    /// A launch was asked for but no valid cached session exists; log in first.
    NeedsLogin,
    /// A boot patch is required before the game can register (registration returned 409).
    NeedsBootPatch,
    /// The game is out of date: patches are pending (count and total bytes). Applied by a later flow.
    PatchesPending { count: u32, bytes: u64 },
    /// The installed version is no longer serviced (registration returned 410).
    VersionNotServiced,
    /// The game's settings are being captured before patches are applied.
    BackingUp,
    /// The prefix is being brought up to what a managed one should have, and whatever this launch loads
    /// into the game is being installed.
    PreparingPrefix,
    /// Patches are being applied.
    Patching,
    /// The install is being verified and repaired against its block index.
    Repairing,
    /// The prefix is being examined for drift.
    CheckingPrefix,
    /// There is no prefix to examine yet. Its own disposition because otherwise a prefix that was
    /// never created and one with nothing wrong report identically, and only one of them is an
    /// answer to the question that was asked.
    NoPrefix,
    /// The drift that has a targeted fix is being fixed in place.
    FixingPrefix,
    /// The prefix is being deleted and built again.
    RecreatingPrefix,
    /// A program was asked to open into the profile's game, which is not running. It opens once the
    /// game starts, whatever starts it; nothing is started on the prefix meanwhile.
    WaitingForGame,
    /// The game is being prepared and spawned.
    Launching,
    /// The game process is running.
    Running,
    /// The game is running and core has determined that this launcher has no remaining teardown
    /// work, so a shell may end its own lifetime without ending the game.
    Detached,
    /// Detaching after launch was requested, but this launch has companion teardown to perform, so
    /// the launcher stays attached. Without this the launcher would simply appear to hang.
    SupervisingAddons,
    /// The game process has exited (no exit status is available for a non-child descendant).
    Exited,
    /// The run stopped because the cancellation token fired, so whatever was left is not done.
    ///
    /// A disposition rather than an [`Event::Error`]: a shell counts failures to decide whether it got
    /// what it asked for, and a run the user stopped on purpose has nothing to count. A supervised
    /// launch already ends this way (killing the game and narrating its exit), so a cancelled patch
    /// ending in a failure would be the same act reported two ways.
    Cancelled,
}

/// A completion ratio relayed from a subsystem, and what the transfer behind it had to recover from.
/// Numeric only: the shell supplies any label.
///
/// Both halves are numbers, which is what that rule is about. It forbids presentation below the
/// shell, not detail: [`Recoveries`] is five counters and a flag with no string in it, so the shell
/// still decides whether "3 retries" is worth showing and in what words.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    pub completed: u64,
    pub total: u64,
    /// What the download behind this ratio recovered from: retries, stalls, a dropped mirror, a
    /// demotion, a re-fetched block. Every one of those ends in success, so this is the only thing
    /// that distinguishes a slow artifact download from a healthy one.
    pub recoveries: Recoveries,
}

/// Which pre-login display surface a [`Command::Frontier`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrontierQuery {
    News,
    Gate { wait: bool },
    Banners,
}

/// Pre-login display data returned for a [`FrontierQuery`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum FrontierData {
    News(NewsData),
    Gate(GateData),
    Banners(Vec<BannerData>),
}

/// Headline groups from the public launcher feed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewsData {
    pub news: Vec<NewsRow>,
    pub topics: Vec<NewsRow>,
    pub pinned: Vec<NewsRow>,
}

/// One display-safe headline. The upstream URL is deliberately absent: shells open links through a
/// core-owned resolver rather than handing server input to a webview.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewsRow {
    pub id: String,
    pub date: String,
    pub title: String,
    pub tag: String,
}

/// The current world-gate reading.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateData {
    pub open: bool,
    pub messages: Vec<String>,
    pub news: Vec<String>,
}

/// One promotional banner. `artwork` is a local cache path when the image passed the download and
/// decode limits; a remote origin is never returned to a shell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BannerData {
    pub id: String,
    pub artwork: Option<PathBuf>,
    pub order_priority: String,
    pub fix_order: Option<String>,
}
