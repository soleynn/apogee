#![forbid(unsafe_code)]
//! The headless launcher CLI: profile management and the login → launch flows, driving the one
//! `apogee-core` command/event surface. It holds no launcher logic: it parses arguments, collects a
//! password, issues a [`Command`], and renders the [`Event`] stream. Human-readable output is not a
//! stable interface; `--events-json` emits the stable, error-redacted machine-readable form.

use std::error::Error;
use std::io::{self, Write};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;

use apogee_core::{
    ALL_CODES, Account, AccountKind, AddonEvent, CatalogViewEntry, Command, Consent, Core,
    CoreConfig, CredentialChoice, Deviation, Event, ExternalAddon, FileState, FirstRunAccountInput,
    FirstRunAccountKind, FirstRunAction as CoreFirstRunAction, FirstRunRequest,
    FirstRunRunnerSelection, FlowState, ForeignCredentialStore, ForeignKey, ForeignSecretsFile,
    FrontierData, FrontierQuery, Gamescope, GpuSelect, HealthIssue, Hud, ImportDecision,
    ImportFindingResult, ImportOutcome, ImportSource, ImportXivLauncher, LaunchProgramExit,
    ListenerConsent, ListenerSettings, ListenerSources, NextAction, NextCommand, NextVerb, Notice,
    OtpDelivery, OtpSource, Passphrase, PasswordSource, PatchProgress, PrefixAction, PrefixReport,
    Profile, ProgramConsent, ProgramName, ProgramSetting, ProgramStart, ProgramTier, Recoveries,
    Region, Repo, RunIn, RunOutcome, RunnerSelection, STEAM_APP_ID, STEAM_FREE_TRIAL_APP_ID,
    Secret, SecretBackend, SecretKind, SecretSweep, SecretsError, Settings, SetupEvent, SetupValue,
    SyncChoice, Trigger, Uuid,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use zeroize::Zeroizing;

mod bench_metrics;
mod event_json;
#[cfg(feature = "fixtures")]
mod fixtures;

use event_json::render_event_json;

/// A convenient boxed error for the CLI's top level.
type CliError = Box<dyn Error>;

#[derive(Parser)]
#[command(name = "apogee-cli", version, about = "Headless Linux FFXIV launcher")]
struct Cli {
    /// Diagnostic logging, off unless asked for: a level (`debug`) or per-target directives
    /// (`warn,apogee_fetch=debug`). Also read from `APOGEE_LOG`. Goes to stderr.
    #[arg(long, global = true, value_name = "FILTER")]
    log: Option<String>,
    /// Print the stable presentation-code inventory, one identifier per line.
    #[arg(long, global = true, hide = true)]
    dump_codes: bool,
    /// Render core command events as one stable JSON object per line.
    #[arg(long, global = true)]
    events_json: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy)]
enum EventFormat {
    Human,
    Json,
}

/// The environment variable read when `--log` is absent, so a filter can be set for a session or for
/// a launch this process did not compose its own arguments for (a Steam launch option, a desktop
/// entry) without editing either.
const LOG_ENV: &str = "APOGEE_LOG";

/// Install the diagnostic log subscriber, or leave the events unconsumed when nothing asked for
/// them.
///
/// The libraries below emit a `tracing` event at every recovery and refusal worth triaging, and
/// until there is a subscriber every one of them is a no-op. Off by default and on stderr when on:
/// the event lines `drive` prints are this program's interface, and a log interleaved into them on
/// stdout would make it two.
///
/// # Errors
/// The filter string, when it does not parse: a named level that is not one (`apogee_fetch=loud`).
/// A bare word is not checked and cannot be, since `target` alone is the legitimate directive for
/// "every level from this target", so `--log dbeug` enables a target nothing is named after and
/// quietly logs nothing.
fn init_logging(flag: Option<&str>) -> Result<(), CliError> {
    let Some(filter) = flag
        .map(str::to_owned)
        .or_else(|| std::env::var(LOG_ENV).ok())
    else {
        return Ok(());
    };
    let targets: Targets = filter
        .parse()
        .map_err(|e| format!("invalid log filter {filter:?}: {e}"))?;
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(io::stderr))
        .with(targets)
        .init();
    Ok(())
}

#[derive(Subcommand)]
enum Commands {
    /// Edit stored Square Enix account records without exposing their secrets.
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Manage launch profiles.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Print the action core derives from the profile's install and persisted run state.
    Status(TargetArgs),
    /// Authenticate and register a session (does not launch).
    Login(PlayArgs),
    /// Launch the game from a still-valid cached session.
    Launch(TargetArgs),
    /// Authenticate (or reuse a cached session), apply any pending patches, and launch the game.
    Play(PlayArgs),
    /// Apply any pending boot and game patches, bringing the install current (does not launch).
    Patch(PlayArgs),
    /// Install the game from nothing into the profile's (empty) game directory, then launch.
    Install(PlayArgs),
    /// Print the public launcher headlines.
    News,
    /// Cache and print the current promotional banner rows.
    Banners,
    /// Print the world-gate status, optionally waiting until it opens.
    Gate(GateArgs),
    /// Show the launch setup core resolves for a profile.
    Setup {
        #[command(subcommand)]
        action: SetupCommand,
    },
    /// List managed runner builds.
    Runner {
        #[command(subcommand)]
        action: RunnerCommand,
    },
    /// List graphics translation builds.
    Dxvk {
        #[command(subcommand)]
        action: DxvkCommand,
    },
    /// Preview or apply configuration imports.
    Import {
        #[command(subcommand)]
        action: ImportCommand,
    },
    /// Create a redacted diagnostic archive.
    SupportBundle(SupportBundleArgs),
    /// Print the core-owned public diagnostic report.
    SystemReport(OptionalTargetArgs),
    /// Read or advance the resumable initial-setup checkpoint.
    FirstRun {
        #[command(subcommand)]
        action: Option<FirstRunAction>,
    },
    /// Verify the install against its signed block indexes and re-fetch only what is broken.
    Repair(RepairArgs),
    /// Frame-consistency analysis over MangoHud frametime logs.
    Bench {
        #[command(subcommand)]
        action: BenchAction,
    },
    /// Manage the tools that run alongside the game.
    Addon {
        #[command(subcommand)]
        action: AddonAction,
    },
    /// Back up, restore, and prune the game's settings.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Load Dalamud into the game, or leave it out.
    Dalamud {
        #[command(subcommand)]
        action: DalamudAction,
    },
    /// Run Dalamud, XivAlexander or ACT with the game, or leave them out.
    Program {
        #[command(subcommand)]
        action: ProgramAction,
    },
    /// Choose where an account's one-time code comes from, and tune the local listener.
    ///
    /// Its own group rather than a member of `secrets`: every verb there writes or deletes something
    /// in the credential store, and the listener stores nothing at all.
    Otp {
        #[command(subcommand)]
        action: OtpAction,
    },
    /// Read and change the launcher's own preferences.
    Settings {
        #[command(subcommand)]
        action: SettingsCommand,
    },
    /// Manage the passwords and one-time-password secrets the launcher keeps for an account.
    Secrets {
        #[command(subcommand)]
        action: SecretsCommand,
    },
    /// Work on a profile's wine prefix without launching anything.
    Prefix {
        #[command(subcommand)]
        action: PrefixCommand,
    },
    /// Start a profile from the Steam interface, on a handheld or anywhere else without a desktop.
    Steam {
        #[command(subcommand)]
        action: SteamAction,
    },
}

#[derive(Args)]
struct GateArgs {
    /// Keep checking at the configured interval until the gate opens or the command is cancelled.
    #[arg(long)]
    wait: bool,
}

#[derive(Subcommand)]
enum SetupCommand {
    Show(TargetArgs),
}

#[derive(Subcommand)]
enum RunnerCommand {
    List,
}

#[derive(Subcommand)]
enum DxvkCommand {
    List(TargetArgs),
}

#[derive(Subcommand)]
enum ImportCommand {
    Xivlauncher(XivImportArgs),
}

#[derive(Subcommand)]
enum FirstRunAction {
    /// Print the checkpoint and its next required step.
    Show,
    /// Apply one core-validated user action encoded as JSON.
    Advance(FirstRunAdvanceArgs),
}

#[derive(Args)]
struct FirstRunAdvanceArgs {
    /// A user-action JSON object. The current checkpoint still validates its position and every
    /// selected candidate before anything is persisted.
    #[arg(long)]
    transition_json: String,
}

/// The terminal's input format for first-run user actions.
///
/// This mirror deliberately lives at the presentation boundary. Core owns the domain transition,
/// while each shell owns how that transition is encoded on its wire.
#[derive(serde::Deserialize)]
#[serde(
    rename_all = "snake_case",
    tag = "kind",
    content = "value",
    deny_unknown_fields
)]
enum FirstRunActionInput {
    ConfirmLegibility,
    DecideImport(ImportDecision),
    SaveAccount(FirstRunAccountInputDto),
    InspectGame { path: PathBuf },
    SelectExistingGame { path: PathBuf },
    SelectInstallLocation { path: PathBuf },
    SelectCredential(CredentialChoice),
    SelectRunner(FirstRunRunnerSelection),
    ContinueWithoutPrefix,
    StartReady,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstRunAccountInputDto {
    square_enix_id: String,
    kind: FirstRunAccountKind,
    never_save_password: bool,
}

impl From<FirstRunAccountInputDto> for FirstRunAccountInput {
    fn from(value: FirstRunAccountInputDto) -> Self {
        Self {
            square_enix_id: value.square_enix_id,
            kind: value.kind,
            never_save_password: value.never_save_password,
        }
    }
}

impl From<FirstRunActionInput> for CoreFirstRunAction {
    fn from(value: FirstRunActionInput) -> Self {
        match value {
            FirstRunActionInput::ConfirmLegibility => {
                let session = if cfg!(windows) {
                    apogee_core::SessionType::Windows
                } else if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                    apogee_core::SessionType::Wayland
                } else if std::env::var_os("DISPLAY").is_some() {
                    apogee_core::SessionType::X11
                } else {
                    apogee_core::SessionType::Unknown
                };
                Self::ConfirmLegibility(apogee_core::LegibilityReading {
                    gpu: None,
                    driver: None,
                    session,
                    render_tier: None,
                })
            }
            FirstRunActionInput::DecideImport(decision) => Self::DecideImport(decision),
            FirstRunActionInput::SaveAccount(account) => Self::SaveAccount(account.into()),
            FirstRunActionInput::InspectGame { path } => Self::InspectGame { path },
            FirstRunActionInput::SelectExistingGame { path } => Self::SelectExistingGame { path },
            FirstRunActionInput::SelectInstallLocation { path } => {
                Self::SelectInstallLocation { path }
            }
            FirstRunActionInput::SelectCredential(credential) => Self::SelectCredential(credential),
            FirstRunActionInput::SelectRunner(runner) => Self::SelectRunner(runner),
            FirstRunActionInput::ContinueWithoutPrefix => Self::ContinueWithoutPrefix,
            FirstRunActionInput::StartReady => Self::StartReady,
        }
    }
}

fn parse_first_run_action(input: &str) -> Result<CoreFirstRunAction, CliError> {
    let action: FirstRunActionInput = serde_json::from_str(input)
        .map_err(|error| format!("invalid first-run action JSON: {error}"))?;
    Ok(action.into())
}

#[derive(Args)]
struct XivImportArgs {
    /// Data directory containing accountsList.json and launcherConfigV3.json.
    path: Option<PathBuf>,
    /// Print the complete finding set without writing accepted rows.
    #[arg(long)]
    dry_run: bool,
    /// Accept only this candidate id. Repeat to select several; omitted accepts every candidate.
    #[arg(long = "accept")]
    accepted: Vec<String>,
}

#[derive(Args)]
struct SupportBundleArgs {
    /// Print the stable disclosure list without creating an archive.
    #[arg(long)]
    contents: bool,
    /// Refuse to overwrite this output archive if it already exists.
    #[arg(long, default_value = "apogee-support.zip")]
    output: PathBuf,
    /// Optional profile name or id whose runner and prefix should be reported.
    #[arg(long)]
    profile: Option<String>,
    /// Validated shell fact in NAME=VALUE form. Unknown names are omitted.
    #[arg(long = "fact")]
    facts: Vec<String>,
}

#[derive(Args)]
struct OptionalTargetArgs {
    /// Profile name or id whose runner and prefix should be reported.
    #[arg(long)]
    profile: Option<String>,
}

#[derive(Subcommand)]
enum SettingsCommand {
    /// Print the current preferences.
    Show,
    /// Print the defaults for launcher and profile launch settings.
    Defaults,
    /// Change a preference. Only the ones named are touched.
    Set(SettingsSetArgs),
}

#[derive(Subcommand)]
enum AccountAction {
    /// List every stored account, including one not yet attached to a profile.
    List,
    /// Change the login id, licence kind, or one-time-password use for an existing account.
    Edit(AccountEditArgs),
}

#[derive(Args)]
struct AccountEditArgs {
    #[command(flatten)]
    target: AccountTargetArgs,
    /// Replacement Square Enix login id.
    #[arg(long)]
    square_enix_id: Option<String>,
    /// Replacement licence: `standard`, `free-trial`, `steam`, `steam-free-trial`, or
    /// `steam:<app-id>`.
    #[arg(long)]
    licence: Option<String>,
    /// Whether this account uses a one-time password.
    #[arg(long)]
    use_otp: Option<bool>,
}

#[derive(Subcommand)]
enum SecretsCommand {
    /// Report which credential store answered and what condition it is in.
    Status,
    /// Create the sealed secret file without changing which backend future writes use.
    CreateFile,
    /// Save a profile's account password, read from the terminal, or from stdin when there is none.
    Save(AccountTargetArgs),
    /// Save the secret a profile's account derives its one-time passwords from, read from stdin, and
    /// stop asking for a code. Takes an `otpauth://` link or the bare base32 secret behind it.
    ///
    /// Read from stdin like every other secret here and never taken as an argument: a shared secret
    /// in `/proc/<pid>/cmdline` is readable by every local user, and it is worse to leak than a code,
    /// which expires in half a minute.
    Totp(AccountTargetArgs),
    /// Delete every secret stored for a profile's account.
    Forget(AccountTargetArgs),
    /// Delete one stored secret for a profile's account.
    Delete(DeleteSecretArgs),
    /// Stop keeping a profile's account password, or start again. Turning it on deletes whatever is
    /// already stored.
    NeverStore(NeverStoreArgs),
    /// Copy a password saved by XIVLauncher into this launcher's store, leaving its copy alone.
    Import(ImportArgs),
    /// Choose where secrets are kept on this machine. Moves nothing: whatever the store being left
    /// behind holds stays there until it is deleted.
    Backend(BackendArgs),
    /// Change the passphrase the sealed file is kept under, and re-seal it under a fresh salt.
    Passphrase,
    /// Delete the sealed file and every secret in it, once the launcher has been pointed somewhere
    /// else. The answer for a forgotten passphrase.
    DestroyFile,
}

/// Where secrets go, as a user names it.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendChoice {
    /// The credential store this platform provides.
    Platform,
    /// A file sealed under a passphrase typed once per run.
    File,
    /// Nothing at all: the password is asked for every time.
    Nothing,
}

impl From<BackendChoice> for SecretBackend {
    fn from(choice: BackendChoice) -> Self {
        match choice {
            BackendChoice::Platform => Self::Platform,
            BackendChoice::File => Self::EncryptedFile,
            BackendChoice::Nothing => Self::Nothing,
        }
    }
}

#[derive(Args)]
struct BackendArgs {
    /// Which store to use from the next run onwards.
    #[arg(long = "to", value_enum)]
    to: BackendChoice,
}

#[derive(Args)]
struct NeverStoreArgs {
    #[command(flatten)]
    target: AccountTargetArgs,
    /// Whether to keep nothing for the account.
    #[arg(long)]
    on: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum SecretKindChoice {
    Password,
    Totp,
}

impl From<SecretKindChoice> for SecretKind {
    fn from(value: SecretKindChoice) -> Self {
        match value {
            SecretKindChoice::Password => Self::Password,
            SecretKindChoice::Totp => Self::TotpSecret,
        }
    }
}

#[derive(Args)]
struct DeleteSecretArgs {
    #[command(flatten)]
    target: AccountTargetArgs,
    /// Which write-only secret to delete.
    #[arg(long, value_enum)]
    kind: SecretKindChoice,
}

#[derive(Args)]
struct ImportArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// The account name the other launcher filed the password under. Defaults to this account's
    /// Square Enix id, lowercased, which is what that launcher stores. Pass it explicitly if the
    /// account was created on a machine whose language folds letters differently.
    #[arg(long)]
    name: Option<String>,
    /// Read from the plaintext password file that launcher writes when it is configured to keep one,
    /// instead of from the platform credential store.
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(Args)]
struct SettingsSetArgs {
    /// Language tag passed to the game client at launch.
    #[arg(long)]
    language: Option<String>,
    /// Keep downloaded patches after they apply. Costs disk, and lets a later repair rebuild broken
    /// ranges from them instead of downloading again.
    #[arg(long)]
    keep_patches: Option<bool>,
    /// Capture the game's settings before applying patches.
    #[arg(long)]
    backup_before_patch: Option<bool>,
    /// How many captures to keep per profile.
    #[arg(long)]
    backups_kept: Option<u32>,
    /// Seconds between checks while `gate --wait` is holding for maintenance to end.
    #[arg(long)]
    frontier_poll_seconds: Option<u64>,
    /// Stop supervising once the game is up.
    #[arg(long)]
    close_after_launch: Option<bool>,
}

/// The graphics and synchronization knobs a profile launches with.
#[derive(Args)]
struct ProfileEnvArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// Synchronization: `auto`, `ntsync`, `fsync`, `esync`, or `none`. `auto` resolves against the
    /// host and the selected runner.
    #[arg(long)]
    sync: Option<String>,
    /// Overlay: `none`, `mangohud`, or `dxvk:<spec>` (e.g. `dxvk:fps,frametimes`).
    #[arg(long)]
    hud: Option<String>,
    /// GPU: `default`, `nvidia`, `mesa`, or `vulkan:<vendor>:<device>`.
    #[arg(long)]
    gpu: Option<String>,
    /// Ask the system for its game performance profile.
    #[arg(long)]
    gamemode: Option<bool>,
    /// Install DXVK's nvapi companion into the prefix, so the game sees the NVIDIA driver features
    /// it exposes. Takes effect on the next `prefix create` or launch, which is what installs it.
    /// Turning it back off stops future installs and stops the DLLs loading; it never deletes them,
    /// since on a Proton prefix they are the runner's own.
    #[arg(long)]
    nvapi: Option<bool>,
}

#[derive(Subcommand)]
enum PrefixCommand {
    /// Create it if it is not there and bring it up to what a launch would.
    Create(TargetArgs),
    /// Report what has drifted. Changes nothing.
    Health(TargetArgs),
    /// Fix what can be fixed in place, and report what is left.
    Fix(TargetArgs),
    /// Delete it and build it again. Everything installed into it is lost, including the game's own
    /// settings, so it asks first unless told not to.
    Recreate(PrefixRecreateArgs),
}

#[derive(Args)]
struct PrefixRecreateArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// Skip the confirmation. For scripts, which have no one to ask.
    #[arg(long)]
    yes: bool,
    /// Capture the game's settings before deleting the prefix. If capture fails, nothing is deleted.
    #[arg(long)]
    backup_config: bool,
}

#[derive(Subcommand)]
enum SteamAction {
    /// Say what this machine is and whether Steam has been told about any profile.
    Status,
    /// Offer a profile in Steam's compatibility-tool list. Steam has to be restarted to see it.
    Register(TargetArgs),
    /// Withdraw the offer. Nothing else in the Steam installation is touched.
    Unregister,
}

#[derive(Subcommand)]
enum DalamudAction {
    /// Say whether this profile loads it.
    Status(TargetArgs),
    /// Load it into the game from the next launch on. It is installed on that launch, not now.
    Enable(TargetArgs),
    /// Stop loading it. Nothing is deleted, and nothing contacts its distribution while it is off.
    Disable(TargetArgs),
}

#[derive(Subcommand)]
enum ProgramAction {
    /// Say which programs this profile runs with the game.
    List(TargetArgs),
    /// Say what the signed catalog says about one program, and whether this profile runs it.
    Status(ProgramArgs),
    /// Run it with the game from the next launch on, and install it into the profile's prefix now,
    /// with no game needed. Dalamud is fetched by the launch that loads it instead.
    Enable(ProgramArgs),
    /// Stop running it. Its files, settings and logs stay in the prefix, and nothing contacts its
    /// sources while it is off. An application's menu entry and window rules go once no profile has
    /// it on.
    Disable(ProgramArgs),
    /// Choose when an installed program starts: with every launch, or only when it is opened.
    Start(ProgramStartArgs),
    /// Open an installed program into the profile's game, waiting for the game to start if it is not
    /// running. This is what its menu entry runs.
    Open(ProgramArgs),
}

#[derive(Args)]
struct ProgramStartArgs {
    /// Which program.
    #[arg(value_enum)]
    program: ProgramArg,
    /// When it starts.
    #[arg(value_enum)]
    when: StartArg,
    #[command(flatten)]
    target: TargetArgs,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum StartArg {
    /// Once the game is up, on every launch.
    WithGame,
    /// Only when it is opened, from its menu entry or `program open`, into a running game.
    WhenOpened,
}

#[derive(Args)]
struct ProgramArgs {
    /// Which program.
    #[arg(value_enum)]
    program: ProgramArg,
    #[command(flatten)]
    target: TargetArgs,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProgramArg {
    Dalamud,
    Xivalexander,
    Act,
}

impl From<ProgramArg> for ProgramName {
    fn from(arg: ProgramArg) -> Self {
        match arg {
            ProgramArg::Dalamud => Self::Dalamud,
            ProgramArg::Xivalexander => Self::Xivalexander,
            ProgramArg::Act => Self::Act,
        }
    }
}

#[derive(Subcommand)]
enum OtpAction {
    /// Say where this profile's account gets its one-time code, and where the listener would sit.
    Status(AccountTargetArgs),
    /// Take the code from a companion app pushing it to this machine, and stop asking for one.
    ///
    /// Opens a port on this machine's network while a login waits, so it asks first.
    Listen(AccountTargetArgs),
    /// Go back to typing the code. Deletes nothing and closes nothing that is not already closed.
    Ask(AccountTargetArgs),
    /// Change where the listener sits and who may reach it. Only the settings named are touched.
    Listener(ListenerArgs),
}

#[derive(Args)]
struct ListenerArgs {
    /// The interface to take. `0.0.0.0` is every interface this machine answers on.
    #[arg(long)]
    bind: Option<IpAddr>,
    /// The port to take. The companion apps dial 4646.
    #[arg(long)]
    port: Option<u16>,
    /// Admit only this address. Repeat for more than one; replaces whatever was pinned before.
    #[arg(long = "allow")]
    allow: Vec<IpAddr>,
    /// Admit anything that can reach the bound interface, clearing any pinned addresses.
    #[arg(long)]
    any: bool,
    /// How many seconds a login waits for a code before giving up.
    #[arg(long)]
    wait: Option<u64>,
}

#[derive(Subcommand)]
enum BackupAction {
    /// Capture the game settings in a profile's prefix.
    Create(BackupCreateArgs),
    /// List a profile's backups, newest first.
    List(TargetArgs),
    /// Put a backup back. The tree it replaces is set aside, not deleted.
    Restore(BackupRestoreArgs),
    /// Delete all but the newest N backups. Only archives this launcher wrote are considered.
    Prune(BackupPruneArgs),
}

#[derive(Args)]
struct BackupCreateArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// A note carried in the archive, such as why it was taken.
    #[arg(long)]
    note: Option<String>,
}

#[derive(Args)]
struct BackupRestoreArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// The archive to restore, as shown by `backup list`.
    #[arg(long)]
    archive: PathBuf,
}

#[derive(Args)]
struct BackupPruneArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// How many to keep. Keeping none is not expressible: it would delete every backup there is.
    #[arg(long, default_value = "5")]
    keep: NonZeroUsize,
}

#[derive(Subcommand)]
enum AddonAction {
    /// List a profile's tools, in the order they run.
    List(TargetArgs),
    /// Add a tool.
    Add(AddonAddArgs),
    /// Remove a tool by its position in the list.
    Remove(AddonIndexArgs),
    /// Include a tool in the next launch.
    Enable(AddonIndexArgs),
    /// Leave a tool out of the next launch without discarding it.
    Disable(AddonIndexArgs),
}

#[derive(Args)]
struct AddonAddArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// Absolute path to the program. A relative path would resolve against wherever the launcher
    /// started, so the same profile would run different code depending on how it was invoked.
    #[arg(long)]
    program: PathBuf,
    /// An argument for the program. Repeat for each; they are passed through verbatim.
    /// Hyphens are allowed, since a tool's own flags are the common case.
    #[arg(long = "arg", allow_hyphen_values = true)]
    args: Vec<String>,
    /// Where it runs: `host` (a native binary or script) or `prefix` (a Windows program).
    #[arg(long, default_value = "host")]
    run_in: String,
    /// When it runs: `with-game`, `with-game-keep-running`, or `on-close`.
    #[arg(long, default_value = "with-game")]
    trigger: String,
}

#[derive(Args)]
struct AddonIndexArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// The tool's position in the list, as shown by `addon list`.
    #[arg(long)]
    index: usize,
}

#[derive(Subcommand)]
enum BenchAction {
    /// Compute frame-consistency metrics from one or more MangoHud frametime CSV logs.
    Analyze(BenchAnalyzeArgs),
}

#[derive(Args)]
struct BenchAnalyzeArgs {
    /// MangoHud CSV files, or directories to scan (non-recursively) for `*.csv`.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Print one JSON array with every metric per log instead of the table. A log that fails to
    /// parse is an object with `file` and `error`.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Create a profile and its account.
    Add(ProfileAddArgs),
    /// List stored profiles.
    List,
    /// Remove a profile (and its account, if no other profile references it).
    Remove(ProfileRemoveArgs),
    /// Change a profile's name, runner, and launch settings without moving its installation.
    Edit(ProfileEditArgs),
    /// Show or change how a profile's launches are tuned.
    Env(ProfileEnvArgs),
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum GamescopeChoice {
    Enabled,
    Disabled,
}

/// Editable profile fields. Identity, ownership, installation paths, prefix, and companion tools
/// are deliberately absent: this command cannot replace them as a side effect of editing launch
/// preferences.
#[derive(Args)]
struct ProfileEditArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// Replacement display name.
    #[arg(long)]
    name: Option<String>,
    /// Replacement runner: `recommended` (the catalog's recommended row) or
    /// `managed:<name>@<version>`.
    #[arg(long)]
    runner: Option<String>,
    /// Service region: `global`, `korea`, or `china`.
    #[arg(long)]
    region: Option<String>,
    /// Replace the game's additional argument vector. Repeat once per argument.
    #[arg(long = "extra-arg", allow_hyphen_values = true)]
    extra_args: Vec<String>,
    /// Replace the additional argument vector with an empty one.
    #[arg(long, conflicts_with = "extra_args")]
    clear_extra_args: bool,
    /// Replace the launcher's final environment overrides, in `NAME=VALUE` form. Repeat per entry.
    #[arg(long = "extra-env", value_name = "NAME=VALUE")]
    extra_env: Vec<String>,
    /// Replace the final environment override table with an empty one.
    #[arg(long, conflicts_with = "extra_env")]
    clear_extra_env: bool,
    /// Replace the outermost-first wrapper list. Repeat once per wrapper.
    #[arg(long = "wrapper", allow_hyphen_values = true)]
    wrappers: Vec<String>,
    /// Replace the wrapper list with an empty one.
    #[arg(long, conflicts_with = "wrappers")]
    clear_wrappers: bool,
    /// Synchronization: `auto`, `ntsync`, `fsync`, `esync`, or `none`.
    #[arg(long)]
    sync: Option<String>,
    /// Overlay: `none`, `mangohud`, or `dxvk:<spec>`.
    #[arg(long)]
    hud: Option<String>,
    /// GPU: `default`, `nvidia`, `mesa`, or `vulkan:<vendor>:<device>`.
    #[arg(long)]
    gpu: Option<String>,
    /// Whether to install and load the DXVK nvapi companion.
    #[arg(long)]
    nvapi: Option<bool>,
    /// Enable or disable the gamescope wrapper. Enabling preserves existing gamescope fields and
    /// starts from its defaults when it was previously disabled.
    #[arg(long, value_enum)]
    gamescope: Option<GamescopeChoice>,
    /// Gamescope output width.
    #[arg(long, requires = "gamescope")]
    gamescope_width: Option<u32>,
    /// Let gamescope choose its output width.
    #[arg(long, requires = "gamescope", conflicts_with = "gamescope_width")]
    clear_gamescope_width: bool,
    /// Gamescope output height.
    #[arg(long, requires = "gamescope")]
    gamescope_height: Option<u32>,
    /// Let gamescope choose its output height.
    #[arg(long, requires = "gamescope", conflicts_with = "gamescope_height")]
    clear_gamescope_height: bool,
    /// Gamescope refresh rate in Hz.
    #[arg(long, requires = "gamescope")]
    gamescope_refresh: Option<u32>,
    /// Let gamescope choose its output refresh rate.
    #[arg(long, requires = "gamescope", conflicts_with = "gamescope_refresh")]
    clear_gamescope_refresh: bool,
    /// Whether gamescope runs fullscreen.
    #[arg(long, requires = "gamescope")]
    gamescope_fullscreen: Option<bool>,
    /// Whether gamescope requests HDR output.
    #[arg(long, requires = "gamescope")]
    gamescope_hdr: Option<bool>,
    /// Replace gamescope's additional argument vector. Repeat once per argument.
    #[arg(
        long = "gamescope-arg",
        allow_hyphen_values = true,
        requires = "gamescope"
    )]
    gamescope_extra: Vec<String>,
    /// Replace gamescope's additional argument vector with an empty one.
    #[arg(long, requires = "gamescope", conflicts_with = "gamescope_extra")]
    clear_gamescope_args: bool,
    /// Whether to ask the system for its game performance profile.
    #[arg(long)]
    gamemode: Option<bool>,
    /// Whether to load Dalamud into the game.
    #[arg(long)]
    dalamud: Option<bool>,
    /// Whether to run XivAlexander beside the game.
    #[arg(long)]
    xivalexander: Option<bool>,
    /// Whether to run ACT with its FFXIV parsing plugin beside the game.
    #[arg(long)]
    act: Option<bool>,
}

#[derive(Args)]
struct ProfileRemoveArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// Report what would be removed without changing anything.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct ProfileAddArgs {
    /// A display name for the profile.
    #[arg(long)]
    name: String,
    /// The Square Enix login id for the account.
    #[arg(long)]
    user: String,
    /// The game installation directory (the parent of `boot/` and `game/`).
    #[arg(long)]
    game_path: PathBuf,
    /// The runner: `recommended` (the catalog's recommended row) or `managed:<name>@<version>`.
    #[arg(long, default_value = "recommended")]
    runner: String,
    /// The account uses a one-time password.
    #[arg(long)]
    otp: bool,
    /// How the account is licensed: `standard`, `free-trial`, `steam`, `steam-free-trial`, or
    /// `steam:<app-id>` for an app id none of those name.
    #[arg(long, default_value = "standard")]
    licence: String,
    /// The service region: `global`, `korea`, or `china`.
    #[arg(long, default_value = "global")]
    region: String,
}

#[derive(Args)]
struct TargetArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
}

#[derive(Args)]
struct AccountTargetArgs {
    /// Profile id or unique name whose account should be used.
    #[arg(long, required_unless_present = "account", conflicts_with = "account")]
    profile: Option<String>,
    /// Account id. Works before the account has a profile.
    #[arg(long, required_unless_present = "profile", conflicts_with = "profile")]
    account: Option<Uuid>,
}

#[derive(Args)]
struct RepairArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// Read one repo's block index from a local `.apzi` instead of the signed catalog, as
    /// `repo=path` (repos: `boot`, `game`, `ex1`..`ex5`). Repeatable; repos not named still resolve
    /// through the catalog. For when the catalog host is unreachable, or for an index you rebuilt
    /// yourself from kept patch files (kept when the `keep-patches` setting is on) with
    /// `cargo run -p apogee-zipatch --example zipatch_tool -- index <out.apzi> <version> <patch>..`.
    /// The index must still describe the repo's installed version; a mismatch is refused.
    #[arg(long)]
    local_index: Vec<String>,
}

/// The arguments of a flow that authenticates. Deliberately only the profile: the password and the
/// one-time code are read from the terminal or stdin, never taken as an argument.
#[derive(Args)]
struct PlayArgs {
    /// Profile id or unique name.
    #[arg(long)]
    profile: String,
    /// Read the password from the account store or prompt securely for this run.
    #[arg(long, value_enum, default_value_t = PasswordChoice::Prompt)]
    password_source: PasswordChoice,
}

#[derive(Clone, Copy, ValueEnum)]
enum PasswordChoice {
    Stored,
    Prompt,
}

/// Stop this process being written to disk if it dies.
///
/// The sealed secret file derives its key once and holds it for the run, so a dump taken while the
/// store is open carries the key, and the key plus the file beside it is every password in the store
/// with no passphrase and no derivation work. A dump attached to a bug report or caught in a backup
/// travels the same way a stolen file does.
///
/// Both calls are needed and neither is redundant. `PR_SET_DUMPABLE` is what actually stops it: when
/// `core_pattern` is a pipe the kernel hands the handler an unlimited size, so `RLIMIT_CORE` alone
/// would not. The limit covers a plain-file `core_pattern`, and unlike the dumpable flag it survives
/// an `execve`, so it reaches the game and the runner this process starts too.
///
/// What it costs: crash diagnostics. A segfault anywhere in the launcher, or in what it spawns,
/// leaves an exit status and nothing to open. What it does not cover: swap and hibernation, which
/// write the same pages by a route no process-level flag reaches.
#[cfg(target_os = "linux")]
fn keep_this_process_off_disk() {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

    if let Err(err) = set_dumpable_behavior(DumpableBehavior::NotDumpable) {
        eprintln!("warning: this process can still be dumped to disk: {err}");
    }
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    if let Err(err) = setrlimit(Resource::Core, none) {
        eprintln!("warning: core dumps of this process are still allowed: {err}");
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    keep_this_process_off_disk();
    let cli = Cli::parse();
    if let Err(err) = init_logging(cli.log.as_deref()) {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", describe(err.as_ref()));
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, CliError> {
    if cli.dump_codes {
        for code in ALL_CODES {
            println!("{code}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Reading what the machine is, and withdrawing a registration, are answerable without the store.
    // They have to be: the environment a game session hands a program is minimal, and these are the
    // two commands worth running when a launch from that session has gone wrong.
    if let Some(Commands::Steam { action }) = &cli.command
        && !matches!(action, SteamAction::Register(_))
    {
        return steam_without_store(action);
    }

    let event_format = if cli.events_json {
        EventFormat::Json
    } else {
        EventFormat::Human
    };
    let command = cli.command.ok_or("a command is required")?;
    let core = build_core()?;
    match command {
        Commands::Account { action } => {
            account(&core, action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Profile {
            action: ProfileAction::Edit(args),
        } => {
            let mut profile = resolve_profile(&core, &args.profile)?;
            let before = profile.launch.clone();
            let runner = match &args.runner {
                Some(spec) => Some(resolve_runner(&core, spec).await?),
                None => None,
            };
            apply_profile_edit(&mut profile, &args, runner)?;
            // The user typed every flag on this line, including any that turns a companion on.
            core.save_profile_with_consent(&profile, ProgramConsent::granted())?;
            println!("updated profile {} \"{}\"", profile.id, profile.name);
            // A program this switched on is installed now, as `program enable` does.
            let mut status = ExitCode::SUCCESS;
            for name in ProgramName::ALL {
                if name != ProgramName::Dalamud
                    && name.is_on(&profile.launch)
                    && !name.is_on(&before)
                    && install_now(&core, &profile, name, event_format).await != ExitCode::SUCCESS
                {
                    status = ExitCode::FAILURE;
                }
            }
            Ok(status)
        }
        Commands::Profile { action } => {
            profile(&core, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status(args) => {
            let profile = resolve_profile(&core, &args.profile)?.id;
            print!("{}", render_next_action(&core.next_action(profile).await?));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Login(args) => {
            let (profile, password, otp) = gather(&core, &args)?;
            Ok(drive(
                &core,
                Command::Login {
                    profile,
                    password,
                    otp,
                },
                event_format,
            )
            .await)
        }
        Commands::Launch(args) => {
            let profile = resolve_profile(&core, &args.profile)?.id;
            Ok(drive(&core, Command::Launch { profile }, event_format).await)
        }
        Commands::Play(args) => {
            let (profile, password, otp) = gather(&core, &args)?;
            Ok(drive(
                &core,
                Command::PatchAndPlay {
                    profile,
                    password,
                    otp,
                },
                event_format,
            )
            .await)
        }
        Commands::Patch(args) => {
            let (profile, password, otp) = gather(&core, &args)?;
            Ok(drive(
                &core,
                Command::Patch {
                    profile,
                    password,
                    otp,
                },
                event_format,
            )
            .await)
        }
        Commands::Install(args) => {
            let (profile, password, otp) = gather(&core, &args)?;
            Ok(drive(
                &core,
                Command::Install {
                    profile,
                    password,
                    otp,
                },
                event_format,
            )
            .await)
        }
        Commands::News => {
            Ok(drive(&core, Command::Frontier(FrontierQuery::News), event_format).await)
        }
        Commands::Banners => Ok(drive(
            &core,
            Command::Frontier(FrontierQuery::Banners),
            event_format,
        )
        .await),
        Commands::Gate(args) => Ok(drive(
            &core,
            Command::Frontier(FrontierQuery::Gate { wait: args.wait }),
            event_format,
        )
        .await),
        Commands::Setup { action } => match action {
            SetupCommand::Show(args) => {
                let profile = resolve_profile(&core, &args.profile)?.id;
                for item in core.resolved_setup(profile).await? {
                    match item.value {
                        SetupValue::Runner { name, version } => println!(
                            "runner\t{name}\t{}\t{:?}",
                            version.as_deref().unwrap_or("unknown"),
                            item.source
                        ),
                        SetupValue::Sync(sync) => {
                            println!("sync\t{sync:?}\t{:?}", item.source)
                        }
                        SetupValue::Gpu {
                            selection,
                            identity,
                        } => println!(
                            "gpu\t{selection:?}\t{}\t{:?}",
                            identity.as_deref().unwrap_or("unknown"),
                            item.source
                        ),
                        SetupValue::Dxvk { version, nvapi } => println!(
                            "dxvk\t{}\tnvapi={nvapi}\t{:?}",
                            version.as_deref().unwrap_or("not installed"),
                            item.source
                        ),
                        SetupValue::Dalamud { enabled } => {
                            println!("dalamud\tenabled={enabled}\t{:?}", item.source)
                        }
                        SetupValue::Program { program, enabled } => println!(
                            "program\t{}\tenabled={enabled}\t{:?}",
                            program.key(),
                            item.source
                        ),
                        _ => println!("setup\tunknown\t{:?}", item.source),
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Runner { action } => match action {
            RunnerCommand::List => {
                print_catalog_rows(&core.runner_catalog().await?);
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Dxvk { action } => match action {
            DxvkCommand::List(args) => {
                let profile = resolve_profile(&core, &args.profile)?.id;
                print_catalog_rows(&core.dxvk_catalog(profile).await?);
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Import { action } => match action {
            ImportCommand::Xivlauncher(args) => import_xivlauncher(&core, args, event_format).await,
        },
        Commands::SupportBundle(args) => {
            if args.contents {
                for part in apogee_core::support_bundle_contents() {
                    println!("{}", part.file_name());
                }
                return Ok(ExitCode::SUCCESS);
            }
            let profile = args
                .profile
                .as_deref()
                .map(|target| resolve_profile(&core, target).map(|profile| profile.id))
                .transpose()?;
            let facts = args
                .facts
                .iter()
                .map(|fact| {
                    fact.split_once('=')
                        .map(|(name, value)| (name.to_owned(), value.to_owned()))
                        .ok_or_else(|| format!("invalid fact {fact:?}; expected NAME=VALUE"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if matches!(event_format, EventFormat::Json) {
                let mut wrote_bundle = false;
                let status = drive_observing(
                    &core,
                    Command::SupportBundle { profile, facts },
                    event_format,
                    |event| {
                        if let Event::SupportBundle(bundle) = event {
                            bundle.write_to(&args.output)?;
                            wrote_bundle = true;
                        }
                        Ok(())
                    },
                )
                .await?;
                if status == ExitCode::SUCCESS && !wrote_bundle {
                    return Err("support-bundle flow succeeded without an archive".into());
                }
                return Ok(status);
            }
            core.create_support_bundle(&args.output, profile, facts)?;
            println!("{}", args.output.display());
            Ok(ExitCode::SUCCESS)
        }
        Commands::SystemReport(args) => {
            let profile = args
                .profile
                .as_deref()
                .map(|target| resolve_profile(&core, target).map(|profile| profile.id))
                .transpose()?;
            print!("{}", core.system_report(profile)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::FirstRun { action } => match action {
            None | Some(FirstRunAction::Show) => Ok(drive(
                &core,
                Command::FirstRun(FirstRunRequest::Read),
                event_format,
            )
            .await),
            Some(FirstRunAction::Advance(args)) => {
                let action = parse_first_run_action(&args.transition_json)?;
                Ok(drive(
                    &core,
                    Command::FirstRun(FirstRunRequest::Advance(action)),
                    event_format,
                )
                .await)
            }
        },
        Commands::Repair(args) => {
            let profile = resolve_profile(&core, &args.profile)?.id;
            let local_indexes = parse_local_indexes(&args.local_index)?;
            Ok(drive(
                &core,
                Command::Repair {
                    profile,
                    local_indexes,
                },
                event_format,
            )
            .await)
        }
        Commands::Bench { action } => bench(action),
        Commands::Addon { action } => {
            addon(&core, action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Backup { action } => {
            backup(&core, action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Dalamud { action } => {
            dalamud(&core, action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Program {
            action: ProgramAction::Enable(args),
        } => {
            let profile = resolve_profile(&core, &args.target.profile)?;
            let name = ProgramName::from(args.program);
            let profile = core.enable_program(profile.id, name, ProgramConsent::granted())?;
            println!("enabled {} for {}", name.key(), profile.name);
            println!("{TRUST_SENTENCE}");
            if name == ProgramName::Dalamud {
                println!("it is installed on the next launch");
                return Ok(ExitCode::SUCCESS);
            }
            Ok(install_now(&core, &profile, name, event_format).await)
        }
        Commands::Program {
            action: ProgramAction::Open(args),
        } => {
            let profile = resolve_profile(&core, &args.target.profile)?;
            let program = ProgramName::from(args.program);
            let what = program.desktop_name().unwrap_or(program.key());
            let icon = program.desktop_icon().unwrap_or("apogee");
            let command = Command::OpenProgram {
                profile: profile.id,
                program,
            };
            // Run from a menu entry there is no terminal to read anything in, so a wait for the game
            // and a failure are also put up as desktop notifications.
            let menu = !std::io::IsTerminal::is_terminal(&io::stderr());
            let mut failure = None;
            let status = drive_observing(&core, command, event_format, |event| {
                match event {
                    Event::State(FlowState::WaitingForGame) if menu => {
                        notify(icon, &format!("{what} opens once the game starts."));
                    }
                    Event::Error(error) if failure.is_none() => {
                        failure = Some(open_failure_text(error, what));
                    }
                    _ => {}
                }
                Ok(())
            })
            .await?;
            if let Some(text) = failure
                && menu
            {
                notify(icon, &text);
            }
            Ok(status)
        }
        Commands::Program { action } => {
            program(&core, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Otp { action } => {
            otp(&core, action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Secrets { action } => {
            secrets(&core, action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Settings { action } => {
            settings(&core, action)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Prefix { action } => prefix(&core, action, event_format).await,
        Commands::Steam { action } => steam_register(&core, action),
    }
}

/// What a sweep of an account's secrets left in the store, when it left something. `None` is a clean
/// sweep, which each caller words for itself.
///
/// The two lines say different things on purpose. One reports a sweep that reached nothing, where
/// there may or may not be a secret somewhere the launcher could not see; the other reports a store
/// that answered and deleted nothing, where there certainly is one and only the platform's own
/// keyring tool can remove it. Printing the first line for the second case tells a user their
/// password is probably gone when it is definitely not.
fn secrets_left_behind(sweep: SecretSweep) -> Option<&'static str> {
    match sweep {
        SecretSweep::Swept => None,
        SecretSweep::Unanswered => {
            Some("no secret store answered, so anything it holds for that account is still there")
        }
        SecretSweep::LeftBehind => Some(concat!(
            "the credential store holds more than one item matching that account, so it deleted ",
            "none of them and the secret is still in it; remove it with the system keyring tool",
        )),
        // The set is `#[non_exhaustive]`, and a condition this build cannot name must not be
        // rendered as the clean sweep it is not.
        _ => Some("the sweep did not finish, so the account's secrets may still be stored"),
    }
}

/// The secrets the launcher keeps, and where they come from.
///
/// There is no verb that prints one. A saved secret is read inside the login flow and nowhere else,
/// so no amount of driving this binary gets a password, or the secret a one-time password is derived
/// from, back out of the store.
fn secrets(core: &Core, action: SecretsCommand) -> Result<(), CliError> {
    match action {
        SecretsCommand::Status => {
            let report = core.secrets_report();
            println!("backend  {:?}", report.backend);
            println!("state    {:?}", report.state);
            println!("file     {}", core.secrets_path().display());
            println!("at path  {:?}", core.secrets_file_state());
            match &report.sandbox {
                Some(sandbox) => println!("sandbox  {sandbox:?}"),
                None => println!("sandbox  none"),
            }
            println!("usable   {}", report.is_usable());
            Ok(())
        }
        SecretsCommand::CreateFile => {
            ensure_secrets_file(core)?;
            Ok(())
        }
        SecretsCommand::Save(args) => {
            let account = resolve_account(core, &args)?.id;
            core.store_secret(account, SecretKind::Password, read_password()?)?;
            println!("saved the password for account {account}");
            Ok(())
        }
        SecretsCommand::Totp(args) => {
            let account = resolve_account(core, &args)?.id;
            let offered = read_line_erased("otpauth link or secret: ")?;
            let text = std::str::from_utf8(offered.expose())
                .map_err(|_| "what was typed is not valid text")?;
            let deviations = core.import_totp_secret(account, text)?;
            println!("saved the one-time-password secret for account {account}");
            println!("account {account} will generate its own codes from now on");
            // Stored exactly as it was given, so the answer is a warning rather than a refusal: the
            // secret may well be right for somewhere else, and rewriting it to what the login server
            // takes would produce wrong codes with nothing said.
            for deviation in &deviations {
                println!("warning: {}", render_deviation(deviation));
            }
            Ok(())
        }
        SecretsCommand::Forget(args) => {
            let account = resolve_account(core, &args)?.id;
            match secrets_left_behind(core.forget_secrets(account)?) {
                None => println!("forgot every secret stored for account {account}"),
                Some(left) => println!("{left}"),
            }
            Ok(())
        }
        SecretsCommand::Delete(args) => {
            let account = resolve_account(core, &args.target)?.id;
            core.delete_secret(account, args.kind.into())?;
            println!("deleted the selected secret for account {account}");
            Ok(())
        }
        SecretsCommand::NeverStore(args) => {
            let id = resolve_account(core, &args.target)?.id;
            if let Some(sweep) = core.set_never_store(id, args.on)?
                && let Some(left) = secrets_left_behind(sweep)
            {
                println!("{left}");
            }
            if args.on {
                println!("account {id} will be asked for its password every time");
            } else {
                println!("account {id} will keep its password again");
            }
            Ok(())
        }
        SecretsCommand::Backend(args) => {
            secrets_backend(core, args.to)?;
            Ok(())
        }
        SecretsCommand::Passphrase => {
            if !matches!(core.secrets_file_state(), FileState::Sealed { .. }) {
                println!(
                    "there is no sealed secret file at {}",
                    core.secrets_path().display()
                );
                return Ok(());
            }
            let current = read_passphrase("Current secret file passphrase: ")?;
            let new = read_new_passphrase()?;
            core.change_secrets_file_passphrase(&current, &new)?;
            println!("re-sealed the secret file under the new passphrase");
            Ok(())
        }
        SecretsCommand::DestroyFile => {
            if core.settings()?.secret_backend == SecretBackend::EncryptedFile {
                println!(
                    "the launcher is still set to use the secret file; run `secrets backend --to platform` \
                     or `--to nothing` first"
                );
                return Ok(());
            }
            println!(
                "this deletes {} and every password and one-time-password secret in it. \
                 Nothing recovers them.",
                core.secrets_path().display()
            );
            if !confirmed("destroy")? {
                println!("left alone");
                return Ok(());
            }
            if core.remove_secrets_file(Consent::granted())? {
                println!("deleted the secret file");
            } else {
                println!("there was no secret file to delete");
            }
            Ok(())
        }
        SecretsCommand::Import(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            let account = core.account(profile.account)?;
            let name = args.name.unwrap_or_else(|| account.sqex_id.to_lowercase());
            let key = ForeignKey::from_stored_name(name);
            let source: Box<dyn ImportSource> = match args.file {
                Some(path) => Box::new(ForeignSecretsFile::at(path)),
                None => Box::new(ForeignCredentialStore::new()),
            };
            match core.import_password(account.id, source.as_ref(), &key)? {
                ImportOutcome::Imported => {
                    println!("imported the password for {}", key.name());
                }
                ImportOutcome::Nothing => {
                    println!("no saved password found for {}", key.name());
                }
                // Not "nothing found": nothing was looked at. Saying otherwise would tell a user
                // their other launcher has no password saved, and send them off to retype one they
                // may already have. The other source is named because it is the one that works here.
                ImportOutcome::Unsupported => {
                    println!(
                        "cannot read the credential store on this platform, so nothing was checked \
                         for {}; pass --file with the other launcher's exported password file to \
                         import from that instead",
                        key.name()
                    );
                }
                // `ImportOutcome` is `#[non_exhaustive]`, and every arm but the first stored
                // nothing, so a condition added later is reported as one.
                _ => println!("nothing was imported for {}", key.name()),
            }
            Ok(())
        }
    }
}

/// Switch where secrets are kept from the next run onwards.
///
/// Switching to the sealed file is the one direction that needs anything of the user, because it is
/// the only one that creates something: a typed confirmation and a new passphrase, in that order.
/// Nothing is moved in either direction, and the reason is said out loud rather than left to be
/// discovered: this shell cannot read a password out of the store it is leaving, by design.
fn secrets_backend(core: &Core, choice: BackendChoice) -> Result<(), CliError> {
    let mut settings = core.settings()?;
    let chosen = SecretBackend::from(choice);

    if chosen == SecretBackend::EncryptedFile && !ensure_secrets_file(core)? {
        return Ok(());
    }

    settings.secret_backend = chosen;
    core.save_settings(&settings)?;
    match chosen {
        SecretBackend::Platform => println!("secrets will go to the platform credential store"),
        SecretBackend::EncryptedFile => println!("secrets will go to the sealed file"),
        SecretBackend::Nothing => {
            println!("no secret will be kept, and a password is asked every time")
        }
        _ => println!("secret backend changed"),
    }
    println!("takes effect on the next run; nothing already saved was moved or deleted");
    Ok(())
}

/// Ensure the sealed file exists, returning false only when creation was explicitly declined.
fn ensure_secrets_file(core: &Core) -> Result<bool, CliError> {
    match core.secrets_file_state() {
        FileState::Sealed { work } => {
            println!(
                "using the secret file already at {} ({} KiB over {} passes)",
                core.secrets_path().display(),
                work.memory_kib(),
                work.passes()
            );
        }
        FileState::Absent => {
            println!("a secret file is weaker than a platform credential store, not stronger:");
            println!("  it protects a copy of the file taken off this machine, no more");
            println!("  anything running as you can read the file and watch you type");
            println!("  a forgotten passphrase means the saved passwords are gone");
            println!(
                "  the derived key is forgotten after five idle minutes, so expect another prompt"
            );
            if !confirmed("encrypt")? {
                println!("left alone");
                return Ok(false);
            }
            let passphrase = read_new_passphrase()?;
            core.create_secrets_file(Consent::granted(), &passphrase)?;
            println!("created {}", core.secrets_path().display());
        }
        FileState::Unreadable => {
            return Err(format!(
                "something at {} cannot be read",
                core.secrets_path().display()
            )
            .into());
        }
        // Anything else at the path, including a condition a later build reports, is refused rather
        // than created over: creation must never overwrite a store this build cannot open.
        _ => {
            return Err(format!(
                "something at {} is not a secret file this build can open",
                core.secrets_path().display()
            )
            .into());
        }
    }
    Ok(true)
}

/// The launcher's own preferences, read and written whole.
fn settings(core: &Core, action: SettingsCommand) -> Result<(), CliError> {
    match action {
        SettingsCommand::Show => {
            let s = core.settings()?;
            println!("language            {}", s.language);
            println!("secret_backend      {:?}", s.secret_backend);
            println!("close_after_launch  {}", s.close_after_launch);
            println!("keep_patches        {}", s.keep_patches);
            println!("backups_kept        {}", s.backups_kept);
            println!("backup_before_patch {}", s.backup_before_patch);
            println!("frontier_poll_secs  {}", s.frontier_poll_seconds);
            // Where a user looks for machine-wide state, and where the listener sits is exactly that.
            // Nothing here says whether it is in use: that is per account, and `otp status` says it.
            print_listener_settings(&s.otp_listener);
            Ok(())
        }
        SettingsCommand::Defaults => {
            let defaults = core.defaults();
            let s = defaults.settings;
            println!("language            {}", s.language);
            println!("secret_backend      {:?}", s.secret_backend);
            println!("close_after_launch  {}", s.close_after_launch);
            println!("keep_patches        {}", s.keep_patches);
            println!("backups_kept        {}", s.backups_kept);
            println!("backup_before_patch {}", s.backup_before_patch);
            println!("frontier_poll_secs  {}", s.frontier_poll_seconds);
            print_listener_settings(&s.otp_listener);
            println!("launch               {:?}", defaults.launch);
            Ok(())
        }
        SettingsCommand::Set(args) => {
            let mut s = core.settings()?;
            apply_settings_edit(&mut s, &args);
            core.save_settings(&s)?;
            println!("saved");
            Ok(())
        }
    }
}

fn apply_settings_edit(settings: &mut Settings, args: &SettingsSetArgs) {
    if let Some(value) = &args.language {
        settings.language.clone_from(value);
    }
    if let Some(value) = args.keep_patches {
        settings.keep_patches = value;
    }
    if let Some(value) = args.backup_before_patch {
        settings.backup_before_patch = value;
    }
    if let Some(value) = args.backups_kept {
        settings.backups_kept = value;
    }
    if let Some(value) = args.frontier_poll_seconds {
        settings.frontier_poll_seconds = value;
    }
    if let Some(value) = args.close_after_launch {
        settings.close_after_launch = value;
    }
}

/// Show or change how a profile's launches are tuned. With no knob named it prints what is set;
/// anything left unset resolves against the host and the runner at launch time rather than here.
fn profile_env(core: &Core, args: ProfileEnvArgs) -> Result<(), CliError> {
    let mut profile = resolve_profile(core, &args.profile)?;
    let changing = args.sync.is_some()
        || args.hud.is_some()
        || args.gpu.is_some()
        || args.gamemode.is_some()
        || args.nvapi.is_some();

    if let Some(spec) = &args.sync {
        profile.launch.sync = parse_sync(spec)?;
    }
    if let Some(spec) = &args.hud {
        profile.launch.hud = parse_hud(spec)?;
    }
    if let Some(spec) = &args.gpu {
        profile.launch.gpu = parse_gpu(spec)?;
    }
    if let Some(v) = args.gamemode {
        profile.launch.gamemode = v;
    }
    if let Some(v) = args.nvapi {
        profile.launch.nvapi = v;
    }
    if changing {
        core.save_profile(&profile)?;
    }

    println!("sync      {}", render_sync(profile.launch.sync));
    println!("hud       {}", render_hud(&profile.launch.hud));
    println!("gpu       {}", render_gpu(&profile.launch.gpu));
    println!("gamemode  {}", profile.launch.gamemode);
    println!("nvapi     {}", profile.launch.nvapi);
    Ok(())
}

fn parse_sync(spec: &str) -> Result<SyncChoice, CliError> {
    Ok(match spec {
        "auto" => SyncChoice::Auto,
        "ntsync" => SyncChoice::Ntsync,
        "fsync" => SyncChoice::Fsync,
        "esync" => SyncChoice::Esync,
        "none" => SyncChoice::None,
        other => return Err(format!("unknown sync {other:?}").into()),
    })
}

fn render_sync(sync: SyncChoice) -> &'static str {
    match sync {
        SyncChoice::Auto => "auto",
        SyncChoice::Ntsync => "ntsync",
        SyncChoice::Fsync => "fsync",
        SyncChoice::Esync => "esync",
        SyncChoice::None => "none",
    }
}

fn parse_hud(spec: &str) -> Result<Hud, CliError> {
    Ok(match spec {
        "none" => Hud::None,
        "mangohud" => Hud::Mango,
        other => match other.strip_prefix("dxvk:") {
            Some(inner) if !inner.is_empty() => Hud::Dxvk(inner.to_owned()),
            _ => return Err(format!("unknown hud {other:?}").into()),
        },
    })
}

fn render_hud(hud: &Hud) -> String {
    match hud {
        Hud::None => "none".to_owned(),
        Hud::Mango => "mangohud".to_owned(),
        Hud::Dxvk(spec) => format!("dxvk:{spec}"),
    }
}

fn parse_gpu(spec: &str) -> Result<GpuSelect, CliError> {
    Ok(match spec {
        "default" => GpuSelect::Default,
        "nvidia" => GpuSelect::NvidiaPrime,
        "mesa" => GpuSelect::MesaPrime,
        other => match other.strip_prefix("vulkan:") {
            Some(inner) if !inner.is_empty() => GpuSelect::VulkanDevice(inner.to_owned()),
            _ => return Err(format!("unknown gpu {other:?}").into()),
        },
    })
}

fn render_gpu(gpu: &GpuSelect) -> String {
    match gpu {
        GpuSelect::Default => "default".to_owned(),
        GpuSelect::NvidiaPrime => "nvidia".to_owned(),
        GpuSelect::MesaPrime => "mesa".to_owned(),
        GpuSelect::VulkanDevice(sel) => format!("vulkan:{sel}"),
    }
}

/// Working on a profile's prefix. The destructive one confirms first: it discards everything
/// installed into the prefix, including the settings the game keeps there.
async fn prefix(
    core: &Core,
    action: PrefixCommand,
    event_format: EventFormat,
) -> Result<ExitCode, CliError> {
    let (target, act) = match &action {
        PrefixCommand::Create(args) => (&args.profile, PrefixAction::Create),
        PrefixCommand::Health(args) => (&args.profile, PrefixAction::Check),
        PrefixCommand::Fix(args) => (&args.profile, PrefixAction::Fix),
        PrefixCommand::Recreate(args) => (
            &args.profile,
            PrefixAction::Recreate {
                backup_config: args.backup_config,
            },
        ),
    };
    let profile = resolve_profile(core, target)?.id;

    if let PrefixCommand::Recreate(args) = &action
        && !args.yes
    {
        println!("this deletes the prefix and everything installed into it, including the game's");
        if args.backup_config {
            println!("own settings. Their backup must complete before deletion begins.");
        } else {
            println!("own settings. `--backup-config` captures those first.");
        }
        let expected = resolve_profile(core, target)?.name;
        let answer = prompt_line("type the profile name to confirm: ")?;
        // An empty answer never confirms, whatever the profile is called. Without this a profile
        // created with an empty name would be destroyed by a closed stdin, which is what a script or
        // a cron job hands this.
        if answer.trim().is_empty() || answer.trim() != expected {
            println!("not recreating");
            return Ok(ExitCode::SUCCESS);
        }
    }

    Ok(drive(
        core,
        Command::Prefix {
            profile,
            action: act,
        },
        event_format,
    )
    .await)
}

/// One line per problem found, or a line saying there were none.
///
/// The setup a prefix is missing counts as a problem alongside the structural ones, and a catalog
/// that could not be read is its own line rather than an absence: "nothing wrong" has to mean the
/// check looked at both halves and found nothing.
fn render_health(report: &PrefixReport) -> String {
    if report.nothing_wrong() {
        return "prefix: nothing wrong".to_owned();
    }
    let missing = report.missing_setup.as_deref().unwrap_or_default();
    let mut lines: Vec<String> = report
        .health
        .issues
        .iter()
        .map(render_health_issue)
        .collect();
    lines.extend(
        missing
            .iter()
            .map(|name| format!("missing setup {name} (fix applies it)")),
    );
    if report.missing_setup.is_none() {
        lines.push("the component catalog could not be read, so what setup this prefix is missing is unknown".to_owned());
    }
    let mut out = format!("prefix: {} problem(s)", lines.len());
    for line in lines {
        out.push_str("\n  ");
        out.push_str(&line);
    }
    out
}

/// One line per parameter of an imported secret the login server will not accept a code from. The
/// core decides what counts and names both halves of every comparison; this only writes the
/// sentence, so what counts as accepted is never spelled out twice.
fn render_deviation(deviation: &Deviation) -> String {
    match deviation {
        Deviation::Algorithm { offered, accepted } => format!(
            "this secret is hashed with {}, and the login server only takes {}",
            offered.label(),
            accepted.label()
        ),
        Deviation::Digits { offered, accepted } => format!(
            "this secret makes {offered}-digit codes, and the login server only takes {accepted}"
        ),
        Deviation::Period { offered, accepted } => format!(
            "this secret's codes change every {offered} seconds, and the login server expects {accepted}"
        ),
        // `Deviation` is `#[non_exhaustive]`: a parameter named later is still a parameter that will
        // not be accepted, and saying so is better than printing nothing at all.
        _ => "this secret has a setting the login server does not take".to_owned(),
    }
}

fn render_health_issue(issue: &HealthIssue) -> String {
    match issue {
        HealthIssue::MissingSkeleton { path } => {
            format!("missing prefix file {} (fix rebuilds it)", path.display())
        }
        HealthIssue::DriveMapping {
            letter,
            expected,
            found,
        } => match found {
            Some(found) => format!(
                "drive {letter}: points at {} instead of {} (fix rewrites it)",
                found.display(),
                expected.display()
            ),
            None => format!(
                "drive {letter}: is missing, should be {} (fix rewrites it)",
                expected.display()
            ),
        },
        HealthIssue::RunnerMismatch { recorded, expected } => format!(
            "built with {} {} but the profile now selects {} {}: only `prefix recreate` resolves this",
            recorded.name, recorded.version, expected.name, expected.version
        ),
        HealthIssue::MissingDxvkDll { dll, .. } => {
            format!("{dll} is recorded as installed but is not there (fix reinstalls it)")
        }
        HealthIssue::MissingNvapi => {
            "this profile asks for the dxvk-nvapi companion and the prefix does not have it \
             (fix installs it, where the catalog publishes one)"
                .to_owned()
        }
        _ => "an unrecognized problem".to_owned(),
    }
}

/// The Steam commands that answer without opening the store: what this machine is, and withdrawing a
/// registration.
#[cfg(unix)]
fn steam_without_store(action: &SteamAction) -> Result<ExitCode, CliError> {
    let installs = apogee_core::steam_installs();
    match action {
        SteamAction::Status => {
            let identity = apogee_core::HostIdentity::detect();
            println!(
                "machine: {}{}{}",
                describe_machine(identity.deck),
                if identity.steamos { ", SteamOS" } else { "" },
                if identity.game_mode {
                    ", in the Steam session"
                } else {
                    ""
                },
            );
            if installs.is_empty() {
                println!("steam: no installation found");
                return Ok(ExitCode::SUCCESS);
            }
            for install in &installs {
                let state = match apogee_core::installed_compat_tool(&install.path) {
                    Some(dir) => format!("registered at {}", dir.display()),
                    None if install.confined => {
                        "not registered, and cannot be: this client is confined".to_owned()
                    }
                    None => "not registered".to_owned(),
                };
                println!("steam: {} -> {state}", install.path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        SteamAction::Unregister => {
            let install = first_steam_install(&installs)?;
            if apogee_core::remove_compat_tool(&install.path)? {
                println!("unregistered from {}", install.path.display());
            } else {
                println!("nothing registered at {}", install.path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        // Naming the profile to register needs the store, so it is dispatched with the rest.
        SteamAction::Register(_) => Ok(ExitCode::SUCCESS),
    }
}

#[cfg(not(unix))]
fn steam_without_store(action: &SteamAction) -> Result<ExitCode, CliError> {
    match action {
        SteamAction::Status => {
            println!("steam: compatibility-tool discovery is unavailable on this platform");
            Ok(ExitCode::SUCCESS)
        }
        SteamAction::Unregister => {
            Err("steam compatibility-tool registration is unavailable on this platform".into())
        }
        SteamAction::Register(_) => Ok(ExitCode::SUCCESS),
    }
}

/// The machine, in the words a user would use for it rather than the name of a variant.
///
/// The model a future handheld reports is a model this build has no name for, and saying so beats
/// printing an identifier out of the library or claiming it is one of the two that existed here.
#[cfg(unix)]
fn describe_machine(deck: Option<apogee_core::DeckModel>) -> &'static str {
    match deck {
        None => "not a Steam Deck",
        Some(apogee_core::DeckModel::Lcd) => "Steam Deck (LCD)",
        Some(apogee_core::DeckModel::Oled) => "Steam Deck (OLED)",
        Some(_) => "Steam Deck (unrecognized model)",
    }
}

/// Offering a profile in Steam's list, so it can be started from an interface with no desktop behind
/// it.
///
/// The registration runs `launch`, which starts from a session already established: on a handheld
/// there is nowhere to type a password, so signing in stays a thing done once from a desktop and the
/// Steam entry only starts what is already logged in.
#[cfg(unix)]
fn steam_register(core: &Core, action: SteamAction) -> Result<ExitCode, CliError> {
    let SteamAction::Register(args) = action else {
        // The other two were answered before the store was opened.
        return steam_without_store(&action);
    };
    let profile = resolve_profile(core, &args.profile)?;
    let installs = apogee_core::steam_installs();
    let install = first_steam_install(&installs)?;
    if install.confined {
        return Err(format!(
            "the steam at {} runs confined, so it would not find this launcher where the \
             registration points; install steam without a sandbox to register a profile with it",
            install.path.display()
        )
        .into());
    }
    // The path this process was started from, so the registration keeps working after the shell that
    // ran it is gone. Moving the binary means registering again.
    let binary = std::env::current_exe()?;
    let tool = apogee_core::CompatTool::new(
        binary,
        vec![
            "launch".to_owned(),
            "--profile".to_owned(),
            profile.id.to_string(),
        ],
    )
    .display_name(format!("Apogee ({})", profile.name));
    let written = tool.install(&install.path)?;
    println!("registered {} at {}", profile.name, written.dir.display());
    println!("runs: {}", written.command);
    println!("restart steam for it to appear in the compatibility tool list");
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(unix))]
fn steam_register(_core: &Core, _action: SteamAction) -> Result<ExitCode, CliError> {
    Err("steam compatibility-tool registration is unavailable on this platform".into())
}

/// The Steam installation to act on: the first one found, since the search is ordered by how
/// conventional a location is and a second one is the same client packaged differently.
#[cfg(unix)]
fn first_steam_install(
    installs: &[apogee_core::SteamInstall],
) -> Result<&apogee_core::SteamInstall, CliError> {
    installs
        .first()
        .ok_or_else(|| "no steam installation found; run steam once first".into())
}

/// The Dalamud toggle, read from and written back to the profile that owns it.
///
/// Nothing is installed here. The setting is what a launch reads, and a launch is the only thing that
/// contacts the distribution, so switching it on offline stays offline.
fn dalamud(core: &Core, action: DalamudAction) -> Result<(), CliError> {
    let (args, on) = match action {
        DalamudAction::Status(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            println!(
                "dalamud is {}",
                if profile.launch.dalamud {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            return Ok(());
        }
        DalamudAction::Enable(args) => (args, true),
        DalamudAction::Disable(args) => (args, false),
    };
    let mut profile = resolve_profile(core, &args.profile)?;
    profile.launch.dalamud = on;
    core.save_profile(&profile)?;
    println!(
        "{} dalamud for {}",
        if on { "enabled" } else { "disabled" },
        profile.name
    );
    Ok(())
}

/// What every program run with the game is granted, said wherever one is described or turned on.
///
/// The same sentence for all three: each runs in the game's wine session, and nothing about any one
/// of them narrows that.
const TRUST_SENTENCE: &str = "Runs in the game's wine session with the same access to the game, \
your files and your stored sign-in as Apogee itself.";

/// The program switches, read from and written back to the profile that owns them.
///
/// Switching one off contacts nothing. Switching one on, which the dispatch drives because it
/// streams an install, is the user's consent to run it, which typing the command is.
async fn program(core: &Core, action: ProgramAction) -> Result<(), CliError> {
    match action {
        ProgramAction::List(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            for name in ProgramName::ALL {
                println!(
                    "{}\t{}",
                    name.key(),
                    if name.is_on(&profile.launch) {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
            }
            Ok(())
        }
        ProgramAction::Status(args) => {
            let profile = resolve_profile(core, &args.target.profile)?;
            let name = ProgramName::from(args.program);
            let setting = core
                .program_settings(profile.id)
                .await?
                .into_iter()
                .find(|setting| setting.program == name)
                .ok_or("the program has no setting on this profile")?;
            print_program_status(&setting);
            Ok(())
        }
        ProgramAction::Disable(args) => {
            let profile = resolve_profile(core, &args.target.profile)?;
            let name = ProgramName::from(args.program);
            let profile = core.disable_program(profile.id, name)?;
            println!("disabled {} for {}", name.key(), profile.name);
            Ok(())
        }
        ProgramAction::Start(args) => {
            let profile = resolve_profile(core, &args.target.profile)?;
            let name = ProgramName::from(args.program);
            let start = match args.when {
                StartArg::WithGame => ProgramStart::WithGame,
                StartArg::WhenOpened => ProgramStart::WhenOpened,
            };
            let profile = core.set_program_start(profile.id, name, start)?;
            match start {
                ProgramStart::WhenOpened => println!(
                    "{} starts for {} only when opened, into a running game",
                    name.key(),
                    profile.name
                ),
                _ => println!("{} starts with the game for {}", name.key(), profile.name),
            }
            Ok(())
        }
        // Driven as commands by the dispatch, since they stream events like a launch does.
        ProgramAction::Enable(_) | ProgramAction::Open(_) => Ok(()),
    }
}

fn print_program_status(setting: &ProgramSetting) {
    println!(
        "{} is {}",
        setting.program.key(),
        if setting.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    match setting.start {
        Some(ProgramStart::WhenOpened) => println!("starts: when opened"),
        Some(_) => println!("starts: with the game"),
        None => {}
    }
    println!("trust: {TRUST_SENTENCE}");
    let Some(row) = &setting.row else {
        println!("catalog: no row could be read for it");
        return;
    };
    match &row.tier {
        ProgramTier::BestEffort { note } => {
            println!("tier: best effort");
            println!("note: {note}");
        }
        _ => println!("tier: first class"),
    }
    for caveat in &row.caveats {
        println!("caveat: {caveat}");
    }
    if let Some(version) = &row.version {
        println!("version: {version}");
    }
    if !row.game_versions.is_empty() {
        println!("game versions: {}", row.game_versions.join(", "));
    }
    if !row.runners.is_empty() {
        let runners: Vec<String> = row
            .runners
            .iter()
            .map(|(name, version)| format!("{name} {version}"))
            .collect();
        println!("runners: {}", runners.join(", "));
    }
}

/// Where an account's one-time code comes from, and where the listener that can receive one sits.
fn otp(core: &Core, action: OtpAction) -> Result<(), CliError> {
    match action {
        OtpAction::Status(args) => otp_status(core, &args),
        OtpAction::Listen(args) => otp_listen(core, &args),
        OtpAction::Ask(args) => {
            let account = resolve_account(core, &args)?;
            core.ask_for_pushed_codes_no_longer(account.id)?;
            println!("account {} will be asked for a code again", account.id);
            Ok(())
        }
        OtpAction::Listener(args) => otp_listener(core, args),
    }
}

/// Print where this account's code comes from and how the listener is configured.
fn otp_status(core: &Core, target: &AccountTargetArgs) -> Result<(), CliError> {
    let account = resolve_account(core, target)?;
    let where_from = match (account.use_otp, account.otp_delivery) {
        (false, _) => "not used by this account",
        (true, OtpDelivery::Generate) => "generated here from a stored secret",
        (true, OtpDelivery::Listen) => "pushed to this machine by a companion app",
        (true, _) => "typed in",
    };
    println!("one-time code: {where_from}");
    print_listener_settings(&core.settings()?.otp_listener);
    Ok(())
}

/// Print the machine's listener settings, in the shape `settings show` uses.
fn print_listener_settings(listener: &ListenerSettings) {
    println!("  listener bind: {}", listener.bind);
    println!("  listener port: {}", listener.port);
    println!("  listener wait: {} seconds", listener.wait_seconds);
    match &listener.sources {
        ListenerSources::Only { addresses } if !addresses.is_empty() => {
            let pinned: Vec<String> = addresses.iter().map(ToString::to_string).collect();
            println!("  listener admits: {}", pinned.join(", "));
        }
        // An empty pin admits nobody, which is the one configuration that refuses to bind rather than
        // opening a port no one can reach. Only a hand-edited file produces it, and saying so is
        // better than printing an empty list that reads like "everything".
        ListenerSources::Only { .. } => {
            println!("  listener admits: nothing, so no port will be opened");
        }
        _ => println!("  listener admits: anything that can reach the bound interface"),
    }
}

/// Point an account at the listener, after saying plainly what that opens.
///
/// The one-time acknowledgment. It is a typed word rather than a yes/no because the thing being
/// agreed to is visible to other people on the network and cannot be taken back by closing a dialog.
fn otp_listen(core: &Core, target: &AccountTargetArgs) -> Result<(), CliError> {
    let account = resolve_account(core, target)?;
    let listener = core.settings()?.otp_listener;

    if account.otp_delivery == OtpDelivery::Listen {
        println!(
            "account {} already takes its code from the listener",
            account.id
        );
        print_listener_settings(&listener);
        return Ok(());
    }

    // The user's own configuration, before the question rather than only after it: the accuracy of
    // this screen is the entire point of the gate, and half of what follows depends on whether a pin
    // is already set.
    println!("this is what is being turned on:");
    print_listener_settings(&listener);
    println!(
        "while a login is waiting, this machine opens port {} and takes a code from whoever sends \
         one first:",
        listener.port
    );
    if listener.bind.is_unspecified() {
        println!("  it listens on every interface, which can include a VPN, a container bridge,");
        println!("  and the internet itself if this machine has a public address");
    } else {
        println!("  it listens on {}", listener.bind);
    }
    let pinned = matches!(
        &listener.sources,
        ListenerSources::Only { addresses } if !addresses.is_empty()
    );
    if pinned {
        println!("  only the addresses listed above can submit a code; every other source is");
        println!("  closed on before it is read");
    } else {
        println!("  any device that can route a packet here can submit a code");
        println!("  so can a web page you visit, from the browser on this machine");
    }
    println!("  a wrong code submitted first fails the login, and you start over");
    println!("  the code travels in plain text, which is what the phone apps speak");
    if !pinned {
        println!("pin your phone with `apogee-cli otp listener --allow <address>` to narrow that,");
        println!("which also bounds what the listener has to keep track of");
    }
    if !confirmed("listen")? {
        println!("left alone");
        return Ok(());
    }
    core.use_pushed_codes(account.id, ListenerConsent::granted())?;
    println!(
        "account {} will take its code from the listener",
        account.id
    );
    Ok(())
}

/// Change where the listener sits and who may reach it. Only the settings named are touched.
///
/// Cannot turn anything on. Pointing an account at the listener is a separate verb, because that is
/// the one that opens a port and so the one that has to ask.
fn otp_listener(core: &Core, args: ListenerArgs) -> Result<(), CliError> {
    if args.any && !args.allow.is_empty() {
        return Err("--any and --allow say opposite things; pick one".into());
    }
    let mut listener = core.settings()?.otp_listener;
    if let Some(bind) = args.bind {
        listener.bind = bind;
    }
    if let Some(port) = args.port {
        listener.port = port;
    }
    if let Some(wait) = args.wait {
        listener.wait_seconds = wait;
    }
    if args.any {
        listener.sources = ListenerSources::Any;
    } else if !args.allow.is_empty() {
        // Refused here as well as in the library, because this is the one place a sentence can be
        // attached to the refusal. A link-local address means nothing without the interface it is on,
        // the comparison downstream cannot carry that, and so a pin on one would be satisfied by the
        // same address arriving over some other interface.
        if let Some(bad) = args.allow.iter().find(|addr| is_link_local(**addr)) {
            return Err(format!(
                "{bad} is a link-local address, which does not name a device on its own: the same \
                 address on another interface would match it. Pin the address your phone gets from \
                 the router instead."
            )
            .into());
        }
        listener.sources = ListenerSources::Only {
            addresses: args.allow,
        };
    }
    core.set_listener_settings(listener.clone())?;
    print_listener_settings(&listener);
    // Accepted and then said out loud, rather than refused. Each is a real thing to want (a test, or
    // a deliberately closed window) and neither can hurt anything, but both produce a listener that
    // no phone will ever reach, and silently writing one is how that becomes a mystery.
    if listener.port == 0 {
        println!("warning: port 0 takes whichever port is free at the time, so the companion app");
        println!("         will not find it. Set a fixed port for a listener you mean to use.");
    }
    if listener.wait_seconds == 0 {
        println!("warning: a wait of 0 seconds opens the port and gives up before anything can");
        println!("         connect.");
    }
    Ok(())
}

/// Whether this is an IPv6 link-local unicast address.
fn is_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// Frame-consistency analysis over MangoHud frametime logs. Offline: reads CSVs and prints a table
/// or JSON. The frame-consistency figures live in the library; the comparison metrics on top of
/// them are in [`bench_metrics`].
fn bench(action: BenchAction) -> Result<ExitCode, CliError> {
    match action {
        BenchAction::Analyze(args) => bench_analyze(&args.paths, args.json),
    }
}

fn bench_analyze(paths: &[PathBuf], json: bool) -> Result<ExitCode, CliError> {
    let files = collect_csv_files(paths)?;
    if files.is_empty() {
        return Err("no CSV files found in the given paths".into());
    }
    let mut failed = false;
    let mut rows = Vec::new();
    if !json {
        println!(
            "{:<32}  {:>6}  {:>7}  {:>7}  {:>7}  {:>8}  {:>8}  {:>7}  {:>8}  {:>5}",
            "file",
            "frames",
            "dur(s)",
            "avg",
            "1%low",
            "0.1%low",
            "ft(ms)",
            "ft(sd)",
            "p99(ms)",
            "st50"
        );
    }
    for file in files {
        let name = file.file_name().map_or_else(
            || file.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let report = std::fs::read_to_string(&file)
            .map_err(CliError::from)
            .and_then(|text| bench_metrics::analyze(&text));
        failed |= report.is_err();
        if json {
            // Lossily: a path that is not UTF-8 has no JSON string of its own, and one unreadable
            // name must not cost the report for every other log.
            let file = file.to_string_lossy();
            rows.push(match report {
                Ok(report) => serde_json::json!({ "file": file, "report": report }),
                Err(err) => serde_json::json!({ "file": file, "error": err.to_string() }),
            });
            continue;
        }
        match report {
            Ok(r) => {
                let s = r.all_frames;
                let (p99, st50) = r.measured.as_ref().map_or_else(
                    || ("-".to_owned(), "-".to_owned()),
                    |m| {
                        (
                            format!("{:.3}", m.p99_ms),
                            m.stalls_over_50ms.count.to_string(),
                        )
                    },
                );
                println!(
                    "{:<32}  {:>6}  {:>7.3}  {:>7.2}  {:>7.2}  {:>8.2}  {:>8.3}  {:>7.3}  {:>8}  {:>5}",
                    truncate(&name, 32),
                    s.frame_count,
                    s.duration_s,
                    s.average_fps,
                    s.low_1pct,
                    s.low_0_1pct,
                    s.frametime_mean_ms,
                    s.frametime_stddev_ms,
                    p99,
                    st50,
                );
            }
            Err(err) => println!("{:<32}  error: {err}", truncate(&name, 32)),
        }
    }
    if json {
        println!("{}", serde_json::Value::Array(rows));
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// Expand the given paths: files are kept as-is, directories are scanned (non-recursively, sorted)
/// for `*.csv`.
fn collect_csv_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, CliError> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(path)?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|p| {
                    p.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
                        // MangoHud writes a companion `<name>_summary.csv` (no frametime rows) next
                        // to each frametime log; skip it so a dir scan hits only the real logs.
                        && !p
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.ends_with("_summary.csv"))
                })
                .collect();
            found.sort();
            files.extend(found);
        } else {
            files.push(path.clone());
        }
    }
    Ok(files)
}

/// Shorten a display string to at most `max` characters, marking the cut with a trailing `..`.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        s.chars().take(max - 2).collect::<String>() + ".."
    }
}

/// Resolve the profile, prompt for the password, and select the one-time-password source: the shared
/// preamble of `login` and `play`.
fn gather(core: &Core, args: &PlayArgs) -> Result<(Uuid, PasswordSource, OtpSource), CliError> {
    let profile = resolve_profile(core, &args.profile)?;
    let account = core.account(profile.account)?;
    let password = match args.password_source {
        PasswordChoice::Stored => PasswordSource::Stored,
        PasswordChoice::Prompt => PasswordSource::Provided(read_password()?),
    };
    let otp = read_otp(&account)?;
    Ok((profile.id, password, otp))
}

/// Build the core against the real network transport and platform-resolved storage. Under the
/// `fixtures` feature a scripted transport may be substituted (the launch backend stays real).
fn build_core() -> Result<Core, CliError> {
    let mut config = CoreConfig::try_from_env()?;
    config.program_opener = program_opener();
    let passphrase = std::sync::Arc::new(TerminalPassphrase);
    #[cfg(feature = "fixtures")]
    if let Some(transport) = fixtures::transport() {
        return Ok(Core::with_transport_and_passphrase(
            config, transport, passphrase,
        )?);
    }
    Ok(Core::with_passphrase(config, passphrase)?)
}

/// Install `name`, which `profile` has just switched on, into its prefix now, so the program is
/// ready, and an application is in the menu, before any game runs. It stays on if this fails or is
/// stopped; a launch or a prefix fix tries again.
///
/// While the profile's game is running the install is refused, since it would run wine on the
/// game's prefix from outside the game. That leaves the switch where the user put it, so it is no
/// failure of the command: the program installs with the next launch.
async fn install_now(
    core: &Core,
    profile: &Profile,
    name: ProgramName,
    event_format: EventFormat,
) -> ExitCode {
    let mut game_running = false;
    let mut outcome = None;
    let command = Command::InstallProgram {
        profile: profile.id,
        program: name,
    };
    let status = match drive_observing(core, command, event_format, |event| {
        match event {
            Event::Error(apogee_core::CoreError::GameRunning { .. }) => game_running = true,
            Event::Outcome(next) => outcome = Some(*next),
            _ => {}
        }
        Ok(())
    })
    .await
    {
        Ok(status) => status,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    };
    if game_running {
        println!(
            "{} stays enabled and installs at the next launch; nothing is installed while the \
             game is running",
            name.key()
        );
        return ExitCode::SUCCESS;
    }
    if status == ExitCode::SUCCESS && outcome == Some(RunOutcome::Succeeded) {
        println!("installed {}", name.key());
        if let Some(app) = name.desktop_name()
            && name.start(&profile.launch) == Some(ProgramStart::WhenOpened)
        {
            println!(
                "open it from the application menu as {app}; `program start {} with-game` starts \
                 it with every launch instead",
                name.key()
            );
        }
    } else {
        eprintln!(
            "{} stays enabled, and the next launch or prefix fix installs it",
            name.key()
        );
    }
    status
}

/// Put `text` up as a desktop notification under `icon`, for a command run with no terminal.
///
/// Sent to the session's notification service over D-Bus with `busctl`, which every systemd desktop
/// has, rather than with `notify-send`, which many do not install; `notify-send` is the fallback
/// where `busctl` is missing or the call fails.
fn notify(icon: &str, text: &str) {
    let sent = std::process::Command::new("busctl")
        .args([
            "--user",
            // The expiry below is `-1`, which would otherwise read as an option.
            "--",
            "call",
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            "Notify",
            "susssasa{sv}i",
            "Apogee",
            "0",
            icon,
            "Apogee",
            text,
            "0",
            "0",
            "-1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !sent {
        let _ = std::process::Command::new("notify-send")
            .args([
                "--app-name=Apogee",
                &format!("--icon={icon}"),
                "Apogee",
                text,
            ])
            .status();
    }
}

/// What a failed `program open` of `what` says to someone who clicked its menu entry.
fn open_failure_text(error: &apogee_core::CoreError, what: &str) -> String {
    use apogee_core::CoreError;
    match error {
        CoreError::GameNotRunning => format!("Start the game first: {what} opens beside it."),
        CoreError::SessionNotJoinable => format!(
            "The game was started before {what} was installed. Restart the game, then open {what}."
        ),
        CoreError::ProgramOff { .. } => format!("{what} is not installed for this profile."),
        CoreError::ProgramAlreadyOpening { .. } => {
            format!("{what} is already on its way: it opens once the game starts.")
        }
        // Most often an update the catalog published that is not installed yet, which needs the game
        // closed; the event stream before this says which.
        CoreError::ProgramNotOpened { .. } => format!(
            "{what} did not start. If it was just updated, close the game and start it again to \
             finish installing it."
        ),
        other => format!("{what} did not open: {other}"),
    }
}

/// The command line a program's menu entry runs: this executable, opening the program into the
/// profile's running game. `APOGEE_OPENER_WRAPPER` names a command to run it under, split on
/// whitespace, for a system where the launcher itself is started inside one (an FHS environment on
/// NixOS, say), so the entry starts it the same way.
fn program_opener() -> Option<Vec<String>> {
    let exe = std::env::current_exe().ok()?.to_str()?.to_owned();
    let mut line: Vec<String> = std::env::var("APOGEE_OPENER_WRAPPER")
        .map(|wrapper| wrapper.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    line.extend([
        exe,
        "program".to_owned(),
        "open".to_owned(),
        "{program}".to_owned(),
        "--profile".to_owned(),
        "{profile}".to_owned(),
    ]);
    Some(line)
}

/// Run `cmd`, printing each event and wiring Ctrl-C to a targeted shutdown of the game.
async fn drive(core: &Core, cmd: Command, event_format: EventFormat) -> ExitCode {
    match drive_observing(core, cmd, event_format, |_| Ok(())).await {
        Ok(status) => status,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn drive_observing(
    core: &Core,
    cmd: Command,
    event_format: EventFormat,
    mut observe: impl FnMut(&Event) -> Result<(), CliError>,
) -> Result<ExitCode, CliError> {
    let cancel = CancellationToken::new();
    let on_signal = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            on_signal.cancel();
        }
    });

    let mut stream = core.execute_cancellable(cmd, cancel);
    let mut outcome = None;
    let mut malformed = false;
    let mut observer_error = None;
    while let Some(event) = stream.next().await {
        if outcome.is_some() {
            malformed = true;
        }
        if let Event::Outcome(next) = &event
            && outcome.replace(*next).is_some()
        {
            malformed = true;
        }
        let render_this = observer_error.is_none();
        if render_this && let Err(error) = observe(&event) {
            observer_error = Some(error);
        }
        if render_this && !matches!((&observer_error, &event), (Some(_), Event::Outcome(_))) {
            render_stream_event(&event, event_format);
        }
    }
    if let Some(error) = observer_error {
        render_stream_event(&Event::Outcome(RunOutcome::Failed), event_format);
        return Err(error);
    }
    Ok(match (outcome, malformed) {
        (Some(RunOutcome::Succeeded | RunOutcome::Cancelled), false) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    })
}

fn render_stream_event(event: &Event, event_format: EventFormat) {
    match event_format {
        EventFormat::Human => println!("{}", render(event)),
        EventFormat::Json => println!("{}", render_event_json(event)),
    }
}

/// Edit the public fields of an account without replacing secret policy or delivery metadata.
fn account(core: &Core, action: AccountAction) -> Result<(), CliError> {
    match action {
        AccountAction::List => {
            for account in core.accounts()? {
                println!(
                    "{}  user={}  kind={:?}  otp={}  delivery={:?}  never-store={}",
                    account.id,
                    account.sqex_id,
                    account.kind,
                    account.use_otp,
                    account.otp_delivery,
                    account.never_store
                );
            }
            Ok(())
        }
        AccountAction::Edit(args) => {
            let mut account = resolve_account(core, &args.target)?;
            apply_account_edit(&mut account, &args)?;
            core.save_account(&account)?;
            println!("updated account {}", account.id);
            Ok(())
        }
    }
}

fn apply_account_edit(account: &mut Account, args: &AccountEditArgs) -> Result<(), CliError> {
    if let Some(value) = &args.square_enix_id {
        account.sqex_id.clone_from(value);
    }
    if let Some(value) = &args.licence {
        account.kind = parse_licence(value)?;
    }
    if let Some(value) = args.use_otp {
        account.use_otp = value;
    }
    Ok(())
}

async fn profile(core: &Core, action: ProfileAction) -> Result<(), CliError> {
    match action {
        ProfileAction::Add(args) => {
            let account = Account {
                use_otp: args.otp,
                ..Account::new(args.user, parse_licence(&args.licence)?)
            };
            let runner = resolve_runner(core, &args.runner).await?;
            let mut profile = Profile::new(args.name, account.id, args.game_path, runner);
            profile.launch.region = parse_region(&args.region)?;
            core.save_account(&account)?;
            core.save_profile(&profile)?;
            println!("created profile {} \"{}\"", profile.id, profile.name);
            Ok(())
        }
        ProfileAction::List => {
            let profiles = core.profiles()?;
            if profiles.is_empty() {
                println!("no profiles");
            }
            for p in profiles {
                let user = core
                    .account(p.account)
                    .map(|a| a.sqex_id)
                    .unwrap_or_else(|_| "<missing account>".to_owned());
                println!(
                    "{}  {}  user={}  game={}",
                    p.id,
                    p.name,
                    user,
                    p.game_path.display()
                );
            }
            Ok(())
        }
        ProfileAction::Remove(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            let plan = core.plan_removal(profile.id)?;
            if args.dry_run {
                println!("would remove profile {}", profile.id);
                if let Some(account) = plan.account_removed() {
                    println!("would remove account {account} and its stored secrets");
                } else {
                    println!("would keep the shared account and its stored secrets");
                }
                return Ok(());
            }
            let removal = core.remove_profile(plan)?;
            println!("removed profile {}", profile.id);
            if let Some(account) = removal.account_removed {
                println!("removed account {account}");
            }
            // `Some` exactly when an account went, so this says nothing about a profile whose
            // account another profile still signs in as.
            if let Some(sweep) = removal.secret_sweep {
                match secrets_left_behind(sweep) {
                    None => println!("deleted every secret stored for it"),
                    Some(left) => println!("{left}"),
                }
            }
            Ok(())
        }
        // Driven by the dispatch, since it may stream an install.
        ProfileAction::Edit(_) => Ok(()),
        ProfileAction::Env(args) => profile_env(core, args),
    }
}

/// Apply only the editable record projection exposed by both user interfaces. Building a complete
/// replacement first means a malformed environment entry cannot leave an in-memory record half
/// changed, while identity, ownership, paths, prefix, and companion tools remain untouched.
///
/// The runner arrives already resolved, because `recommended` is answered by the signed catalog.
fn apply_profile_edit(
    profile: &mut Profile,
    args: &ProfileEditArgs,
    runner: Option<RunnerSelection>,
) -> Result<(), CliError> {
    let mut next = profile.clone();
    if let Some(value) = &args.name {
        next.name.clone_from(value);
    }
    if let Some(value) = runner {
        next.runner = value;
    }
    if let Some(value) = &args.region {
        next.launch.region = parse_region(value)?;
    }
    if args.clear_extra_args {
        next.launch.extra_args.clear();
    } else if !args.extra_args.is_empty() {
        next.launch.extra_args.clone_from(&args.extra_args);
    }
    if args.clear_extra_env {
        next.launch.extra_env.clear();
    } else if !args.extra_env.is_empty() {
        next.launch.extra_env = parse_environment_entries(&args.extra_env)?;
    }
    if args.clear_wrappers {
        next.launch.wrappers.clear();
    } else if !args.wrappers.is_empty() {
        next.launch.wrappers.clone_from(&args.wrappers);
    }
    if let Some(value) = &args.sync {
        next.launch.sync = parse_sync(value)?;
    }
    if let Some(value) = &args.hud {
        next.launch.hud = parse_hud(value)?;
    }
    if let Some(value) = &args.gpu {
        next.launch.gpu = parse_gpu(value)?;
    }
    if let Some(value) = args.nvapi {
        next.launch.nvapi = value;
    }
    if let Some(choice) = args.gamescope {
        let has_fields = args.gamescope_width.is_some()
            || args.clear_gamescope_width
            || args.gamescope_height.is_some()
            || args.clear_gamescope_height
            || args.gamescope_refresh.is_some()
            || args.clear_gamescope_refresh
            || args.gamescope_fullscreen.is_some()
            || args.gamescope_hdr.is_some()
            || !args.gamescope_extra.is_empty()
            || args.clear_gamescope_args;
        match choice {
            GamescopeChoice::Disabled if has_fields => {
                return Err("gamescope fields cannot be set while gamescope is disabled".into());
            }
            GamescopeChoice::Disabled => next.launch.gamescope = None,
            GamescopeChoice::Enabled => {
                let gamescope = next.launch.gamescope.get_or_insert_with(Gamescope::default);
                if let Some(value) = args.gamescope_width {
                    gamescope.width = Some(value);
                } else if args.clear_gamescope_width {
                    gamescope.width = None;
                }
                if let Some(value) = args.gamescope_height {
                    gamescope.height = Some(value);
                } else if args.clear_gamescope_height {
                    gamescope.height = None;
                }
                if let Some(value) = args.gamescope_refresh {
                    gamescope.refresh = Some(value);
                } else if args.clear_gamescope_refresh {
                    gamescope.refresh = None;
                }
                if let Some(value) = args.gamescope_fullscreen {
                    gamescope.fullscreen = value;
                }
                if let Some(value) = args.gamescope_hdr {
                    gamescope.hdr = value;
                }
                if args.clear_gamescope_args {
                    gamescope.extra.clear();
                } else if !args.gamescope_extra.is_empty() {
                    gamescope.extra.clone_from(&args.gamescope_extra);
                }
            }
        }
    }
    if let Some(value) = args.gamemode {
        next.launch.gamemode = value;
    }
    if let Some(value) = args.dalamud {
        next.launch.dalamud = value;
    }
    if let Some(value) = args.xivalexander {
        next.launch.xivalexander = value;
    }
    if let Some(value) = args.act {
        next.launch.act = value;
    }
    *profile = next;
    Ok(())
}

fn parse_environment_entries(entries: &[String]) -> Result<Vec<(String, String)>, CliError> {
    entries
        .iter()
        .map(|entry| {
            let (name, value) = entry
                .split_once('=')
                .filter(|(name, _)| !name.is_empty())
                .ok_or_else(|| format!("--extra-env takes NAME=VALUE, got {entry:?}"))?;
            Ok((name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Resolve a profile id or unique name to the profile. An id is loaded by key (one file); a name is
/// disambiguated by scanning the profile list.
fn resolve_profile(core: &Core, target: &str) -> Result<Profile, CliError> {
    if let Ok(id) = Uuid::parse_str(target) {
        return Ok(core.profile(id)?);
    }
    let mut matches: Vec<Profile> = core
        .profiles()?
        .into_iter()
        .filter(|p| p.name == target)
        .collect();
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(format!("no profile named {target:?}").into()),
        _ => Err(format!("multiple profiles named {target:?}; use the id").into()),
    }
}

/// Resolve an account directly, or through a profile as a convenience for interactive use.
fn resolve_account(core: &Core, target: &AccountTargetArgs) -> Result<Account, CliError> {
    match (target.account, target.profile.as_deref()) {
        (Some(id), None) => Ok(core.account(id)?),
        (None, Some(profile)) => {
            let account = resolve_profile(core, profile)?.account;
            Ok(core.account(account)?)
        }
        // Clap enforces this shape for command-line callers. Keeping the function total makes direct
        // tests and future non-Clap callers fail clearly instead of choosing one target silently.
        _ => Err("choose exactly one of --account or --profile".into()),
    }
}

/// Parse the repair verb's `repo=path` local-index overrides into their typed form.
fn parse_local_indexes(specs: &[String]) -> Result<Vec<(Repo, PathBuf)>, CliError> {
    specs
        .iter()
        .map(|spec| -> Result<(Repo, PathBuf), CliError> {
            let (label, path) = spec
                .split_once('=')
                .filter(|(_, path)| !path.is_empty())
                .ok_or_else(|| format!("--local-index takes repo=path, got {spec:?}"))?;
            let repo = Repo::from_label(label).ok_or_else(|| {
                format!("unknown repo {label:?} in {spec:?}; use boot, game, or ex1..ex5")
            })?;
            Ok((repo, PathBuf::from(path)))
        })
        .collect()
}

/// Read the account password from the terminal without echoing it, or from stdin when there is no
/// terminal (or a canned value in fixture mode).
fn read_password() -> Result<Secret, CliError> {
    #[cfg(feature = "fixtures")]
    if let Some(secret) = fixtures::password() {
        return Ok(secret);
    }
    // A run with no terminal is a script or a service, which has no one to type at it. Take the
    // password from stdin there, the way the one-time-password secret is already taken, so an
    // unattended first run needs no hand on the keyboard. A terminal still gets the silent prompt:
    // an interactive password that echoed would be the regression this must not introduce.
    if !std::io::IsTerminal::is_terminal(&io::stdin()) {
        return read_piped_secret(io::stdin().lock());
    }
    let password = rpassword::prompt_password("Square Enix password: ")?;
    Ok(Secret::new(password.into_bytes()))
}

/// Read one piped line into a buffer that is erased when it drops, stripping only its line ending.
///
/// Deliberately not [`read_line_erased`], which trims every surrounding space: that is right for an
/// `otpauth` link and wrong for a password, where a leading or trailing space is a character of the
/// secret and dropping it would store one that never logs in. Only a trailing `\n` and the `\r`
/// before it are removed, so what was piped in is what the store receives.
fn read_piped_secret(mut input: impl io::BufRead) -> Result<Secret, CliError> {
    let mut line = Zeroizing::new(String::new());
    if input.read_line(&mut line)? == 0 {
        return Err("there is no terminal to type a password on, and stdin was empty".into());
    }
    let trimmed = line.strip_suffix('\n').unwrap_or(&line);
    let end = trimmed.strip_suffix('\r').unwrap_or(trimmed).len();
    line.truncate(end);
    Ok(into_secret(line))
}

/// The sealed secret file's passphrase, read from the terminal at the moment the store needs it.
///
/// The library never prompts, so this is the half only a front end can supply. It reads on every
/// call and keeps nothing: the store caches the key it derived, and a second copy of the passphrase
/// living out here would be one the store's own erasure could not reach.
struct TerminalPassphrase;

impl Passphrase for TerminalPassphrase {
    fn unlock(&self) -> Result<Secret, SecretsError> {
        #[cfg(feature = "fixtures")]
        if let Some(secret) = fixtures::passphrase() {
            return Ok(secret);
        }
        // A prompt that cannot be answered is an unlock that was not completed, which is what the
        // condition below means. Rendering the terminal error would put the failure in a variant a
        // caller reads as a broken store rather than as a missing answer.
        rpassword::prompt_password("Secret file passphrase: ")
            .map(|text| Secret::new(text.into_bytes()))
            .map_err(|_| SecretsError::Locked)
    }

    fn can_prompt(&self) -> bool {
        #[cfg(feature = "fixtures")]
        if fixtures::passphrase().is_some() {
            return true;
        }
        // A run with no terminal cannot be asked, and a store that claimed otherwise would report
        // itself usable and then fail every write.
        std::io::IsTerminal::is_terminal(&io::stdin())
    }
}

/// Read a passphrase once, for a call that is about to check it against something.
fn read_passphrase(prompt: &str) -> Result<Secret, CliError> {
    #[cfg(feature = "fixtures")]
    if let Some(secret) = fixtures::passphrase() {
        return Ok(secret);
    }
    Ok(into_secret(typed(prompt)?))
}

/// Read one line with the echo off, into a buffer that is erased when it drops.
///
/// `rpassword` erases its own working buffers but hands back an ordinary `String`, and every caller
/// here holds that answer for at least as long as it takes to check it against something.
///
/// The failure worth naming is the only one that happens in practice: there is no terminal to ask on,
/// because the launcher was run from a script or a service. The library's own error for that is an
/// operating-system code with no bearing on what to do about it.
fn typed(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|err| -> CliError {
            if std::io::IsTerminal::is_terminal(&io::stdin()) {
                Box::new(err)
            } else {
                "there is no terminal to type a passphrase on".into()
            }
        })
}

/// Move an erased text buffer into a [`Secret`], leaving nothing behind.
///
/// `String::into_bytes` hands over the heap allocation rather than copying it, so the bytes are only
/// ever in one place; taking the `String` out of its wrapper leaves an empty one to drop.
fn into_secret(mut text: Zeroizing<String>) -> Secret {
    Secret::from_string(std::mem::take(&mut *text))
}

/// Read a passphrase that is about to seal a file, so it is asked for twice and compared.
///
/// Nothing can check a new passphrase later: a typo here is a store that opens for nobody, including
/// the person who made it.
fn read_new_passphrase() -> Result<Secret, CliError> {
    #[cfg(feature = "fixtures")]
    if let Some(secret) = fixtures::passphrase() {
        return Ok(secret);
    }
    let first = typed("New secret file passphrase: ")?;
    if first.is_empty() {
        return Err("a secret file needs a passphrase".into());
    }
    let again = typed("Again: ")?;
    if first != again {
        return Err("the two passphrases were not the same".into());
    }
    Ok(into_secret(first))
}

/// Require the user to type `word` before something destructive or irreversible happens.
///
/// A typed word rather than a yes-or-no, because both of the things this guards are answered wrongly
/// by a reflex: one destroys stored passwords and the other creates a store whose passphrase, once
/// forgotten, takes them with it.
fn confirmed(word: &str) -> Result<bool, CliError> {
    Ok(prompt_line(&format!("Type `{word}` to continue: "))? == word)
}

/// The one-time-password source: whatever the account is set to, which is a code read off stdin, a
/// secret the core derives one from, or nothing at all.
///
/// There is no flag for a typed code, and there must not be one. `/proc/<pid>/cmdline` is
/// world-readable with no `hidepid`, so an argument holding a live code is readable by every local
/// user for as long as the run lasts; stdin is readable by nobody. A script that has to supply one
/// pipes it in, the same line-per-answer shape as every other prompt here.
///
/// The account's own setting decides, not a look in the secret store: those are write-only, so
/// whether one holds a secret is not a question this side may ask.
fn read_otp(account: &Account) -> Result<OtpSource, CliError> {
    match (account.use_otp, account.otp_delivery) {
        (false, _) => Ok(OtpSource::Manual(Secret::new(Vec::new()))),
        (true, OtpDelivery::Generate) => Ok(OtpSource::Totp),
        // Above the catch-all, and it has to stay there: without an explicit arm an account set to
        // receive pushed codes would be prompted for a typed one, which is the opposite of the
        // feature. This is the only login shape where no code passes through this process at all.
        (true, OtpDelivery::Listen) => Ok(OtpSource::Listener),
        (true, _) => Ok(OtpSource::Manual(read_line_erased("One-time password: ")?)),
    }
}

/// Read one line of stdin into a buffer that is erased when it drops, trimming in place.
///
/// Trimming in place rather than with `trim().to_owned()`: the second `String` that would make is
/// the copy nothing erases, which is the whole point of reading into an erased buffer at all.
fn read_line_erased(prompt: &str) -> Result<Secret, CliError> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = Zeroizing::new(String::new());
    io::stdin().read_line(&mut line)?;
    let end = line.trim_end().len();
    line.truncate(end);
    let start = line.len() - line.trim_start().len();
    line.drain(..start);
    Ok(into_secret(line))
}

/// The game's settings: captured, listed, put back, and pruned.
fn backup(core: &Core, action: BackupAction) -> Result<(), CliError> {
    match action {
        BackupAction::Create(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            let (report, others) = core.backup_config(profile.id, args.note)?;
            println!(
                "backed up {} file(s), {} bytes -> {}",
                report.roots.iter().map(|r| r.files()).sum::<usize>(),
                report.archive_bytes,
                report.archive.display()
            );
            // Stated rather than hidden: a prefix run under more than one runner holds more than one
            // tree, and only the one the game wrote to last was captured.
            for other in others {
                println!("note: not captured, an older tree: {}", other.display());
            }
            Ok(())
        }
        BackupAction::List(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            let records = core.backups(profile.id)?;
            if records.is_empty() {
                println!("no backups");
                return Ok(());
            }
            for record in records {
                println!(
                    "{:>10}  {:>9}  {}",
                    unix_seconds(record.created_at),
                    record.bytes,
                    record.path.display()
                );
            }
            Ok(())
        }
        BackupAction::Restore(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            let report = core.restore_config(profile.id, &args.archive)?;
            for root in &report.restored {
                println!(
                    "restored {} file(s) to {}",
                    root.files,
                    root.target.display()
                );
                if let Some(aside) = &root.displaced_to {
                    println!("  the tree that was there is at {}", aside.display());
                }
            }
            // A restore that put nothing back has to say so. Silence here reads as success to somebody
            // recovering settings they cannot otherwise get back.
            for label in &report.absent {
                println!(
                    "the archive holds nothing under {}, so nothing was put back for it",
                    label.prefix()
                );
            }
            Ok(())
        }
        BackupAction::Prune(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            let report = core.prune_backups(profile.id, args.keep)?;
            println!(
                "kept {}, deleted {}, left {} file(s) alone",
                report.kept,
                report.deleted.len(),
                report.foreign.len()
            );
            // Each one by name and by the check that rejected it. "Left 7 files alone" says seven to
            // somebody already looking at seven files, and the reason is the whole of what they want.
            for (path, reason) in &report.foreign {
                println!("  {}: {reason}", path.display());
            }
            Ok(())
        }
    }
}

/// The tools that run alongside the game, read from and written back to the profile that owns them.
fn addon(core: &Core, action: AddonAction) -> Result<(), CliError> {
    match action {
        AddonAction::List(args) => {
            let profile = resolve_profile(core, &args.profile)?;
            if profile.external.is_empty() {
                println!("no tools configured");
                return Ok(());
            }
            for (index, addon) in profile.external.iter().enumerate() {
                println!(
                    "{index}  {:<7}  {:<22}  {}{}",
                    render_run_in(addon.run_in()),
                    render_trigger(addon.trigger()),
                    addon.program().display(),
                    if addon.enabled() { "" } else { "  (disabled)" }
                );
            }
            Ok(())
        }
        AddonAction::Add(args) => {
            let mut profile = resolve_profile(core, &args.profile)?;
            let addon = ExternalAddon::new(
                args.program,
                args.args,
                parse_run_in(&args.run_in)?,
                parse_trigger(&args.trigger)?,
            )?;
            println!(
                "added tool {} at {}",
                addon.program().display(),
                profile.external.len()
            );
            profile.external.push(addon);
            core.save_profile_with_consent(&profile, ProgramConsent::granted())?;
            Ok(())
        }
        AddonAction::Remove(args) => {
            let mut profile = resolve_profile(core, &args.profile)?;
            let addon = take_addon(&mut profile.external, args.index)?;
            core.save_profile(&profile)?;
            println!("removed tool {}", addon.program().display());
            Ok(())
        }
        AddonAction::Enable(args) => set_enabled(core, &args, true),
        AddonAction::Disable(args) => set_enabled(core, &args, false),
    }
}

fn set_enabled(core: &Core, args: &AddonIndexArgs, on: bool) -> Result<(), CliError> {
    let mut profile = resolve_profile(core, &args.profile)?;
    let addon = profile
        .external
        .get_mut(args.index)
        .ok_or_else(|| out_of_range(args.index))?;
    addon.set_enabled(on);
    let program = addon.program().display().to_string();
    core.save_profile_with_consent(&profile, ProgramConsent::granted())?;
    println!("{} tool {program}", if on { "enabled" } else { "disabled" });
    Ok(())
}

fn take_addon(addons: &mut Vec<ExternalAddon>, index: usize) -> Result<ExternalAddon, CliError> {
    if index >= addons.len() {
        return Err(out_of_range(index));
    }
    Ok(addons.remove(index))
}

fn out_of_range(index: usize) -> CliError {
    format!("no tool at index {index} (see `addon list`)").into()
}

fn parse_run_in(spec: &str) -> Result<RunIn, CliError> {
    match spec {
        "host" => Ok(RunIn::Host),
        "prefix" => Ok(RunIn::Prefix),
        other => Err(format!("unknown location {other:?} (expected host or prefix)").into()),
    }
}

/// Total over the library's states, so the combination that would start a tool and immediately kill
/// it has no spelling here either, and no rule is needed in the shell to reject it.
fn parse_trigger(spec: &str) -> Result<Trigger, CliError> {
    match spec {
        "with-game" => Ok(Trigger::WithGame {
            keep_after_close: false,
        }),
        "with-game-keep-running" => Ok(Trigger::WithGame {
            keep_after_close: true,
        }),
        "on-close" => Ok(Trigger::OnClose),
        other => Err(format!(
            "unknown trigger {other:?} (expected with-game, with-game-keep-running, or on-close)"
        )
        .into()),
    }
}

fn render_run_in(run_in: RunIn) -> &'static str {
    match run_in {
        RunIn::Host => "host",
        RunIn::Prefix => "prefix",
        _ => "?",
    }
}

fn render_trigger(trigger: Trigger) -> &'static str {
    match trigger {
        Trigger::WithGame {
            keep_after_close: false,
        } => "with-game",
        Trigger::WithGame {
            keep_after_close: true,
        } => "with-game-keep-running",
        Trigger::OnClose => "on-close",
        _ => "?",
    }
}

/// Resolve a runner argument, reading the signed catalog only for `recommended`.
async fn resolve_runner(core: &Core, spec: &str) -> Result<RunnerSelection, CliError> {
    if spec == "recommended" {
        return core
            .recommended_runner()
            .await?
            .ok_or_else(|| "the runner catalog recommends no runner".into());
    }
    parse_runner(spec)
}

fn parse_runner(spec: &str) -> Result<RunnerSelection, CliError> {
    if let Some(rest) = spec.strip_prefix("managed:") {
        let (name, version) = rest
            .split_once('@')
            .ok_or("a managed runner must be `managed:<name>@<version>`")?;
        return Ok(RunnerSelection::Managed {
            name: name.to_owned(),
            version: version.to_owned(),
        });
    }
    Err(
        format!("unknown runner {spec:?} (expected `recommended` or `managed:<name>@<version>`)")
            .into(),
    )
}

fn parse_licence(licence: &str) -> Result<AccountKind, CliError> {
    match licence {
        "standard" => Ok(AccountKind::Standard),
        "free-trial" => Ok(AccountKind::FreeTrial),
        "steam" => Ok(AccountKind::Steam {
            app_id: STEAM_APP_ID,
        }),
        "steam-free-trial" => Ok(AccountKind::Steam {
            app_id: STEAM_FREE_TRIAL_APP_ID,
        }),
        other => match other.strip_prefix("steam:").map(str::parse::<u32>) {
            Some(Ok(app_id)) => Ok(AccountKind::Steam { app_id }),
            _ => Err(format!(
                "unknown licence {other:?} (expected standard, free-trial, steam, \
                 steam-free-trial, or steam:<app-id>)"
            )
            .into()),
        },
    }
}

fn parse_region(region: &str) -> Result<Region, CliError> {
    match region {
        "global" => Ok(Region::Global),
        "korea" => Ok(Region::Korea),
        "china" => Ok(Region::China),
        other => Err(format!("unknown region {other:?} (expected global, korea, or china)").into()),
    }
}

/// Prompt and read one trimmed line from stdin (echoed).
fn prompt_line(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

/// One line naming a failure and everything under it that says something new.
///
/// Each layer's message interpolates the one below it, so a cause is appended only when the line
/// does not already end with it, and a chain that repeats itself renders once. What this recovers is
/// the bottom of the chain, which is where the fact worth acting on is: an artifact whose digest did
/// not match reaches the top as "runner download failed" and names neither the digest expected nor
/// the one measured, and a filesystem refusal arrives without the path it refused.
fn describe(error: &dyn Error) -> String {
    let mut line = error.to_string();
    let mut below = error.source();
    while let Some(cause) = below {
        let text = cause.to_string();
        if !line.ends_with(&text) {
            line.push_str(": ");
            line.push_str(&text);
        }
        below = cause.source();
    }
    line
}

/// Render one core event as a line of terminal text. Presentation lives in the shell.
fn render(event: &Event) -> String {
    match event {
        Event::State(state) => render_state(state),
        Event::Progress(progress) => format!(
            "progress: {}/{}{}",
            progress.completed,
            progress.total,
            render_recoveries(&progress.recoveries),
        ),
        Event::Patch(patch) => render_patch(patch),
        Event::Addon(addon) => render_addon(addon),
        Event::Setup(setup) => render_setup(setup),
        Event::Frontier(data) => render_frontier(data),
        Event::FirstRun(checkpoint) => format!(
            "first-run next: {:?}\ncheckpoint: {checkpoint:#?}",
            checkpoint.position
        ),
        Event::Import(data) => format!("import: {data:#?}"),
        Event::SupportBundle(data) => format!("support bundle: {} bytes", data.bytes().len()),
        Event::Prefix(report) => render_health(report),
        Event::Notice(notice) => render_notice(notice),
        Event::LaunchProgramExited(exit) => render_launch_program_exit(exit),
        Event::Error(err) => format!("error: {}", describe(err)),
        Event::Outcome(outcome) => format!("outcome: {outcome:?}"),
        _ => "unrecognized event".to_owned(),
    }
}

fn render_frontier(data: &FrontierData) -> String {
    match data {
        FrontierData::News(data) => {
            let mut lines = Vec::new();
            for row in data.pinned.iter().chain(&data.news).chain(&data.topics) {
                lines.push(format!("{}\t{}\t{}", row.date, row.tag, row.title));
            }
            lines.join("\n")
        }
        FrontierData::Gate(data) => {
            let state = if data.open { "open" } else { "closed" };
            let mut lines = vec![format!("gate: {state}")];
            lines.extend(
                data.messages
                    .iter()
                    .map(|message| format!("message: {message}")),
            );
            lines.extend(data.news.iter().map(|news| format!("news: {news}")));
            lines.join("\n")
        }
        FrontierData::Banners(rows) => format!("banners: {}", rows.len()),
        _ => "unrecognized frontier data".to_owned(),
    }
}

fn render_next_action(action: &NextAction) -> String {
    let verb = match action.verb {
        NextVerb::Play => "Play",
        NextVerb::UpdateAndPlay => "Update and play",
        NextVerb::Install => "Install",
        NextVerb::Resume => "Resume",
        NextVerb::Repair => "Repair",
        NextVerb::SignIn => "Sign in",
        NextVerb::AcceptTerms => "Accept the terms",
        NextVerb::WaitForMaintenance => "Wait for maintenance",
        NextVerb::CloseGameFirst => "Close the game first",
        NextVerb::ChooseRunner => "Choose a runner",
        _ => "Unknown",
    };
    let command = match action.command {
        NextCommand::Launch => "launch",
        NextCommand::PatchAndPlay => "play",
        NextCommand::Install => "install",
        NextCommand::Repair => "repair",
        NextCommand::Login => "login",
        NextCommand::WaitForGate => "gate --wait",
        NextCommand::ChooseRunner => "profile edit --runner recommended",
        _ => "unknown",
    };
    let mut output = format!(
        "verb: {verb}\ncommand: {command}\nresumable: {}\npatching available: {}\n",
        action.resumable, action.patching_available
    );
    if let Some(pending) = action.pending {
        use std::fmt::Write as _;
        let _ = writeln!(
            output,
            "pending: {} patches, {} bytes, observed {}",
            pending.count, pending.bytes, pending.as_of
        );
    }
    if let Some(blocked) = &action.blocked {
        use std::fmt::Write as _;
        let _ = writeln!(output, "blocked: {blocked}");
    }
    output
}

fn print_catalog_rows(rows: &[CatalogViewEntry]) {
    for row in rows {
        println!(
            "{}\t{}\tinstalled={}\tavailable={}\tsize={}\trecommended={}",
            row.name,
            row.version,
            row.installed,
            row.available,
            row.size
                .map_or_else(|| "unknown".to_owned(), |size| size.to_string()),
            row.recommended
        );
    }
}

async fn import_xivlauncher(
    core: &Core,
    args: XivImportArgs,
    event_format: EventFormat,
) -> Result<ExitCode, CliError> {
    let scan = if let Some(path) = args.path {
        core.scan_xivlauncher(path)?
    } else {
        let mut found = None;
        for path in core.xivlauncher_candidate_roots() {
            match core.scan_xivlauncher(&path) {
                Ok(scan) => {
                    found = Some(scan);
                    break;
                }
                Err(apogee_core::CoreError::XivImport(apogee_core::XivImportError::NoSource {
                    ..
                })) => {}
                Err(error) => return Err(error.into()),
            }
        }
        found.ok_or("no XIVLauncher configuration was found in the known locations")?
    };
    if matches!(event_format, EventFormat::Human) {
        println!("source\t{}", scan.source.display());
        for finding in &scan.findings {
            match &finding.result {
                ImportFindingResult::Candidate(candidate) => println!(
                    "candidate\t{}\t{}\t{:?}\totp={}\tnever-store={}\tgame={}",
                    finding.id.as_str(),
                    candidate.sqex_id,
                    candidate.kind,
                    candidate.use_otp,
                    candidate.never_store,
                    candidate
                        .game_path
                        .as_deref()
                        .map_or_else(|| "unknown".to_owned(), |path| path.display().to_string())
                ),
                ImportFindingResult::Skipped(issue) => println!(
                    "skipped\t{}\t{:?}\t{:?}",
                    finding.id.as_str(),
                    finding.location,
                    issue
                ),
                _ => println!("skipped\t{}\tunknown", finding.id.as_str()),
            }
        }
    }
    if matches!(event_format, EventFormat::Json) {
        let status = drive(
            core,
            Command::ImportXivLauncher(ImportXivLauncher::Scan(scan.source.clone())),
            event_format,
        )
        .await;
        if status != ExitCode::SUCCESS || args.dry_run {
            return Ok(status);
        }
    }
    if args.dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    let plan = if args.accepted.is_empty() {
        let accepted = scan
            .findings
            .iter()
            .filter(|finding| matches!(finding.result, ImportFindingResult::Candidate(_)))
            .map(|finding| finding.id.clone());
        scan.plan(accepted)?
    } else {
        apogee_core::ImportPlan::from_selection_parts(
            scan.source.clone(),
            scan.fingerprint.as_str().to_owned(),
            args.accepted,
        )
    };
    if matches!(event_format, EventFormat::Json) {
        return Ok(drive(
            core,
            Command::ImportXivLauncher(ImportXivLauncher::Apply(plan)),
            event_format,
        )
        .await);
    }
    let report = core.apply_xivlauncher(&plan)?;
    println!("applied\t{}", report.applied.len());
    Ok(ExitCode::SUCCESS)
}

/// Render what the loader a launch was redirected through reported on its way out.
///
/// Printed on the way past rather than counted as a failure: the game is running in every one of these
/// cases, and a launcher that exited non-zero because a companion did would be reporting a session that
/// went fine as a broken one.
///
/// Success is printed too. A companion that loaded and one that never ran look identical from outside
/// the game, so the line that says which is the whole point; a report that only appeared when something
/// went wrong would leave silence meaning both.
///
/// The code is shown and never translated. Which number means what belongs to the loader, and it says
/// so in its own log; inventing a sentence for one here would be wrong the first time it renumbered.
fn render_launch_program_exit(exit: &LaunchProgramExit) -> String {
    // Split on both separators. The usual case is a Windows-form path, because a loader is named the
    // way the runner that executes it reads one, and `Path::file_name` would hand back the whole string.
    let name = exit
        .program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&exit.program);
    if exit.status.is_success() {
        format!("launch: {name} finished and reported success")
    } else if exit.game_restarted {
        // The same event as the restart report, seen from the loader: it gave up on the copy that
        // went. Said as that, so it does not read as a second failure beside it.
        format!(
            "launch: {name} finished reporting failure ({}) because the game restarted itself under              it; this is the restart, not a second problem",
            exit.status
        )
    } else {
        format!(
            "launch: {name} finished reporting failure ({}); the game is running, and whatever that \
             program loads into it may not be. Its own log says which failure this is",
            exit.status
        )
    }
}

/// Render where the flow stands.
///
/// Two arms and a fallback, rather than a table: every other disposition is a word a user reads and
/// acts on without help, and the debug rendering has been that word all along. These two are not. One
/// is an instruction (a port is open, go and tap your phone) and the other names an address the user
/// has to recognize, and neither reads as either in debug soup.
fn render_state(state: &FlowState) -> String {
    match state {
        FlowState::NeedsPassword => "state: this account needs a password for this run".to_owned(),
        FlowState::WaitingForPushedCode { port, seconds } => format!(
            "state: waiting up to {seconds} seconds for a one-time code pushed to this machine on \
             port {port}"
        ),
        // The address, never the digits. Worth printing because the first well-formed code wins
        // whoever sent it: an address that is not the user's phone is the only sign of that.
        FlowState::PushedCodeReceived { from } => {
            format!("state: a one-time code arrived from {from}")
        }
        FlowState::WaitingForGame => {
            "state: waiting for the game to start; Ctrl-C stops waiting".to_owned()
        }
        other => format!("state: {other:?}"),
    }
}

/// Render an advisory the run raised in passing.
fn render_notice(notice: &Notice) -> String {
    match notice {
        // Said from the host's point of view, which is the one the user can do something about: the
        // server being ahead is this machine being slow. `unsigned_abs` because the offset is a
        // measurement and an absurd one saturates at `i64::MIN`, which has no negation.
        Notice::ClockSkew { seconds } => format!(
            "warning: this machine's clock is {} seconds {} the login server's; the code sent was \
             generated against the server's time, but everything else here has the wrong time",
            seconds.unsigned_abs(),
            if *seconds > 0 { "behind" } else { "ahead of" },
        ),
        // Deliberate rather than left to the catch-all: a flood is the one thing the listener can see
        // that the user cannot, and "an unrecognized advisory" would throw it away. The login was not
        // affected, which is why this is a warning and not a failure.
        Notice::OtpListenerFlood { from, refused } => format!(
            "warning: {from} spent the one-time-code listener's attempt budget while this login \
             waited; {refused} connections were turned away and the login was unaffected"
        ),
        Notice::CompanionCanReadKeyring => "warning: a companion program is configured on this \
             profile, and this account's password and one-time-password seed are in the system \
             keyring, which anything running in this session can read; the passphrase-sealed \
             secrets file keeps them out of its reach"
            .to_owned(),
        Notice::PushedCodesNeedAPinnedSource => "warning: a companion program is configured on \
             this profile and the one-time-code listener admits any source, so pushed codes are \
             off for this login; pin the listener to your phone's address to use them"
            .to_owned(),
        Notice::OtpPortHeld { port } => format!(
            "warning: something else on this machine holds port {port}; do not send the code from \
             your phone, because whatever holds the port would receive it"
        ),
        _ => "warning: an unrecognized advisory".to_owned(),
    }
}

/// Render one companion-tool event as a plain line.
fn render_addon(event: &AddonEvent) -> String {
    match event {
        AddonEvent::Started { program, pid, .. } => {
            format!("addon: started {} (pid {pid})", program.display())
        }
        AddonEvent::AlreadyRunning { program, pid, .. } => {
            format!("addon: {} already running (pid {pid})", program.display())
        }
        // Not "already running": whatever holds the path was not started from the install this launch
        // checked, so nothing here can say it is the pinned program.
        AddonEvent::RunningUnverified {
            what, program, pid, ..
        } => format!(
            "addon: {} is already running (pid {pid}) but was not started by Apogee, so it is not verified as {what}",
            program.display()
        ),
        AddonEvent::Stopped { program, pid, .. } => {
            format!("addon: stopped {} (pid {pid})", program.display())
        }
        AddonEvent::Finished {
            program, outcome, ..
        } => {
            format!("addon: {} finished, {outcome}", program.display())
        }
        AddonEvent::Failed {
            program, reason, ..
        } => {
            format!("addon: {} failed: {reason}", program.display())
        }
        AddonEvent::StillWaiting {
            program, seconds, ..
        } => {
            format!("addon: still waiting on {} ({seconds}s)", program.display())
        }
        AddonEvent::Loaded { what, .. } => format!("addon: {what} loaded into the game"),
        // Said at once and plainly, because the alternative is a minute and a half of silence followed
        // by "no sign of it": the copy the player is in was started by the game, not by the loader.
        AddonEvent::GameRestarted {
            from,
            to,
            not_loaded,
            ..
        } => {
            let mut line = format!(
                "addon: the game restarted itself (pid {from} is now pid {to}); its companions follow the new copy"
            );
            if !not_loaded.is_empty() {
                line.push_str(&format!(
                    ", and {} was not loaded into it",
                    not_loaded.join(" and ")
                ));
            }
            line
        }
        // An absence of proof rather than a verdict, because that is what it is: the game is running,
        // it may still be starting, and the file is named so a reader can settle it themselves.
        AddonEvent::NotConfirmed {
            what,
            waited,
            evidence,
            ..
        } => format!(
            "addon: no sign of {what} inside the game after {}s; {} is where it would have said why",
            waited.as_secs(),
            evidence.display()
        ),
        _ => "addon: event".to_owned(),
    }
}

/// An instant as whole seconds since the epoch, which is what a listing column shows.
fn unix_seconds(at: std::time::SystemTime) -> u64 {
    at.duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or_default()
}

/// Render one prefix-setup event as a plain line. A caveat is printed like everything else rather than
/// saved for a summary, because being read while the thing is being set up is its whole purpose.
fn render_setup(event: &SetupEvent) -> String {
    match event {
        SetupEvent::Downloading {
            what,
            bytes_done,
            total,
            recoveries,
        } => format!(
            "setup: {what} downloading {bytes_done}/{}{}",
            total.map_or_else(|| "?".to_owned(), |t| t.to_string()),
            render_recoveries(recoveries),
        ),
        SetupEvent::Installing { what, version } => format!("setup: installing {what} {version}"),
        SetupEvent::Installed { what } => format!("setup: installed {what}"),
        SetupEvent::AlreadyPresent { what } => format!("setup: {what} is already applied"),
        SetupEvent::Applying { verb, reason } => format!("setup: applying {verb} ({reason})"),
        SetupEvent::Reapplying { verb, because } => {
            format!("setup: {verb} was applied before but {because}")
        }
        SetupEvent::Applied { verb } => format!("setup: applied {verb}"),
        SetupEvent::Caveat { what, note } => format!("setup: {what} note: {note}"),
        SetupEvent::Failed { what, reason } => format!("setup: {what} failed: {reason}"),
        SetupEvent::Stopped { applied, .. } => {
            format!("setup: stopped after {applied} verb(s)")
        }
        SetupEvent::CatalogUnavailable {
            detail,
            using_cached,
        } => {
            if *using_cached {
                format!("setup: catalog unreachable, using the last one fetched ({detail})")
            } else {
                format!("setup: no catalog available, applying none ({detail})")
            }
        }
        _ => "setup: event".to_owned(),
    }
}

/// The trailing " (2 retries, 1 stall)" on a download line, or nothing at all when the transfer has
/// had nothing to recover from.
///
/// Silent in the ordinary case on purpose: these lines are printed per progress frame, so a counter
/// rendered unconditionally would put "0 retries" on every line of a healthy patch day and train the
/// reader to skip exactly the field worth noticing.
fn render_recoveries(recoveries: &Recoveries) -> String {
    // Destructured rather than read field by field, and `Recoveries` is exhaustive so this compiles
    // only while it names every counter. That is the enforcement the stream was missing: `phase` has
    // ridden `apogee_fetch::Progress` since the beginning and every relay drops it, because nothing
    // anywhere had to acknowledge it existed. A seventh counter breaks this build instead.
    let Recoveries {
        retries,
        rotations,
        stalls,
        blocks_refetched,
        sources_dropped,
        demoted,
    } = *recoveries;

    let mut parts = Vec::new();
    for (count, singular, plural) in [
        (retries, "1 retry", "retries"),
        (rotations, "1 failover", "failovers"),
        (stalls, "1 stall", "stalls"),
        (blocks_refetched, "1 bad block", "bad blocks"),
        (sources_dropped, "1 source dropped", "sources dropped"),
    ] {
        match count {
            0 => {}
            1 => parts.push(singular.to_owned()),
            n => parts.push(format!("{n} {plural}")),
        }
    }
    if demoted {
        parts.push("one connection".to_owned());
    }
    if parts.is_empty() {
        return String::new();
    }
    format!(" ({})", parts.join(", "))
}

/// Render one patch/repair progress frame as a plain line. Byte counts and versions only: no secret
/// (the session credential never appears in a `PatchProgress`).
///
/// No catch-all arm, and `PatchProgress` is exhaustive so there cannot be one: a new phase fails
/// this build rather than printing as a bare "progress" line nobody would notice. Same enforcement
/// [`render_recoveries`] gets from destructuring, one level up.
fn render_patch(patch: &PatchProgress) -> String {
    match patch {
        PatchProgress::Downloading {
            repo,
            index,
            bytes_done,
            total,
            recoveries,
        } => format!(
            "patch: {repo:?} #{index} downloading {bytes_done}/{}{}",
            total.map_or_else(|| "?".to_owned(), |t| t.to_string()),
            render_recoveries(recoveries),
        ),
        // No denominator: apply has no declared end, so the line reports bytes, not a fraction.
        PatchProgress::Applying {
            repo,
            index,
            bytes_done,
        } => format!("patch: {repo:?} #{index} applying {bytes_done}"),
        PatchProgress::Applied {
            repo,
            index,
            version,
        } => format!("patch: {repo:?} #{index} applied -> {version}"),
        PatchProgress::Verifying { repo, attempt } => {
            format!("repair: {repo:?} verifying (attempt {attempt})")
        }
        PatchProgress::Refetching {
            repo,
            attempt,
            bytes,
        } => format!("repair: {repo:?} refetched {bytes} bytes (attempt {attempt})"),
        PatchProgress::Quarantining { repo, count } => {
            format!("repair: {repo:?} quarantining {count} stray file(s)")
        }
        PatchProgress::Repaired { repo, version } => {
            format!("repair: {repo:?} repaired -> {version}")
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct ParityManifest {
        commands: Vec<ParityRow>,
    }

    #[derive(Deserialize)]
    struct ParityRow {
        ipc: String,
        #[serde(default)]
        cli: Vec<Vec<String>>,
        #[serde(default)]
        operations: Vec<ParityOperation>,
        shell_local: Option<String>,
        equivalence: String,
    }

    #[derive(Deserialize)]
    struct ParityOperation {
        shell: String,
        cli: Vec<Vec<String>>,
        equivalence: String,
    }

    #[test]
    fn every_manifest_cli_route_is_a_real_subcommand() {
        let manifest: ParityManifest =
            serde_json::from_str(include_str!("../../apogee/ipc-parity.json"))
                .expect("the committed IPC parity table should parse");

        for row in manifest.commands {
            assert!(!row.equivalence.trim().is_empty(), "{}", row.ipc);
            let route_kinds = usize::from(!row.cli.is_empty())
                + usize::from(!row.operations.is_empty())
                + usize::from(row.shell_local.is_some());
            assert_eq!(
                route_kinds, 1,
                "{} claims multiple parity mechanisms",
                row.ipc
            );
            if let Some(reason) = row.shell_local {
                assert!(
                    !reason.trim().is_empty(),
                    "{} has an empty shell-local justification",
                    row.ipc
                );
                continue;
            }
            let routes = row
                .cli
                .into_iter()
                .chain(row.operations.into_iter().flat_map(|operation| {
                    assert!(!operation.shell.trim().is_empty(), "{}", row.ipc);
                    assert!(
                        !operation.equivalence.trim().is_empty(),
                        "{}",
                        operation.shell
                    );
                    assert!(!operation.cli.is_empty(), "{}", operation.shell);
                    operation.cli
                }));
            for route in routes {
                let argv = std::iter::once("apogee-cli").chain(route.iter().map(String::as_str));
                let parsed = Cli::try_parse_from(argv);
                let valid = match &parsed {
                    Ok(Cli {
                        command:
                            Some(Commands::FirstRun {
                                action: Some(FirstRunAction::Advance(args)),
                            }),
                        ..
                    }) => parse_first_run_action(&args.transition_json).is_ok(),
                    Ok(_) => true,
                    Err(error) => matches!(
                        error.kind(),
                        clap::error::ErrorKind::DisplayHelp
                            | clap::error::ErrorKind::DisplayVersion
                    ),
                };
                assert!(
                    valid,
                    "{} maps to an invalid CLI route {:?}: {:?}",
                    row.ipc,
                    route,
                    parsed.err()
                );
            }
        }
    }

    #[test]
    fn event_json_is_a_global_command_output_switch() {
        let cli = Cli::try_parse_from([
            "apogee-cli",
            "first-run",
            "--events-json",
            "advance",
            "--transition-json",
            r#"{"kind":"confirm_legibility"}"#,
        ])
        .expect("global output switch parses after the command name");

        assert!(cli.events_json);
    }

    #[test]
    fn first_run_action_json_stays_a_cli_owned_wire_shape() {
        let action = parse_first_run_action(r#"{"kind":"confirm_legibility"}"#)
            .expect("the documented action shape parses");

        assert!(matches!(
            action,
            CoreFirstRunAction::ConfirmLegibility(apogee_core::LegibilityReading {
                render_tier: None,
                ..
            })
        ));
    }

    #[test]
    fn first_run_action_json_rejects_backend_facts() {
        for action in [
            r#"{"kind":"record_runners","value":[]}"#,
            r#"{"kind":"record_game_candidates","value":[]}"#,
            r#"{"kind":"start_ready","value":{"action":"play"}}"#,
            r#"{"kind":"save_account","value":{"square_enix_id":"user","kind":"standard","never_save_password":false,"steam_client":"present"}}"#,
            r#"{"kind":"select_install_location","value":{"path":"game","exact_download_bytes":1}}"#,
        ] {
            assert!(parse_first_run_action(action).is_err(), "accepted {action}");
        }
    }

    /// Every reader that takes a typed answer hands back a buffer that erases itself.
    ///
    /// A tripwire, not a proof: it stops the return type quietly going back to `String`, which is the
    /// shape this got wrong once already, but nothing here can see a caller that copies the answer
    /// out again. What measures that is an allocator shim over the built binary, which needs
    /// `unsafe` and so cannot live in this workspace.
    const _: fn() = || {
        fn erased_text(_: fn(&str) -> Result<Zeroizing<String>, CliError>) {}
        fn erased_secret(_: fn(&str) -> Result<Secret, CliError>) {}
        erased_text(typed);
        erased_secret(read_line_erased);
    };

    #[test]
    fn account_edit_changes_login_fields_without_replacing_policy_metadata() {
        let cli = Cli::try_parse_from([
            "apogee-cli",
            "account",
            "edit",
            "--profile",
            "main",
            "--square-enix-id",
            "new-login",
            "--licence",
            "steam-free-trial",
            "--use-otp",
            "false",
        ])
        .expect("account edit parses");
        let Some(Commands::Account {
            action: AccountAction::Edit(args),
        }) = cli.command
        else {
            panic!("account edit should select its command arm");
        };

        let mut account = Account::new("old-login", AccountKind::Standard);
        account.use_otp = true;
        account.never_store = true;
        account.otp_delivery = OtpDelivery::Listen;
        let id = account.id;
        apply_account_edit(&mut account, &args).expect("valid edit applies");

        assert_eq!(account.id, id);
        assert_eq!(account.sqex_id, "new-login");
        assert_eq!(
            account.kind,
            AccountKind::Steam {
                app_id: STEAM_FREE_TRIAL_APP_ID,
            }
        );
        assert!(!account.use_otp);
        assert!(account.never_store);
        assert_eq!(account.otp_delivery, OtpDelivery::Listen);
    }

    #[test]
    fn account_scoped_mutations_accept_an_account_without_a_profile() {
        let account = Uuid::new_v4().to_string();
        for args in [
            vec!["account", "edit", "--account", &account],
            vec!["secrets", "save", "--account", &account],
            vec!["secrets", "totp", "--account", &account],
            vec!["secrets", "forget", "--account", &account],
            vec![
                "secrets",
                "delete",
                "--account",
                &account,
                "--kind",
                "password",
            ],
            vec!["secrets", "never-store", "--account", &account, "--on"],
            vec!["otp", "status", "--account", &account],
            vec!["otp", "listen", "--account", &account],
            vec!["otp", "ask", "--account", &account],
        ] {
            let argv = std::iter::once("apogee-cli").chain(args);
            Cli::try_parse_from(argv).expect("account id target should parse");
        }
    }

    #[test]
    fn profile_edit_reaches_every_launch_field_and_preserves_record_ownership() {
        let cli = Cli::try_parse_from([
            "apogee-cli",
            "profile",
            "edit",
            "--profile",
            "main",
            "--name",
            "Raids",
            "--runner",
            "managed:proton@9.0",
            "--region",
            "korea",
            "--extra-arg=-dx11",
            "--extra-env",
            "TOKEN=one=two",
            "--wrapper",
            "capture",
            "--sync",
            "ntsync",
            "--hud",
            "dxvk:fps",
            "--gpu",
            "vulkan:10de:2482",
            "--nvapi",
            "true",
            "--gamescope",
            "enabled",
            "--gamescope-width",
            "1920",
            "--clear-gamescope-height",
            "--gamescope-refresh",
            "120",
            "--gamescope-fullscreen",
            "true",
            "--gamescope-hdr",
            "true",
            "--gamescope-arg=-b",
            "--gamemode",
            "true",
            "--dalamud",
            "true",
            "--xivalexander",
            "true",
            "--act",
            "true",
        ])
        .expect("complete profile edit parses");
        let Some(Commands::Profile {
            action: ProfileAction::Edit(args),
        }) = cli.command
        else {
            panic!("profile edit should select its command arm");
        };

        let account = Uuid::new_v4();
        let game_path = std::env::current_dir()
            .expect("working directory")
            .join("game");
        let mut profile = Profile::new(
            "Main",
            account,
            game_path.clone(),
            RunnerSelection::Unchosen,
        );
        profile.prefix.name = "owned-prefix".to_owned();
        profile.external.push(
            ExternalAddon::new(
                std::env::current_dir()
                    .expect("working directory")
                    .join("capture.exe"),
                vec!["--quiet".to_owned()],
                RunIn::Host,
                Trigger::OnClose,
            )
            .expect("absolute addon path"),
        );
        profile.launch.gamescope = Some(Gamescope {
            width: Some(800),
            height: Some(600),
            refresh: Some(60),
            fullscreen: false,
            hdr: false,
            extra: vec!["old".to_owned()],
        });
        let id = profile.id;
        let external = profile.external.clone();

        let runner = args
            .runner
            .as_deref()
            .map(parse_runner)
            .transpose()
            .expect("runner parses");
        apply_profile_edit(&mut profile, &args, runner).expect("valid edit applies");

        assert_eq!(profile.id, id);
        assert_eq!(profile.account, account);
        assert_eq!(profile.game_path, game_path);
        assert_eq!(profile.prefix.name, "owned-prefix");
        assert_eq!(profile.external, external);
        assert_eq!(profile.name, "Raids");
        assert_eq!(
            profile.runner,
            RunnerSelection::Managed {
                name: "proton".to_owned(),
                version: "9.0".to_owned(),
            }
        );
        assert_eq!(profile.launch.region, Region::Korea);
        assert_eq!(profile.launch.extra_args, ["-dx11"]);
        assert_eq!(
            profile.launch.extra_env,
            [("TOKEN".to_owned(), "one=two".to_owned())]
        );
        assert_eq!(profile.launch.wrappers, ["capture"]);
        assert_eq!(profile.launch.sync, SyncChoice::Ntsync);
        assert_eq!(profile.launch.hud, Hud::Dxvk("fps".to_owned()));
        assert_eq!(
            profile.launch.gpu,
            GpuSelect::VulkanDevice("10de:2482".to_owned())
        );
        assert!(profile.launch.nvapi);
        assert_eq!(
            profile.launch.gamescope,
            Some(Gamescope {
                width: Some(1920),
                height: None,
                refresh: Some(120),
                fullscreen: true,
                hdr: true,
                extra: vec!["-b".to_owned()],
            })
        );
        assert!(profile.launch.gamemode);
        assert!(profile.launch.dalamud);
        assert!(profile.launch.xivalexander);
        assert!(profile.launch.act);
    }

    /// The host's Wine is not a runner any more, and its old spelling is refused rather than quietly
    /// read as something else.
    #[test]
    fn the_host_wine_is_not_a_runner_argument() {
        let error = parse_runner("system").expect_err("the host wine is refused");
        assert!(error.to_string().contains("recommended"), "{error}");
    }

    #[test]
    fn a_malformed_environment_edit_leaves_the_profile_unchanged() {
        let cli = Cli::try_parse_from([
            "apogee-cli",
            "profile",
            "edit",
            "--profile",
            "main",
            "--name",
            "would-have-changed",
            "--extra-env",
            "missing-separator",
        ])
        .expect("the environment grammar is checked by the mutator");
        let Some(Commands::Profile {
            action: ProfileAction::Edit(args),
        }) = cli.command
        else {
            panic!("profile edit should select its command arm");
        };
        let mut profile = Profile::new(
            "unchanged",
            Uuid::new_v4(),
            PathBuf::from("game"),
            RunnerSelection::Unchosen,
        );
        let before = profile.clone();

        let error =
            apply_profile_edit(&mut profile, &args, None).expect_err("missing '=' is refused");

        assert!(error.to_string().contains("NAME=VALUE"));
        assert_eq!(profile, before);
    }

    #[test]
    fn settings_edit_accepts_language_and_preserves_unnamed_fields() {
        let cli = Cli::try_parse_from([
            "apogee-cli",
            "settings",
            "set",
            "--language",
            "ja-JP",
            "--keep-patches",
            "false",
        ])
        .expect("settings edit parses");
        let Some(Commands::Settings {
            action: SettingsCommand::Set(args),
        }) = cli.command
        else {
            panic!("settings set should select its command arm");
        };

        let mut settings = Settings {
            backups_kept: 11,
            otp_listener: ListenerSettings {
                port: 9_999,
                ..ListenerSettings::default()
            },
            ..Settings::default()
        };
        apply_settings_edit(&mut settings, &args);

        assert_eq!(settings.language, "ja-JP");
        assert!(!settings.keep_patches);
        assert_eq!(settings.backups_kept, 11);
        assert_eq!(settings.otp_listener.port, 9_999);
    }

    /// A transfer with nothing wrong adds nothing to the line, so a healthy patch day reads exactly
    /// as it did before the counters existed.
    #[test]
    fn a_clean_transfer_renders_no_suffix() {
        assert_eq!(render_recoveries(&Recoveries::default()), "");
    }

    /// Every counter reaches the line, and none of them reaches it as "0". The pluralisation is
    /// checked here because the singular is the case a reader actually sees on a bad connection.
    #[test]
    fn each_recovery_is_named_once_and_only_when_it_happened() {
        let one = Recoveries {
            retries: 1,
            stalls: 1,
            blocks_refetched: 1,
            sources_dropped: 1,
            ..Recoveries::default()
        };
        assert_eq!(
            render_recoveries(&one),
            " (1 retry, 1 stall, 1 bad block, 1 source dropped)",
        );

        let many = Recoveries {
            retries: 40,
            rotations: 2,
            stalls: 3,
            demoted: true,
            ..Recoveries::default()
        };
        assert_eq!(
            render_recoveries(&many),
            " (40 retries, 2 failovers, 3 stalls, one connection)",
        );
    }

    /// The two relays that used to flatten the tally away now render it, so an artifact download and
    /// a component download say what a patch download says.
    #[test]
    fn an_artifact_and_a_component_download_both_report_their_tally() {
        let recoveries = Recoveries {
            retries: 2,
            stalls: 1,
            ..Recoveries::default()
        };

        let artifact = render(&Event::Progress(apogee_core::Progress {
            completed: 512,
            total: 2048,
            recoveries,
        }));
        assert_eq!(artifact, "progress: 512/2048 (2 retries, 1 stall)");

        let component = render_setup(&SetupEvent::Downloading {
            what: "Dalamud".to_owned(),
            bytes_done: 512,
            total: Some(2048),
            recoveries,
        });
        assert_eq!(
            component,
            "setup: Dalamud downloading 512/2048 (2 retries, 1 stall)",
        );
    }

    /// And a clean one reads exactly as it did before either carried a tally.
    #[test]
    fn a_clean_artifact_or_component_download_reads_unchanged() {
        assert_eq!(
            render(&Event::Progress(apogee_core::Progress::default())),
            "progress: 0/0",
        );
        assert_eq!(
            render_setup(&SetupEvent::Downloading {
                what: "Dalamud".to_owned(),
                bytes_done: 512,
                total: Some(2048),
                recoveries: Recoveries::default(),
            }),
            "setup: Dalamud downloading 512/2048",
        );
    }

    /// A demotion is the one recovery that is neither a count nor a failure, so it would be the easy
    /// one to leave off the line entirely.
    #[test]
    fn a_demotion_alone_still_says_something() {
        let demoted = Recoveries {
            demoted: true,
            ..Recoveries::default()
        };
        assert_eq!(render_recoveries(&demoted), " (one connection)");
    }

    /// A level and a per-target directive are both accepted; a level that is not one is refused
    /// rather than starting a run that logs nothing.
    #[test]
    fn a_log_filter_is_checked_before_the_run_starts() {
        for good in ["debug", "warn,apogee_fetch=trace", "off"] {
            assert!(
                good.parse::<Targets>().is_ok(),
                "{good} should be a usable filter",
            );
        }
        assert!("apogee_fetch=loud".parse::<Targets>().is_err());
    }

    fn report(missing: Option<&[&str]>) -> PrefixReport {
        PrefixReport {
            health: apogee_core::PrefixHealth::default(),
            missing_setup: missing
                .map(|names| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>()),
        }
    }

    /// The companion the profile asked for and the prefix does not have reads as a problem with a
    /// resolution, not as the fallback sentence a variant this build does not know about gets.
    #[test]
    fn a_wanted_companion_the_prefix_lacks_is_named_and_not_left_unrecognized() {
        let line = render_health_issue(&HealthIssue::MissingNvapi);
        assert!(line.contains("dxvk-nvapi"), "{line}");
        assert!(line.contains("fix installs it"), "{line}");
    }

    /// "Nothing wrong" is the one sentence that has to be earned. A prefix the runtime finds intact is
    /// half the answer: setup it is missing is a problem, a catalog nobody could read is a question,
    /// and neither of those is a clean bill.
    #[test]
    fn nothing_wrong_is_said_only_when_both_halves_answered_and_both_were_clean() {
        assert_eq!(render_health(&report(Some(&[]))), "prefix: nothing wrong");

        let missing = render_health(&report(Some(&["no-desktop-integration"])));
        assert!(missing.starts_with("prefix: 1 problem(s)"), "{missing}");
        assert!(missing.contains("no-desktop-integration"), "{missing}");

        let unknown = render_health(&report(None));
        assert!(unknown.starts_with("prefix: 1 problem(s)"), "{unknown}");
        assert!(unknown.contains("could not be read"), "{unknown}");
    }

    fn exited(program: &str, status: apogee_core::ProgramStatus) -> LaunchProgramExit {
        LaunchProgramExit {
            program: program.to_owned(),
            status,
            game_restarted: false,
        }
    }

    /// A loader's failure that belongs to a restart says so, rather than reading as a second
    /// problem beside the restart report.
    #[test]
    fn a_loaders_failure_during_a_restart_is_told_as_the_restart() {
        let line = render_launch_program_exit(&LaunchProgramExit {
            game_restarted: true,
            ..exited(
                "C:\\dalamud\\Dalamud.Injector.exe",
                apogee_core::ProgramStatus::Code(-1),
            )
        });
        assert!(line.contains("Dalamud.Injector.exe"), "{line}");
        assert!(line.contains("restarted itself"), "{line}");
        assert!(!line.contains("may not be"), "{line}");
    }

    /// A loader is named the way the runner that runs it reads a path, which is the Windows form. Split
    /// on the unix separator alone and the whole path is the "name".
    #[test]
    fn a_loader_is_named_by_its_own_file_however_the_path_is_spelled() {
        let windows = render_launch_program_exit(&exited(
            "C:\\users\\p\\loader\\Loader.exe",
            apogee_core::ProgramStatus::Code(0),
        ));
        assert!(windows.contains("Loader.exe"), "{windows}");
        assert!(!windows.contains("users"), "{windows}");

        let unix = render_launch_program_exit(&exited(
            "/loader/Loader.exe",
            apogee_core::ProgramStatus::Code(0),
        ));
        assert!(unix.contains("Loader.exe"), "{unix}");
        assert!(!unix.contains('/'), "{unix}");
    }

    /// Success is said out loud, because a companion that loaded and one that never ran look identical
    /// from outside the game. A failure names the number and nothing else: what it means is the loader's
    /// to say, not this shell's to guess.
    #[test]
    fn a_failing_loader_reports_its_number_and_no_interpretation_of_it() {
        let ok =
            render_launch_program_exit(&exited("/l/L.exe", apogee_core::ProgramStatus::Code(0)));
        assert!(ok.contains("success"), "{ok}");

        let failed =
            render_launch_program_exit(&exited("/l/L.exe", apogee_core::ProgramStatus::Code(3)));
        assert!(failed.contains("exit code 3"), "{failed}");
        assert!(failed.contains("the game is running"), "{failed}");

        // A loader something else killed never reported anything, so it must not read as a code.
        let signalled =
            render_launch_program_exit(&exited("/l/L.exe", apogee_core::ProgramStatus::Signal(9)));
        assert!(signalled.contains("signal 9"), "{signalled}");
        assert!(!signalled.contains("exit code"), "{signalled}");
    }

    /// One link of a chain: `text` is what it says, `below` is what it wraps.
    #[derive(Debug)]
    struct Link {
        text: String,
        below: Option<Box<Link>>,
    }

    impl Link {
        fn new(text: &str, below: Option<Link>) -> Self {
            Self {
                text: text.to_owned(),
                below: below.map(Box::new),
            }
        }
    }

    impl std::fmt::Display for Link {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.text)
        }
    }

    impl Error for Link {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.below
                .as_deref()
                .map(|link| link as &(dyn Error + 'static))
        }
    }

    /// The shape a failed artifact pin arrives in: three layers, of which only the innermost names
    /// the digests. The outer two already carry the sentence below them, and the top-level renderer
    /// prints only the outermost, which is how the fact worth reading got lost.
    #[test]
    fn a_failure_is_described_down_to_the_cause_that_says_something_new() {
        let verify = Link::new("file verification failed: expected aa, got bb", None);
        let download = Link::new("runner download failed", Some(verify));
        let core = Link::new("runtime: runner download failed", Some(download));

        assert_eq!(
            describe(&core),
            "runtime: runner download failed: file verification failed: expected aa, got bb"
        );
    }

    /// A chain whose every layer only restates the one below renders as one sentence, not as the
    /// same sentence three times.
    #[test]
    fn a_chain_that_only_repeats_itself_is_said_once() {
        let inner = Link::new("the disk is full", None);
        let outer = Link::new("the disk is full", Some(inner));
        assert_eq!(describe(&outer), "the disk is full");
    }

    #[test]
    fn a_piped_password_keeps_its_spaces_and_loses_only_its_line_ending() {
        for (piped, stored) in [
            (&b" pass word \n"[..], &b" pass word "[..]),
            (b"hunter2 \r\n", b"hunter2 "),
            (b"no-newline", b"no-newline"),
            (b"first\nsecond\n", b"first"),
        ] {
            let secret = read_piped_secret(piped).expect("one line was piped");
            assert_eq!(
                secret.expose(),
                stored,
                "piped {:?}",
                String::from_utf8_lossy(piped)
            );
        }
    }

    #[test]
    fn an_empty_pipe_is_refused_rather_than_saved_as_an_empty_password() {
        assert!(read_piped_secret(&b""[..]).is_err());
    }
}
