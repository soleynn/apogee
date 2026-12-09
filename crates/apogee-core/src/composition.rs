//! The composition root: the one place every subsystem is constructed, tuned, and injected.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use apogee_addons::backup::{ArchiveRecord, BackupReport, PruneReport, Retain};
use apogee_addons::backup::{RestorePlan, RestoreReport};
use apogee_addons::{AddonError, AddonPaths, Addons};

use crate::addons::AddonBackend;
use crate::addons::addons_backend::AddonsBackend;
use apogee_fetch::Fetcher;
use apogee_otp::{Deviation, ListenerConsent, Otp, TotpParams};
use apogee_patcher::{Patcher, PatcherConfig};
use apogee_runtime::{Runtime, RuntimePaths};
use apogee_secrets::{
    BackendReport, Consent, EncryptedFile, FileState, ForeignKey, Import, ImportSource, KdfCost,
    Null, Passphrase, Secret, SecretKind, Secrets, SecretsError, Unprompted,
};
use sqex_proto::{ComputerId, Transport};
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::command::{Command, Event};
use crate::error::CoreError;
use crate::flow::{self, FlowContext};
use crate::host::{self, Clock};
use crate::launch::LaunchBackend;
use crate::launch::runtime_backend::RuntimeLauncher;
use crate::model::{
    Account, LaunchSettings, ListenerSettings, ListenerSources, OtpDelivery, Profile,
    SecretBackend, Settings,
};
use crate::patch;
use crate::patch::PatchBackend;
use crate::patch::patcher_backend::PatcherBackend;
use crate::steam::{NoSteam, SteamBackend};
use crate::store::{Store, StoreError};
use crate::transport::HttpTransport;

async fn blocking_read<T, F>(label: &'static str, task: F) -> Result<T, CoreError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, Box<CoreError>> + Send + 'static,
{
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|error| CoreError::Init {
            detail: format!("{label} task failed: {error}"),
        })?
        .map_err(|error| *error)
}

fn stored_profile(store: &Store, id: Uuid) -> Result<Profile, CoreError> {
    store.load_profile(id).map_err(|error| match error {
        StoreError::NotFound { .. } => CoreError::NoProfile(id),
        other => other.into(),
    })
}

fn validate_listener_settings(listener: &ListenerSettings) -> Result<(), CoreError> {
    let ListenerSources::Only { addresses } = &listener.sources else {
        return Ok(());
    };
    if addresses.is_empty() {
        return Err(CoreError::Config {
            var: "otp_listener.sources".to_owned(),
            reason: "an allowlist must name at least one address",
        });
    }
    if addresses
        .iter()
        .any(|address| matches!(address, std::net::IpAddr::V6(ip) if ip.is_unicast_link_local()))
    {
        return Err(CoreError::Config {
            var: "otp_listener.sources".to_owned(),
            reason: "a link-local address does not identify an interface",
        });
    }
    Ok(())
}

/// Filesystem locations the core reads and writes.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// Where profiles and settings are stored.
    pub store_dir: PathBuf,
    /// Where managed runners are unpacked.
    pub runners_dir: PathBuf,
    /// Where Wine prefixes live.
    pub prefixes_dir: PathBuf,
    /// Where downloaded patches are staged.
    pub patch_store: PathBuf,
    /// Where config backups are written, one directory per profile.
    pub backups_dir: PathBuf,
    /// Where the companion layer keeps what it installs outside a prefix: the last verified copy of the
    /// signed catalog, and the trees an injectable unpacks into. Shared across profiles, because none of
    /// it belongs to any one prefix.
    pub addons_dir: PathBuf,
    /// Where validated public display artwork is cached after normalization.
    pub frontier_dir: PathBuf,
    /// The desktop's data home, where the game's hidden desktop entry and icon go so its taskbar task
    /// carries the game's own icon. `None` leaves the desktop alone.
    pub desktop_dir: Option<PathBuf>,
    /// The desktop's configuration home, where the KWin rules keeping the applications' overlays
    /// above the game, and each application in a taskbar entry of its own, go. `None` leaves the
    /// desktop's configuration alone.
    pub desktop_config_dir: Option<PathBuf>,
    /// The command line that opens an installed program into the running game, which a program's
    /// application-menu entry runs. `{program}` in an argument stands for the program's name and
    /// `{profile}` for the profile's id. Only the front end knows how it is itself started, so it
    /// supplies this; `None` gives a program no menu entry.
    pub program_opener: Option<Vec<String>>,
}

impl CoreConfig {
    /// Where the encrypted fallback store's file goes, if that is the backend in use.
    ///
    /// Beside the accounts it is keyed to, in a directory the store already keeps owner-only. It is
    /// not under the cache home for the obvious reason: a cache cleaner taking it would take every
    /// saved password with it.
    #[must_use]
    pub fn secrets_path(&self) -> PathBuf {
        self.store_dir.join(EncryptedFile::FILE_NAME)
    }

    /// A config rooted at one base directory, with the standard subdirectories beneath it. Handy
    /// for a throwaway or test run pointed at a scratch directory.
    #[must_use]
    pub fn with_base(base: impl Into<PathBuf>) -> Self {
        let base = base.into();
        Self {
            store_dir: base.join("store"),
            runners_dir: base.join("runners"),
            prefixes_dir: base.join("prefixes"),
            patch_store: base.join("patches"),
            backups_dir: base.join("backups"),
            addons_dir: base.join("addons"),
            frontier_dir: base.join("frontier"),
            desktop_dir: None,
            desktop_config_dir: None,
            program_opener: None,
        }
    }

    /// A config resolved from the platform's base-directory environment: configuration under the
    /// config home, runners and prefixes under the data home, staged patches under the cache home.
    /// Explicit XDG variables take precedence everywhere. Without them, Windows uses `APPDATA` for
    /// configuration and `LOCALAPPDATA` for data and cache; other platforms fall back to `HOME`.
    ///
    /// # Errors
    /// [`CoreError::Config`] if a base directory cannot be resolved to an absolute path. The store
    /// holds account ids and the list of programs the launcher executes, so resolving it relative to
    /// the working directory would mean the launcher runs whatever happens to sit beside wherever it
    /// was started from. That is reachable in ordinary setups with no home set: a systemd unit, a
    /// cron entry, `env -i`, or a stripped container.
    pub fn try_from_env() -> Result<Self, CoreError> {
        let windows_config = cfg!(windows).then_some("APPDATA");
        let windows_local = cfg!(windows).then_some("LOCALAPPDATA");
        let data = base_dir("XDG_DATA_HOME", ".local/share", windows_local)?;
        let config = base_dir("XDG_CONFIG_HOME", ".config", windows_config)?;
        Ok(Self {
            store_dir: config.join("apogee"),
            runners_dir: data.join("apogee/runners"),
            prefixes_dir: data.join("apogee/prefixes"),
            patch_store: base_dir("XDG_CACHE_HOME", ".cache", windows_local)?
                .join("apogee/patches"),
            // Data, not cache: a backup that a cache cleaner may delete is not a backup.
            backups_dir: data.join("apogee/backups"),
            // Data too: what a launch loads into the game is tens of megabytes and is fetched from a
            // third party, so a cache cleaner removing it turns the next launch into a download.
            addons_dir: data.join("apogee/addons"),
            frontier_dir: data.join("apogee/frontier"),
            desktop_dir: cfg!(target_os = "linux").then(|| data.clone()),
            desktop_config_dir: cfg!(target_os = "linux").then_some(config),
            program_opener: None,
        })
    }
}

/// The one concrete transport.
///
/// gzip/deflate are enabled so reqwest negotiates and decompresses the login pages automatically (the
/// request path forwards no accept-encoding of its own). HTTP-version tuning is the reqwest default
/// and is what we want: HTTP/1.1 over the plain-HTTP patch and boot-check CDN, HTTP/2 negotiated via
/// ALPN over the TLS artifact and login hosts. Dual-stack Happy-Eyeballs connect applies throughout.
///
/// Its trust anchors are constrained to the authorities Square Enix issues from (see [`crate::trust`]),
/// which is placed here because this is the only client that carries an account credential. The patch
/// fetcher builds its own and is left alone: it addresses its hosts over plain HTTP, so it has no
/// handshake to constrain, and what it downloads is checked against block digests rather than TLS.
///
/// It follows no redirect either (see [`crate::redirect`]), for the same reason the anchors are here:
/// a hop out of `https` carries the credential in the clear, on a connection those anchors never see.
///
/// Its proxy is `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` and nothing else. reqwest reads
/// them when the client is built, so the launcher carries no proxy setting of its own: a setting
/// would be read at the same moment and take effect at the same time, and it would be a second place
/// to say a thing the user's shell, package manager and browser already read from the first. Which
/// of the two proxy shapes works is decided by the anchors above rather than here, and
/// [`crate::trust`] records the measurement.
pub(crate) fn http_transport() -> Result<Arc<dyn Transport>, CoreError> {
    let builder = reqwest::Client::builder()
        .gzip(true)
        .deflate(true)
        .redirect(crate::redirect::policy());
    let client = crate::trust::anchor(builder)?
        .build()
        .map_err(|e| CoreError::Init {
            detail: e.to_string(),
        })?;
    Ok(Arc::new(HttpTransport::new(client)))
}

/// Resolve a base directory from an XDG override, a native Windows variable, or
/// `$HOME/<home_fallback>`, in that order.
///
/// Refuses anything that is not absolute rather than falling back to a bare relative name.
fn base_dir(
    var: &str,
    home_fallback: &str,
    windows_var: Option<&str>,
) -> Result<PathBuf, CoreError> {
    let resolved = if let Some(dir) = std::env::var_os(var).filter(|v| !v.is_empty()) {
        PathBuf::from(dir)
    } else if let Some(dir) = windows_var
        .and_then(std::env::var_os)
        .filter(|v| !v.is_empty())
    {
        PathBuf::from(dir)
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(home_fallback)
    } else {
        return Err(CoreError::Config {
            reason: "neither the base directory nor a home directory is set",
            var: var.to_owned(),
        });
    };
    if !resolved.is_absolute() {
        return Err(CoreError::Config {
            reason: "the base directory must be an absolute path",
            var: var.to_owned(),
        });
    }
    Ok(resolved)
}

/// What a sweep of an account's stored secrets actually did.
///
/// Three answers rather than two, because a sweep that did not clear the store covers two conditions
/// a caller has to word differently. One is a store that never answered, where residue is *possible*;
/// the other is a store that answered and deleted nothing, where residue is *certain* and the user
/// has to go and remove it with the platform's own tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretSweep {
    /// Every secret stored for the account was deleted.
    Swept,
    /// No store answered, so nothing was deleted.
    ///
    /// Not proof that nothing is stored: a password saved on a desktop session is still in the
    /// keyring when the same account is removed from a TTY with no bus. Whatever a store holds for
    /// this account has outlived the record naming it.
    Unanswered,
    /// A store answered and deleted nothing, so what it holds is certainly still there.
    ///
    /// What another program's credential-store item produces when it carries this launcher's exact
    /// attribute set: the store cannot tell the two apart, so it refuses to delete either. Nothing
    /// here forces it, because the only call that would unlocks every matching item, which can raise
    /// a prompt per item, and deletes the other program's item along with ours.
    LeftBehind,
}

/// A side-effect-free decision about what removing one profile must take with it.
///
/// Its fields are private so a caller can return only a plan this core produced. Removal validates
/// the decision again before touching anything; if account sharing changed while a confirmation was
/// open, the stale plan is refused instead of deleting more or less than the user approved.
#[derive(Debug, PartialEq, Eq)]
pub struct ProfileRemovalPlan {
    profile: Uuid,
    account_removed: Option<Uuid>,
}

impl ProfileRemovalPlan {
    /// The profile this plan removes.
    #[must_use]
    pub const fn profile(&self) -> Uuid {
        self.profile
    }

    /// The account removed with the profile when no other profile uses it.
    #[must_use]
    pub const fn account_removed(&self) -> Option<Uuid> {
        self.account_removed
    }
}

/// What deleting a profile took with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProfileRemoval {
    /// The account that went too, when the profile removed was the last one using it. `None` means
    /// another profile still signs in as that account, so it was left alone.
    pub account_removed: Option<Uuid>,
    /// What became of that account's secrets. `None` when no sweep ran at all, which is exactly when
    /// [`account_removed`](Self::account_removed) is `None`: the account stays, and so does what it
    /// has stored.
    pub secret_sweep: Option<SecretSweep>,
}

/// The persisted defaults a shell may offer without duplicating them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Defaults {
    /// Launcher-wide defaults.
    pub settings: Settings,
    /// Per-profile launch defaults.
    pub launch: LaunchSettings,
}

/// What importing another launcher's password did.
///
/// [`Nothing`](Self::Nothing) and [`Unsupported`](Self::Unsupported) both store nothing, and they
/// are still different answers: the first says the other launcher has no password for this account,
/// which is a fact about the user's setup, and the second says this build has no way to look, which
/// is a fact about the target and leaves the question open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportOutcome {
    /// A password was read from the source and stored under this launcher's key.
    Imported,
    /// The source was read and holds nothing for the account.
    Nothing,
    /// The source cannot be read on this target, so nothing was looked at.
    Unsupported,
}

/// What a sweep that failed this way left behind, and `None` if the failure blocks the deletion.
///
/// The question is not whether the call succeeded but whether an account may be deleted on top of
/// it, because the store is keyed by the account's id: a secret that outlives the record naming it
/// is unreachable and permanent. So a failure a user can act on blocks, and nothing is removed,
/// which is what makes the command retryable once they have unlocked the store or granted the
/// permission.
///
/// Neither of the two answers that do not block is a clean sweep, and neither is reported as one.
/// [`SecretSweep::Unanswered`] is the conditions where no store answered at all: non-blocking because
/// the alternative is that a user with no keyring can never delete a profile.
/// [`SecretSweep::LeftBehind`] is a store that answered and could not act, which is worse and still
/// must not block, because no retry ever resolves it: the deletion would be refused for as long as
/// the other program's item exists, and the account could never be removed from inside the launcher
/// at all. It is reported rather than assumed away, so the user is sent to the tool that can remove
/// what is left.
///
/// The enum belongs to another crate and is `#[non_exhaustive]`, so an unrecognized condition blocks.
/// That default is what covers the sealed-file store's two conditions, and it is right for both: a
/// passphrase that did not open the file and a file that will not open at all each leave every secret
/// in it exactly where it was, and each is answered by fixing the file and running the command again.
fn sweep_outcome(err: &SecretsError) -> Option<SecretSweep> {
    match err {
        SecretsError::NoBackend | SecretsError::NoCollection | SecretsError::NotStoring => {
            Some(SecretSweep::Unanswered)
        }
        SecretsError::Ambiguous => Some(SecretSweep::LeftBehind),
        _ => None,
    }
}

/// The launcher core: every subsystem, constructed once and injected.
///
/// The subsystem fields are held so the dependency graph is wired and type-checked from the start;
/// the login-to-play flows that read them arrive in a later change, so the fields are dormant today.
#[allow(dead_code)]
pub struct Core {
    /// The network transport handed to the protocol layer. The composition root assembles the one
    /// concrete transport; tests inject a scripted double through [`Core::with_transport`].
    transport: Arc<dyn Transport>,
    fetcher: Fetcher,
    /// The patch/repair seam over `apogee-patcher`. Held as a trait object so a test can inject a fake.
    patch: Arc<dyn PatchBackend>,
    runtime: Runtime,
    /// The launch seam over the runner. Held as a trait object so a test can inject a fake.
    launch: Arc<dyn LaunchBackend>,
    /// The companion seam over `apogee-addons`. A trait object so a test can inject a fake.
    addons: Arc<dyn AddonBackend>,
    /// Where a Steam service account's authentication ticket comes from. A trait object because no
    /// build here can mint one yet: what is wired refuses, and says so.
    steam: Arc<dyn SteamBackend>,
    secrets: Secrets,
    /// The sealed-file handle retained even when another backend is active, so its explicit
    /// lifecycle and the active backend share one bounded key cache when it is selected.
    sealed_file: Arc<EncryptedFile>,
    otp: Otp,
    store: Store,
    /// The launcher's machine fingerprint, sent on OAuth/frontier requests.
    computer_id: ComputerId,
    /// The wall-clock source the session-cache window is measured against.
    clock: Clock,
    /// Where Wine prefixes live, so the flow can resolve a profile's prefix directory.
    prefixes_dir: PathBuf,
    desktop_dir: Option<PathBuf>,
    desktop_config_dir: Option<PathBuf>,
    program_opener: Option<Vec<String>>,
    backups_dir: PathBuf,
    patch_store: PathBuf,
    frontier: crate::frontier::FrontierAssets,
    /// Where the sealed-file secret store's file goes, whether or not that is the backend in use.
    secrets_path: PathBuf,
}

impl Core {
    /// Construct and wire every subsystem from `config`.
    ///
    /// # Errors
    /// Returns [`CoreError::Init`] if the network client cannot be built, or the wrapped subsystem
    /// error if a subsystem fails to construct.
    pub fn new(config: CoreConfig) -> Result<Self, CoreError> {
        Self::with_passphrase(config, Arc::new(Unprompted))
    }

    /// As [`Core::new`], with the source the sealed-file secret store asks when it has to unlock.
    ///
    /// What a front end that can prompt constructs. [`Core::new`] is the same call with a source
    /// that has nothing to give, which is the honest answer for one that cannot.
    ///
    /// # Errors
    /// As [`Core::new`].
    pub fn with_passphrase(
        config: CoreConfig,
        passphrase: Arc<dyn Passphrase>,
    ) -> Result<Self, CoreError> {
        Self::with_transport_and_passphrase(config, http_transport()?, passphrase)
    }

    /// Construct and wire every subsystem from `config`, using the injected `transport` in place of
    /// the concrete network client. The composition-root seam that lets a headless test drive the
    /// flows against a scripted transport.
    ///
    /// Nothing here can ask for a passphrase, so an install whose settings select the sealed-file
    /// store gets one that reports itself unusable and refuses. That is the honest answer for a
    /// caller that has not wired a prompt; [`Core::with_passphrase`] is the one that has.
    ///
    /// # Errors
    /// Returns the wrapped subsystem error if a subsystem fails to construct.
    pub fn with_transport(
        config: CoreConfig,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, CoreError> {
        Self::with_transport_and_passphrase(config, transport, Arc::new(Unprompted))
    }

    /// Construct and wire every subsystem from `config`, selecting the secret store the stored
    /// settings name and handing the sealed-file backend `passphrase` to ask when it has to unlock.
    ///
    /// The selection lives here rather than in a front end because it is wiring, and the prompt is
    /// injected rather than built here because prompting is presentation. A front end supplies the
    /// one thing only it can.
    ///
    /// The choice is read once. Changing it takes effect on the next launch, and it moves nothing:
    /// whatever the previous backend holds stays there until it is deleted on purpose.
    ///
    /// # Errors
    /// Returns the wrapped subsystem error if a subsystem fails to construct.
    pub fn with_transport_and_passphrase(
        config: CoreConfig,
        transport: Arc<dyn Transport>,
        passphrase: Arc<dyn Passphrase>,
    ) -> Result<Self, CoreError> {
        // A corrupt settings file reads as the default here, the same as every other preference read
        // at construction: the corruption surfaces when the shell reads settings, and defaulting to
        // the platform store is the answer that neither prompts nor invents a file.
        let chosen = Store::new(config.store_dir.clone())
            .load_settings()
            .map(|s| s.secret_backend)
            .unwrap_or_default();
        let sealed_file = Arc::new(EncryptedFile::open(config.secrets_path(), passphrase));
        let secrets = match chosen {
            SecretBackend::Platform => Secrets::new(),
            SecretBackend::EncryptedFile => Secrets::with_backend(sealed_file.clone()),
            SecretBackend::Nothing => Secrets::with_backend(Arc::new(Null::new())),
        };
        Self::with_secrets_and_file(config, transport, secrets, sealed_file)
    }

    /// Construct and wire every subsystem from `config`, using the injected `transport` and the
    /// caller's `secrets` in place of the platform credential store.
    ///
    /// The seam a test drives so it never touches whatever keyring is really on the machine, and the
    /// one a caller uses to run against a store the user picked instead of the default.
    ///
    /// # Errors
    /// Returns the wrapped subsystem error if a subsystem fails to construct.
    pub fn with_secrets(
        config: CoreConfig,
        transport: Arc<dyn Transport>,
        secrets: Secrets,
    ) -> Result<Self, CoreError> {
        let sealed_file = Arc::new(EncryptedFile::open(
            config.secrets_path(),
            Arc::new(Unprompted),
        ));
        Self::with_secrets_and_file(config, transport, secrets, sealed_file)
    }

    fn with_secrets_and_file(
        config: CoreConfig,
        transport: Arc<dyn Transport>,
        secrets: Secrets,
        sealed_file: Arc<EncryptedFile>,
    ) -> Result<Self, CoreError> {
        // Derived before `config` is consumed, and held so a front end can name the sealed store's
        // file without resolving the base directories a second time.
        let secrets_path = config.secrets_path();
        // `config` is consumed here, so move its owned paths into each subsystem rather than clone.
        let CoreConfig {
            store_dir,
            runners_dir,
            prefixes_dir,
            patch_store,
            backups_dir,
            addons_dir,
            frontier_dir,
            desktop_dir,
            desktop_config_dir,
            program_opener,
        } = config;
        let store = Store::new(store_dir);
        // The keep-patches preference is read once here (a corrupt settings file defaults it off; the
        // corruption surfaces when the shell reads settings). Changing it takes effect next launch.
        let keep_patches = store
            .load_settings()
            .map(|s| s.keep_patches)
            .unwrap_or(false);

        let fetcher = Fetcher::builder().build()?;
        let frontier = crate::frontier::FrontierAssets::new(fetcher.clone(), frontier_dir);
        let runtime = Runtime::new(
            fetcher.clone(),
            RuntimePaths {
                runners: runners_dir,
                prefixes: prefixes_dir.clone(),
            },
        );
        let launch: Arc<dyn LaunchBackend> = Arc::new(RuntimeLauncher::new(runtime.clone()));
        // A patch operation's game root is known only once a profile is chosen, so it travels with
        // each request rather than the construction config.
        let patcher = Patcher::new(
            fetcher.clone(),
            PatcherConfig {
                patch_store: patch_store.clone(),
                keep_patches,
                ignore_space: false,
                ..PatcherConfig::new(patch::game_probe())
            },
        );
        // The signed index catalog for repair rides the same download engine as everything else, so
        // its fetch sits under the engine's redirect floor and stall bounds rather than a second,
        // differently-configured client's.
        let patch: Arc<dyn PatchBackend> = Arc::new(PatcherBackend::new(
            patcher,
            fetcher.clone(),
            patch_store.clone(),
        ));
        let addons = Addons::new(
            runtime.clone(),
            fetcher.clone(),
            AddonPaths::new(addons_dir),
        );
        let otp = Otp::new(secrets.shared());
        let computer_id = host::computer_id(&store);

        Ok(Self {
            transport,
            fetcher,
            patch,
            runtime,
            launch,
            addons: Arc::new(AddonsBackend::new(addons)) as Arc<dyn AddonBackend>,
            steam: Arc::new(NoSteam) as Arc<dyn SteamBackend>,
            secrets,
            sealed_file,
            otp,
            store,
            computer_id,
            clock: host::system_clock(),
            prefixes_dir,
            desktop_dir,
            desktop_config_dir,
            program_opener,
            backups_dir,
            patch_store,
            frontier,
            secrets_path,
        })
    }

    /// Every stored profile.
    ///
    /// # Errors
    /// Returns a [`CoreError::Store`] if the profile directory cannot be read or a profile file is
    /// corrupt.
    pub fn profiles(&self) -> Result<Vec<Profile>, CoreError> {
        Ok(self.store.list_profiles()?)
    }

    /// The launcher-wide settings, defaulting when none is stored yet.
    ///
    /// # Errors
    /// Returns a [`CoreError::Store`] if the settings file is present but corrupt.
    pub fn settings(&self) -> Result<Settings, CoreError> {
        Ok(self.store.load_settings()?)
    }

    /// The defaults for launcher-wide and per-profile launch settings.
    #[must_use]
    pub fn defaults(&self) -> Defaults {
        Defaults {
            settings: Settings::default(),
            launch: LaunchSettings::default(),
        }
    }

    /// Resolve an opaque display-row id against links admitted during this core instance.
    ///
    /// # Errors
    /// [`CoreError::FrontierLink`] when the id was not issued by a successful display query.
    pub fn resolve_frontier_link(&self, id: &str) -> Result<url::Url, CoreError> {
        self.frontier
            .resolve_link(id)
            .ok_or_else(|| CoreError::FrontierLink { id: id.to_owned() })
    }

    /// Read the selected profile's persisted readiness and choose its next credential-free action.
    ///
    /// # Errors
    /// Returns [`CoreError::NoProfile`] for an unknown profile or [`CoreError::Store`] when its
    /// persisted state cannot be read.
    pub async fn next_action(&self, profile: Uuid) -> Result<crate::NextAction, CoreError> {
        let store = self.store.clone();
        let clock = Arc::clone(&self.clock);
        let (status, install_ready, cache_valid, game_running, runner_refusal) =
            blocking_read("next-action", move || {
                let profile = stored_profile(&store, profile)?;
                let runner_refusal = crate::launch::managed_runner(&profile)
                    .err()
                    .map(|refusal| crate::StableCode::code(&refusal));
                let status = store.load_status(profile.id).map_err(CoreError::from)?;
                let cached = store.load_uid_cache(profile.account).ok().flatten();
                let max_expansion = cached.as_ref().map_or(0, |entry| entry.max_expansion);
                let report = sqex_proto::VersionReport::from_install(
                    &sqex_proto::InstallPaths::new(&profile.game_path),
                    max_expansion,
                )
                .ok();
                let cache_valid = report.as_ref().is_some_and(|report| {
                    cached
                        .as_ref()
                        .is_some_and(|entry| entry.is_valid(clock(), report.game_version()))
                });
                let game_running = match apogee_runtime::game_running(&profile.game_path) {
                    Ok(running) => running,
                    Err(error) => {
                        tracing::warn!(%error, "could not inspect the running game while reading status");
                        false
                    }
                };
                Ok((
                    status,
                    report.is_some(),
                    cache_valid,
                    game_running,
                    runner_refusal,
                ))
            })
            .await?;
        let resumable =
            if let Some(pending) = status.as_ref().and_then(|status| status.pending.as_ref()) {
                crate::status::has_staged_patch(&self.patch_store, pending).await
            } else {
                false
            };
        Ok(crate::status::derive_next_action(
            status.as_ref(),
            install_ready,
            cache_valid,
            resumable,
            game_running,
            runner_refusal,
        ))
    }

    /// The catalog's recommended runner, as the selection a profile stores.
    ///
    /// What a new profile starts with, and what a profile whose runner cannot launch is offered. `None`
    /// is a catalog that publishes no runner rows at all.
    ///
    /// # Errors
    /// Whatever fetching and verifying the signed catalog fails with.
    pub async fn recommended_runner(&self) -> Result<Option<crate::RunnerSelection>, CoreError> {
        let catalog = self.runtime_catalog().await?;
        Ok(catalog
            .recommended_runner()
            .map(|runner| crate::RunnerSelection::Managed {
                name: runner.name.clone(),
                version: runner.version.clone(),
            }))
    }

    /// Scan an XIVLauncher data directory without changing either launcher's files.
    pub fn scan_xivlauncher(
        &self,
        source: impl AsRef<std::path::Path>,
    ) -> Result<crate::ImportScan, CoreError> {
        Ok(crate::xiv_import::scan(source)?)
    }

    /// Apply a reviewed import plan after proving its source files have not changed.
    pub fn apply_xivlauncher(
        &self,
        plan: &crate::ImportPlan,
    ) -> Result<crate::ImportApplyReport, CoreError> {
        Ok(crate::xiv_import::apply(&self.store, plan)?)
    }

    /// Common XIVLauncher data directories in stable preference order.
    #[must_use]
    pub fn xivlauncher_candidate_roots(&self) -> Vec<PathBuf> {
        crate::xiv_import::candidate_roots()
    }

    async fn runtime_catalog(&self) -> Result<apogee_runtime::Catalog, CoreError> {
        let (manifest, signature) = crate::launch::runtime_backend::catalog_urls()?;
        Ok(self
            .runtime
            .fetch_catalog(
                &manifest,
                &signature,
                &tokio_util::sync::CancellationToken::new(),
            )
            .await?)
    }

    /// Read the authenticated runner catalog and local installation state.
    pub async fn runner_catalog(&self) -> Result<Vec<apogee_runtime::CatalogViewEntry>, CoreError> {
        let catalog = self.runtime_catalog().await?;
        let runtime = self.runtime.clone();
        blocking_read("runner-catalog", move || {
            runtime
                .runner_catalog_view(&catalog)
                .map_err(CoreError::from)
                .map_err(Box::new)
        })
        .await
    }

    /// Read the authenticated DXVK catalog and the selected prefix's recorded installation state.
    pub async fn dxvk_catalog(
        &self,
        profile: Uuid,
    ) -> Result<Vec<apogee_runtime::CatalogViewEntry>, CoreError> {
        let store = self.store.clone();
        let prefixes_dir = self.prefixes_dir.clone();
        let prefix = blocking_read("DXVK profile", move || {
            let profile = stored_profile(&store, profile)?;
            Ok(prefixes_dir.join(crate::flow::prefix_name(&profile)))
        })
        .await?;
        let catalog = self.runtime_catalog().await?;
        let runtime = self.runtime.clone();
        blocking_read("DXVK catalog", move || {
            runtime
                .dxvk_catalog_view(&catalog, Some(&prefix))
                .map_err(CoreError::from)
                .map_err(Box::new)
        })
        .await
    }

    /// Resolve the selected profile's runner, synchronization, graphics, prefix, and injection
    /// choices without installing or changing anything.
    pub async fn resolved_setup(
        &self,
        profile: Uuid,
    ) -> Result<Vec<crate::ResolvedSetup>, CoreError> {
        use crate::{Provenance, ResolvedSetup, SetupValue};
        let store = self.store.clone();
        let prefixes_dir = self.prefixes_dir.clone();
        let (profile, metadata) = blocking_read("resolved-setup profile", move || {
            let profile = stored_profile(&store, profile)?;
            let prefix = prefixes_dir.join(crate::flow::prefix_name(&profile));
            let metadata =
                apogee_runtime::PrefixMetadata::load(&prefix.join(apogee_runtime::PREFIX_JSON))
                    .map_err(CoreError::from)?;
            Ok((profile, metadata))
        })
        .await?;
        // A profile with no runner it can launch has no setup to resolve: the refusal names why.
        let (name, version) = crate::launch::managed_runner(&profile)?;
        let (name, version) = (name.to_owned(), version.to_owned());
        let catalog = self.runtime_catalog().await?;
        blocking_read("resolved-setup host", move || {
            let runner = catalog
                .runner(&name, &version)
                .ok_or_else(|| CoreError::Launch {
                    detail: format!("runner {name} {version} is not in the authenticated catalog"),
                })?;
            let host = apogee_runtime::HostCaps::detect().for_runner(runner);
            let (runner_name, runner_version, runner_source) =
                (name, Some(version), Provenance::Catalog);
            let environment = apogee_runtime::compute_environment(
                &apogee_runtime::EnvConfig {
                    sync: profile.launch.sync,
                    gpu: profile.launch.gpu.clone(),
                    ..Default::default()
                },
                &host,
            );
            let (dxvk_version, nvapi) = metadata
                .as_ref()
                .and_then(|metadata| metadata.dxvk.as_ref())
                .map_or((None, false), |dxvk| {
                    (Some(dxvk.version.clone()), dxvk.nvapi)
                });
            Ok(vec![
                ResolvedSetup {
                    value: SetupValue::Runner {
                        name: runner_name,
                        version: runner_version,
                    },
                    source: runner_source,
                },
                ResolvedSetup {
                    value: SetupValue::Sync(environment.sync),
                    source: Provenance::Host,
                },
                ResolvedSetup {
                    value: SetupValue::Gpu {
                        selection: profile.launch.gpu.clone(),
                        identity: None,
                    },
                    source: Provenance::Profile,
                },
                ResolvedSetup {
                    value: SetupValue::Dxvk {
                        version: dxvk_version,
                        nvapi,
                    },
                    source: if metadata.is_some() {
                        Provenance::Prefix
                    } else {
                        Provenance::Default
                    },
                },
                ResolvedSetup {
                    value: SetupValue::Dalamud {
                        enabled: profile.launch.dalamud,
                    },
                    source: Provenance::Profile,
                },
            ]
            .into_iter()
            .chain(
                crate::ProgramName::ALL
                    .into_iter()
                    .filter(|program| program.needs_consent())
                    .map(|program| ResolvedSetup {
                        value: SetupValue::Program {
                            program,
                            enabled: program.is_on(&profile.launch),
                        },
                        source: Provenance::Profile,
                    }),
            )
            .collect())
        })
        .await
    }

    /// Compose the fixed public diagnostic report, optionally including one profile's resolved
    /// runner and prefix state.
    pub fn system_report(&self, profile: Option<Uuid>) -> Result<String, CoreError> {
        let input = self.system_report_input(profile)?;
        Ok(crate::support::system_report(&input, home_dir().as_deref()))
    }

    /// Assemble and atomically publish a redacted support archive.
    pub fn create_support_bundle(
        &self,
        destination: impl AsRef<std::path::Path>,
        profile: Option<Uuid>,
        facts: Vec<(String, String)>,
    ) -> Result<(), CoreError> {
        let profiles = self.profiles()?;
        let settings = self.settings()?;
        let system = self.system_report_input(profile)?;
        let caller_facts = crate::ValidatedCallerFacts::new(facts);
        let home = home_dir();
        let input = crate::support::SupportBundleInput {
            profiles: &profiles,
            settings: &settings,
            system: &system,
            logs: &[],
            caller_facts: &caller_facts,
            home: home.as_deref(),
        };
        let archive = crate::support::assemble_support_archive(&input)?;
        crate::support::write_support_bundle(destination, &archive)?;
        Ok(())
    }

    /// Load the persisted first-run checkpoint and fill core-owned discovery readings that have not
    /// been recorded yet.
    pub async fn first_run(&self) -> Result<crate::FirstRunCheckpoint, CoreError> {
        read_first_run_checkpoint(
            self.store.clone(),
            self.runtime.clone(),
            self.secrets.shared(),
            self.sealed_file.clone(),
            CancellationToken::new(),
        )
        .await
    }

    fn system_report_input(
        &self,
        profile: Option<Uuid>,
    ) -> Result<crate::SystemReportInput, CoreError> {
        system_report_input(&self.store, &self.prefixes_dir, profile)
    }

    /// Persist the launcher-wide settings.
    ///
    /// # Errors
    /// Returns [`CoreError::Config`] for an unusable listener allowlist, or a [`CoreError::Store`]
    /// if the settings file cannot be written.
    pub fn save_settings(&self, settings: &Settings) -> Result<(), CoreError> {
        validate_listener_settings(&settings.otp_listener)?;
        let mut normalized = settings.clone();
        normalized.frontier_poll_seconds = normalized.frontier_poll_seconds.max(1);
        Ok(self.store.save_settings(&normalized)?)
    }

    /// Persist `profile`, keyed by its id.
    ///
    /// # Errors
    /// Returns [`CoreError::NoAccount`] if the profile points at no stored account, or a
    /// [`CoreError::Store`] if the profile cannot be written.
    ///
    /// Refused with [`CoreError::ConsentRequired`], writing nothing, when the write would newly let
    /// code run beside the game: a companion program switched on, or a companion row of the user's own
    /// that is new, changed, or switched back on. Those go through [`Core::save_profile_with_consent`].
    /// Anything else, including switching any of them off, needs no consent.
    pub fn save_profile(&self, profile: &Profile) -> Result<(), CoreError> {
        let stored = match self.store.load_profile(profile.id) {
            Ok(stored) => stored,
            // A new profile is checked against one that runs nothing beside the game.
            Err(StoreError::NotFound { .. }) => Profile {
                launch: crate::LaunchSettings::default(),
                external: Vec::new(),
                ..profile.clone()
            },
            Err(other) => return Err(other.into()),
        };
        if let Some(what) = crate::program::consent_needed(&stored, profile) {
            return Err(CoreError::ConsentRequired {
                profile: profile.id,
                what,
            });
        }
        self.write_profile(profile)
    }

    /// Persist `profile` with the user's consent to whatever it newly runs beside the game.
    ///
    /// # Errors
    /// As [`Core::save_profile`], less the consent refusal.
    pub fn save_profile_with_consent(
        &self,
        profile: &Profile,
        // Taken by value and never read. Holding one is the whole of what it proves, and consuming it
        // stops a caller keeping one around to authorize a second write with.
        _consent: crate::ProgramConsent,
    ) -> Result<(), CoreError> {
        self.write_profile(profile)
    }

    /// Write `profile`, and take off the desktop any application it switched off that no profile has
    /// on any more, whichever way the switch was flipped.
    fn write_profile(&self, profile: &Profile) -> Result<(), CoreError> {
        let before = self.store.load_profile(profile.id).ok();
        self.store.save_profile(profile).map_err(|e| match e {
            StoreError::NotFound { .. } => CoreError::NoAccount(profile.account),
            other => other.into(),
        })?;
        let Some(before) = before else {
            return Ok(());
        };
        let switched_off: Vec<_> = crate::program::DesktopApp::all()
            .filter(|(program, _)| program.is_on(&before.launch) && !program.is_on(&profile.launch))
            .collect();
        if switched_off.is_empty() {
            return Ok(());
        }
        let profiles = self.store.list_profiles()?;
        for (program, app) in switched_off {
            if !profiles.iter().any(|other| program.is_on(&other.launch)) {
                self.remove_from_desktop(&app, &profiles);
            }
        }
        Ok(())
    }

    /// Switch `program` on for `profile`, with the user's consent. This only records the switch;
    /// [`crate::Command::InstallProgram`] is what installs it, and a launch or prefix repair does too.
    ///
    /// # Errors
    /// [`CoreError::NoProfile`] if there is no such profile, or the store's own failure.
    pub fn enable_program(
        &self,
        profile: Uuid,
        program: crate::ProgramName,
        consent: crate::ProgramConsent,
    ) -> Result<Profile, CoreError> {
        let mut record = stored_profile(&self.store, profile)?;
        program.set(&mut record.launch, true);
        self.save_profile_with_consent(&record, consent)?;
        Ok(record)
    }

    /// Switch `program` off for `profile`. No file in the prefix is deleted: it is no longer
    /// installed, gated, fetched or started, and its files, settings and logs stay where they are, so
    /// switching it back on is free.
    ///
    /// For an application, what it added to the desktop goes with it once no profile has it on: its
    /// menu entry and icon, and its window rule. The overlay rule goes too once no application is on
    /// in any profile.
    ///
    /// # Errors
    /// [`CoreError::NoProfile`] if there is no such profile, or the store's own failure.
    pub fn disable_program(
        &self,
        profile: Uuid,
        program: crate::ProgramName,
    ) -> Result<Profile, CoreError> {
        let mut record = stored_profile(&self.store, profile)?;
        program.set(&mut record.launch, false);
        self.write_profile(&record)?;
        Ok(record)
    }

    /// Take `app`'s entry, icon and window rule off the desktop, with `profiles` as they now stand.
    /// Best effort: a desktop that cannot be told keeps a stale entry, and nothing else is at stake.
    fn remove_from_desktop(&self, app: &crate::program::DesktopApp, profiles: &[Profile]) {
        if let Some(home) = &self.desktop_dir
            && let Err(error) = crate::launch::desktop::remove_app(home, app)
        {
            tracing::warn!(%error, program = app.name, "the desktop entry was not removed");
        }
        let last = !profiles
            .iter()
            .any(|other| !crate::program::DesktopApp::on(&other.launch).is_empty());
        if let Some(config) = &self.desktop_config_dir {
            match crate::launch::kwin::remove(config, app, last) {
                Ok(true) => crate::launch::kwin::reload(),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(%error, program = app.name, "the window rule was not removed");
                }
            }
        }
    }

    /// Set when `program` starts on `profile`: with every launch, or only when the user opens it into
    /// a running game. Grants nothing new, so it takes no consent: what runs is still only what the
    /// program's own switch allows.
    ///
    /// # Errors
    /// [`CoreError::NoProfile`] if there is no such profile, [`CoreError::ProgramNotOpenable`] for a
    /// program whose start is not a choice, or the store's own failure.
    pub fn set_program_start(
        &self,
        profile: Uuid,
        program: crate::ProgramName,
        start: crate::ProgramStart,
    ) -> Result<Profile, CoreError> {
        let mut record = stored_profile(&self.store, profile)?;
        if !program.set_start(&mut record.launch, start) {
            return Err(CoreError::ProgramNotOpenable {
                program: program.key().to_owned(),
            });
        }
        self.write_profile(&record)?;
        Ok(record)
    }

    /// Each program's switch on `profile`, with what the signed catalog says about it.
    ///
    /// Reads the hosted catalog and falls back to the last one that verified, as a launch does. A row
    /// is `None` when neither is usable or the catalog carries none for that program, which is not an
    /// error: the switch is still the profile's to report.
    ///
    /// # Errors
    /// [`CoreError::NoProfile`] if there is no such profile, or the store's own failure.
    pub async fn program_settings(
        &self,
        profile: Uuid,
    ) -> Result<Vec<crate::ProgramSetting>, CoreError> {
        let store = self.store.clone();
        let record = blocking_read("program profile", move || {
            stored_profile(&store, profile).map_err(Box::new)
        })
        .await?;
        // The catalog's own narration (an unreachable host, a fallback to the cached copy) has no
        // stream to go to here; it is logged by the layer, and a missing row is the report.
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let rows = self
            .addons
            .program_rows(&CancellationToken::new(), &tx)
            .await
            .unwrap_or_default();
        Ok(crate::ProgramName::ALL
            .into_iter()
            .map(|program| crate::ProgramSetting {
                program,
                enabled: program.is_on(&record.launch),
                start: program.start(&record.launch),
                row: rows.iter().find(|row| row.program == program).cloned(),
            })
            .collect())
    }

    /// Delete the profile with `id`.
    ///
    /// # Errors
    /// Returns [`CoreError::NoProfile`] if no such profile exists, or a [`CoreError::Store`] on an IO
    /// failure.
    pub fn delete_profile(&self, id: Uuid) -> Result<(), CoreError> {
        self.store.delete_profile(id).map_err(|e| match e {
            StoreError::NotFound { .. } => CoreError::NoProfile(id),
            other => other.into(),
        })
    }

    /// The profile with `id`, loaded by key.
    ///
    /// # Errors
    /// Returns [`CoreError::NoProfile`] if no such profile exists, or a [`CoreError::Store`] if its
    /// file is corrupt.
    pub fn profile(&self, id: Uuid) -> Result<Profile, CoreError> {
        stored_profile(&self.store, id)
    }

    /// The selected profile's persisted game directory.
    ///
    /// A presentation layer uses this instead of reconstructing or accepting the path when it needs
    /// to show the location in the platform file manager.
    ///
    /// # Errors
    /// As [`Core::profile`].
    pub fn game_directory(&self, id: Uuid) -> Result<PathBuf, CoreError> {
        Ok(self.profile(id)?.game_path)
    }

    /// The directory containing the selected profile's configuration backups.
    ///
    /// # Errors
    /// As [`Core::profile`].
    pub fn backup_directory(&self, id: Uuid) -> Result<PathBuf, CoreError> {
        let profile = self.profile(id)?;
        Ok(crate::backup::profile_dir(&self.backups_dir, &profile))
    }

    /// The repair recycler beneath the selected profile's game directory.
    ///
    /// Repair quarantines unrecognized files here rather than deleting them. Keeping this path in
    /// core prevents a presentation layer from duplicating that on-disk contract.
    ///
    /// # Errors
    /// As [`Core::profile`].
    pub fn repair_recycler_directory(&self, id: Uuid) -> Result<PathBuf, CoreError> {
        Ok(self.profile(id)?.game_path.join("apogee_repair_recycler"))
    }

    /// Every stored account.
    ///
    /// # Errors
    /// Returns a [`CoreError::Store`] if the account directory cannot be read or an account file is
    /// corrupt.
    pub fn accounts(&self) -> Result<Vec<Account>, CoreError> {
        Ok(self.store.list_accounts()?)
    }

    /// The account with `id`.
    ///
    /// # Errors
    /// Returns a [`CoreError::Store`] if no such account exists or its file is corrupt.
    pub fn account(&self, id: Uuid) -> Result<Account, CoreError> {
        Ok(self.store.load_account(id)?)
    }

    /// Persist `account`, keyed by its id.
    ///
    /// # Errors
    /// Returns a [`CoreError::Store`] if the account cannot be written.
    pub fn save_account(&self, account: &Account) -> Result<(), CoreError> {
        Ok(self.store.save_account(account)?)
    }

    /// Delete the account with `id`.
    ///
    /// Deletes the record only. Prefer [`Core::forget_account`], which also clears what the account
    /// left elsewhere.
    ///
    /// # Errors
    /// Returns [`CoreError::NoAccount`] if no such account exists, or a [`CoreError::Store`] on an
    /// IO failure.
    pub fn delete_account(&self, id: Uuid) -> Result<(), CoreError> {
        self.store.delete_account(id).map_err(|e| match e {
            StoreError::NotFound { .. } => CoreError::NoAccount(id),
            other => other.into(),
        })
    }

    /// Plan whether removing `id` would also remove its account and stored secrets.
    ///
    /// The account is shared: two profiles can point at one login, and removing one of them must
    /// leave the other able to sign in. Only the last one out takes the account, its stored secrets,
    /// and its cached session with it.
    ///
    /// The rule lives here rather than in a caller so that every front end deletes the same way. A
    /// shell that reimplemented it would eventually reimplement it differently.
    ///
    /// This changes nothing. [`ProfileRemoval::secret_sweep`] is always `None` in a plan because no
    /// store has been touched yet; [`ProfileRemoval::account_removed`] names the account and its
    /// secrets when this is the last profile using it.
    ///
    /// # Errors
    /// Returns [`CoreError::NoProfile`] if no such profile exists, or a [`CoreError::Store`] when
    /// the profile set cannot be read.
    pub fn plan_removal(&self, id: Uuid) -> Result<ProfileRemovalPlan, CoreError> {
        let account = self.profile(id)?.account;
        // Decided before anything is removed, and excluding the profile on its way out: this is the
        // last user of the account if no *other* profile signs in as it.
        let last_user = !self
            .profiles()?
            .iter()
            .any(|p| p.id != id && p.account == account);

        Ok(if last_user {
            ProfileRemovalPlan {
                profile: id,
                account_removed: Some(account),
            }
        } else {
            ProfileRemovalPlan {
                profile: id,
                account_removed: None,
            }
        })
    }

    /// Consume a result of [`Core::plan_removal`] and delete exactly what it approved.
    ///
    /// The plan is checked again before the first write. A caller that held a confirmation open
    /// while another profile changed account ownership gets [`CoreError::RemovalPlanChanged`] and
    /// must show a fresh preview.
    ///
    /// # Errors
    /// Returns [`CoreError::NoProfile`] if no such profile exists, [`CoreError::Secrets`] if the
    /// account's secrets could not be swept, or a [`CoreError::Store`] on an IO failure.
    pub fn remove_profile(&self, plan: ProfileRemovalPlan) -> Result<ProfileRemoval, CoreError> {
        // This lock is shared by every process using the store. It stays held through the secret
        // sweep because ownership must not change between the re-check and the destructive writes.
        let graph = self.store.lock_profile_graph()?;
        if self.plan_removal(plan.profile)? != plan {
            return Err(CoreError::RemovalPlanChanged {
                profile: plan.profile,
            });
        }
        let Some(account) = plan.account_removed else {
            graph.delete_profile(plan.profile).map_err(|e| match e {
                StoreError::NotFound { .. } => CoreError::NoProfile(plan.profile),
                other => other.into(),
            })?;
            return Ok(ProfileRemoval {
                account_removed: None,
                secret_sweep: None,
            });
        };

        let secret_sweep = Some(self.forget_secrets(account)?);
        graph.delete_profile(plan.profile).map_err(|e| match e {
            StoreError::NotFound { .. } => CoreError::NoProfile(plan.profile),
            other => other.into(),
        })?;
        self.store.clear_uid_cache(account)?;
        graph.delete_account(account).map_err(|e| match e {
            StoreError::NotFound { .. } => CoreError::NoAccount(account),
            other => other.into(),
        })?;
        Ok(ProfileRemoval {
            account_removed: Some(account),
            secret_sweep,
        })
    }

    /// Delete the account with `id`, every secret stored for it, and its cached session.
    ///
    /// Answers what became of the secrets; see [`Core::forget_secrets`].
    ///
    /// The order is the point. Secrets go first, because they are the only part that cannot be found
    /// again once the record naming them is gone: the store is keyed by the account's id, so an
    /// account deleted while its password survived would leave that password unreachable and
    /// permanent. A sweep that fails therefore stops the deletion, and nothing has been removed yet,
    /// so the caller can retry once the store is reachable.
    ///
    /// # Errors
    /// Returns [`CoreError::Secrets`] if a sweep failed in a way that could have left a secret,
    /// [`CoreError::NoAccount`] if there is no such account, or a [`CoreError::Store`] on an IO
    /// failure.
    pub fn forget_account(&self, id: Uuid) -> Result<SecretSweep, CoreError> {
        let sweep = self.forget_secrets(id)?;
        self.store.clear_uid_cache(id)?;
        self.delete_account(id)?;
        Ok(sweep)
    }

    /// Delete every secret stored for `account`, leaving the account itself.
    ///
    /// What a user asks for when they want to stop the launcher remembering a password without
    /// giving up the login it belongs to.
    ///
    /// Answers a [`SecretSweep`] rather than succeeding quietly, because two conditions delete
    /// nothing and are still not errors: a machine with no keyring must be able to delete its
    /// accounts, and so must one whose credential store holds an item it cannot tell from this
    /// launcher's. Neither is a clean sweep, and a caller has to be able to say which happened.
    ///
    /// The one-time password stays on, and goes back to being typed. A sweep takes the secret a code
    /// was derived from, so an account left pointing at one would be gated on a code nothing can
    /// produce: told a code is needed and never asked for one.
    ///
    /// # Errors
    /// Returns [`CoreError::Secrets`] if the sweep failed in a way that could have left a secret
    /// behind, or a [`CoreError::Store`] if the account record could not be rewritten.
    pub fn forget_secrets(&self, account: Uuid) -> Result<SecretSweep, CoreError> {
        // Whatever the store answers, this process stops remembering which code the account last
        // submitted: the secret those digits came from is on its way out, and a record kept past it
        // would delay the first code a re-imported secret produces.
        self.otp.forget(account);
        // Ahead of the sweep, the mirror of the rule importing follows. An account asking for a code
        // it could still derive is a wasted prompt; an account deriving one from a secret that was
        // deleted cannot log in at all, so the flag moves first and the deletion follows it.
        self.ask_for_typed_codes(account)?;
        match self.secrets.store().forget_account(account) {
            Ok(()) => Ok(SecretSweep::Swept),
            Err(err) => match sweep_outcome(&err) {
                Some(sweep) => Ok(sweep),
                None => Err(err.into()),
            },
        }
    }

    /// Point `account` back at a typed code, if it was set to derive one.
    ///
    /// An account that was never there, or was already asking, is left alone: this runs on the way
    /// out of an account being deleted as well as on a plain sweep.
    ///
    /// Only an account that *derives* its codes is moved. One that receives them from a companion is
    /// left where it is: a sweep takes its password and any stored secret, but it takes nothing the
    /// listener needs, so there is no code it can no longer produce. Moving it would silently start
    /// prompting for a typed code on the next login with nothing said about why.
    fn ask_for_typed_codes(&self, account: Uuid) -> Result<(), CoreError> {
        let mut record = match self.store.load_account(account) {
            Ok(record) => record,
            Err(StoreError::NotFound { .. }) => return Ok(()),
            Err(other) => return Err(other.into()),
        };
        if record.otp_delivery != OtpDelivery::Generate {
            return Ok(());
        }
        record.otp_delivery = OtpDelivery::Ask;
        self.store.save_account(&record)?;
        Ok(())
    }

    /// Where the sealed-file secret store keeps its file.
    ///
    /// Answered whatever backend is in use, because a front end offering to create one has to name
    /// the path before there is a store at it.
    #[must_use]
    pub fn secrets_path(&self) -> &Path {
        &self.secrets_path
    }

    /// What is currently at the sealed-file store path.
    ///
    /// Reads only the file header, never prompts, and is available whichever credential backend is
    /// active so a front end can present the file's lifecycle before it is selected.
    #[must_use]
    pub fn secrets_file_state(&self) -> FileState {
        self.sealed_file.inspect()
    }

    /// Whether this core still holds the sealed store's derived key inside its idle window.
    #[must_use]
    pub fn secrets_file_is_open(&self) -> bool {
        self.sealed_file.is_open()
    }

    /// Unlock the sealed store explicitly, without reading a stored secret or changing the file.
    ///
    /// A prompting front end calls this before a write. The following mutation then reuses the
    /// bounded key cache instead of prompting while it holds the store's cross-process write lock.
    ///
    /// # Errors
    /// Returns the sealed store's typed failure when it is absent, damaged, unreadable, or the
    /// passphrase source did not open it.
    pub fn unlock_secrets_file(&self) -> Result<(), CoreError> {
        Ok(self.sealed_file.unlock()?)
    }

    /// Create an empty sealed store under this build's current derivation cost.
    ///
    /// The explicit consent is minted by the front end only after confirmation. Existing bytes are
    /// never replaced by this operation.
    ///
    /// # Errors
    /// Returns the sealed store's typed failure, including an existing path or an empty passphrase.
    pub fn create_secrets_file(
        &self,
        consent: Consent,
        passphrase: &Secret,
    ) -> Result<(), CoreError> {
        Ok(self
            .sealed_file
            .create(consent, passphrase, KdfCost::CURRENT)?)
    }

    /// Re-seal the existing store under `new` after proving `current` opens it.
    ///
    /// # Errors
    /// Returns the sealed store's typed failure.
    pub fn change_secrets_file_passphrase(
        &self,
        current: &Secret,
        new: &Secret,
    ) -> Result<(), CoreError> {
        Ok(self.sealed_file.change_passphrase(current, new)?)
    }

    /// Remove the sealed store and every secret it holds.
    ///
    /// Answers whether a file existed. The explicit consent is minted only after the destructive
    /// confirmation has been accepted.
    ///
    /// # Errors
    /// Returns the sealed store's typed filesystem or lock failure.
    pub fn remove_secrets_file(&self, consent: Consent) -> Result<bool, CoreError> {
        Ok(self.sealed_file.remove(consent)?)
    }

    /// Erase the sealed store's derived key from this process immediately.
    pub fn seal_secrets_file(&self) {
        self.sealed_file.seal();
    }

    /// What the credential store this launcher is using reports about itself.
    ///
    /// Codes, not prose: the caller writes the sentence. Never prompts.
    #[must_use]
    pub fn secrets_report(&self) -> BackendReport {
        self.secrets.store().probe()
    }

    /// Save `value` for `account`, replacing whatever was stored for that kind.
    ///
    /// Write-only by design: there is no matching read on this type. A stored secret is fetched
    /// where it is used, inside the login flow, so no front end ever holds one.
    ///
    /// # Errors
    /// Returns [`CoreError::Secrets`] with [`SecretsError::NotStoring`] if the account is set to
    /// keep nothing, [`CoreError::NoAccount`] if there is no such account, or the store's own
    /// failure.
    pub fn store_secret(
        &self,
        account: Uuid,
        kind: SecretKind,
        value: Secret,
    ) -> Result<(), CoreError> {
        if self.account_or_missing(account)?.never_store {
            return Err(SecretsError::NotStoring.into());
        }
        Ok(self.secrets.store().set(account, kind, value)?)
    }

    /// Delete one stored secret without exposing any read surface for it.
    ///
    /// Removing a TOTP secret first moves the account back to typed codes. The ordering is
    /// fail-safe: a store refusal may leave a now-unused secret behind, but can never leave an
    /// account configured to derive a code from material that no longer exists.
    ///
    /// # Errors
    /// Returns [`CoreError::NoAccount`] for an unknown account, or a typed store or secret failure.
    pub fn delete_secret(&self, account: Uuid, kind: SecretKind) -> Result<(), CoreError> {
        self.account_or_missing(account)?;
        if matches!(kind, SecretKind::TotpSecret) {
            self.otp.forget(account);
            self.ask_for_typed_codes(account)?;
        }
        Ok(self.secrets.store().delete(account, kind)?)
    }

    /// Enable or disable the account's keep-nothing policy.
    ///
    /// Enabling sweeps first and persists the policy only after the sweep reaches a classified
    /// outcome. The account is re-read after the sweep because deleting a TOTP secret may also have
    /// changed its delivery mode.
    ///
    /// # Errors
    /// Returns [`CoreError::NoAccount`] for an unknown account, or a typed store or secret failure.
    pub fn set_never_store(
        &self,
        account: Uuid,
        enabled: bool,
    ) -> Result<Option<SecretSweep>, CoreError> {
        self.account_or_missing(account)?;
        let secret_sweep = if enabled {
            Some(self.forget_secrets(account)?)
        } else {
            None
        };
        let mut record = self.account_or_missing(account)?;
        record.never_store = enabled;
        self.save_account(&record)?;
        Ok(secret_sweep)
    }

    /// The account with `id`, reporting a miss as [`CoreError::NoAccount`] rather than as a store
    /// failure. [`Core::account`] predates the distinction and keeps its own contract.
    fn account_or_missing(&self, id: Uuid) -> Result<Account, CoreError> {
        self.store.load_account(id).map_err(|e| match e {
            StoreError::NotFound { .. } => CoreError::NoAccount(id),
            other => other.into(),
        })
    }

    /// Copy the password another launcher saved for `key` into this one's store for `account`.
    ///
    /// Answers what happened, which is three things and not two: a source with no reader on this
    /// target held nothing to copy, but so did a source that was read and was empty, and only the
    /// second of those is news about the user's other launcher. Reads `source` and writes ours; the
    /// other launcher's entry is left exactly as it was, because it is not this program's to remove
    /// and a user may still be running it.
    ///
    /// The refusal is decided before the source is touched. Reading one is not free of consequence:
    /// it connects to the platform credential store, which can raise the unlock prompt, or it opens
    /// the other launcher's plaintext file, and either way it materialises a password in this
    /// process. Doing that and then refusing to keep it is work and exposure spent on an account
    /// whose whole setting is that nothing is kept, and the refusal is a local record lookup.
    ///
    /// # Errors
    /// As [`Core::store_secret`], plus the source's own failure to read.
    pub fn import_password(
        &self,
        account: Uuid,
        source: &dyn ImportSource,
        key: &ForeignKey,
    ) -> Result<ImportOutcome, CoreError> {
        if self.account_or_missing(account)?.never_store {
            return Err(SecretsError::NotStoring.into());
        }
        match source.password(key)? {
            Import::Password(password) => {
                self.store_secret(account, SecretKind::Password, password)?;
                Ok(ImportOutcome::Imported)
            }
            Import::Nothing => Ok(ImportOutcome::Nothing),
            Import::Unsupported => Ok(ImportOutcome::Unsupported),
            // `Import` belongs to another crate and is `#[non_exhaustive]`. Nothing was stored on
            // any arm but the first, so a variant added later reads as nothing found, which is the
            // answer that claims the least.
            _ => Ok(ImportOutcome::Nothing),
        }
    }

    /// Save `offered` as the secret `account`'s one-time passwords are derived from, and switch the
    /// account over to deriving them.
    ///
    /// Answers with every parameter of the offered secret the login server will not accept a code
    /// from. An empty answer is the ordinary case; a non-empty one is stored exactly as it was given
    /// rather than rewritten, so a user with a genuinely unusual secret gets an explanation instead
    /// of silently wrong codes.
    ///
    /// Write-only like every other secret here: there is no matching read, and the code is derived
    /// inside the login flow.
    ///
    /// Importing also turns the one-time password on for the account and points it at the stored
    /// secret. Nothing else toggles either, so a secret imported without them would be one the login
    /// gate never consults. The flags move only after the write succeeds: set over a failed store
    /// they would gate every login on a code nothing can derive.
    ///
    /// An account that was receiving codes from a companion is moved onto the stored secret, which is
    /// the deliberate rule that a generator beats a listener when both are configured. It is
    /// surprising enough to say out loud: importing a secret closes the port that account would
    /// otherwise have opened.
    ///
    /// # Errors
    /// Returns [`CoreError::NoAccount`] if there is no such account, [`CoreError::Secrets`] with
    /// [`SecretsError::NotStoring`] if the account keeps nothing, [`CoreError::Otp`] if the text is
    /// not a usable secret, or the store's own failure.
    pub fn import_totp_secret(
        &self,
        account: Uuid,
        offered: &str,
    ) -> Result<Vec<Deviation>, CoreError> {
        // Refused before anything is parsed, matching `import_password`: an account whose whole
        // setting is that nothing is kept should not have a shared secret decoded into this process
        // on its behalf.
        if self.account_or_missing(account)?.never_store {
            return Err(SecretsError::NotStoring.into());
        }
        let params = TotpParams::parse(offered)?;
        let deviations = params.deviations();
        self.store_secret(account, SecretKind::TotpSecret, params.into_secret())?;
        let mut record = self.account_or_missing(account)?;
        record.use_otp = true;
        record.otp_delivery = OtpDelivery::Generate;
        self.store.save_account(&record)?;
        Ok(deviations)
    }

    /// Point `account` at a code a companion pushes to this machine's listener.
    ///
    /// Takes the acknowledgment as a value rather than a flag, so the ability to say "the user asked
    /// for this" belongs to the layer that can actually ask. Enabling this is the decision to open a
    /// port on the user's network while a login waits, which is the one thing here that is visible to
    /// anyone else on it.
    ///
    /// A `never_store` account is **not** refused, unlike importing a secret. Nothing is stored here
    /// at all: an account that keeps nothing and takes its codes from a phone is arguably the best
    /// configuration on a shared machine, since the second factor never touches the disk. The
    /// symmetry with importing invites the opposite reflex, so it is stated.
    ///
    /// Turns the one-time password on as well, mirroring an import: the whole code path in a login is
    /// gated on that flag, so a delivery mode set without it would be one nothing consults.
    ///
    /// # Errors
    /// [`CoreError::NoAccount`] if there is no such account, or the store's own failure.
    pub fn use_pushed_codes(
        &self,
        account: Uuid,
        // Taken by value and never read. Holding one is the whole of what it proves, and consuming it
        // stops a caller keeping one around to authorize a second decision with.
        _consent: ListenerConsent,
    ) -> Result<(), CoreError> {
        let mut record = self.account_or_missing(account)?;
        record.use_otp = true;
        record.otp_delivery = OtpDelivery::Listen;
        self.store.save_account(&record)?;
        Ok(())
    }

    /// Point `account` back at a typed code, if a companion was pushing them.
    ///
    /// The way off the listener without deleting anything. An account that was deriving its codes is
    /// left alone: it is not on the listener, and moving it would take away a working generator.
    ///
    /// # Errors
    /// [`CoreError::NoAccount`] if there is no such account, or the store's own failure.
    pub fn ask_for_pushed_codes_no_longer(&self, account: Uuid) -> Result<(), CoreError> {
        let mut record = self.account_or_missing(account)?;
        if record.otp_delivery != OtpDelivery::Listen {
            return Ok(());
        }
        record.otp_delivery = OtpDelivery::Ask;
        self.store.save_account(&record)?;
        Ok(())
    }

    /// Tune where the listener binds, who may reach it, and how long a login waits for a push.
    ///
    /// Cannot turn anything on, because there is no switch here to turn: an account moves onto the
    /// listener through [`Core::use_pushed_codes`], which is the call that takes the acknowledgment.
    /// Keeping the two apart is what stops tuning being a way around the acknowledgment.
    ///
    /// # Errors
    /// Returns [`CoreError::Config`] for an unusable allowlist, or the store's own failure.
    pub fn set_listener_settings(&self, listener: ListenerSettings) -> Result<(), CoreError> {
        validate_listener_settings(&listener)?;
        // Propagated rather than defaulted. A settings file that cannot be read is not an empty one:
        // defaulting here would write a fresh record over it, and the field that would silently move
        // is where secrets are kept, which sends the next run looking in a store the user's password
        // is not in. Refusing to tune the listener is the cheap half of that trade.
        let mut settings = self.store.load_settings()?;
        settings.otp_listener = listener;
        self.store.save_settings(&settings)?;
        Ok(())
    }

    /// Back up the game config in `profile`'s prefix, then prune to the retention setting.
    ///
    /// Returns the report and the trees that were not covered. A prefix run under more than one
    /// runner can hold more than one config tree; the one the game wrote to last is the one backed
    /// up, and the rest are named rather than silently ignored.
    ///
    /// # Errors
    /// [`CoreError::Store`] if the profile or settings cannot be read, and [`CoreError::Addons`] for
    /// anything the backup itself refuses, including a prefix the game has never written into.
    pub fn backup_config(
        &self,
        profile: Uuid,
        note: Option<String>,
    ) -> Result<(BackupReport, Vec<PathBuf>), CoreError> {
        let record = self.store.load_profile(profile)?;
        let kept = self
            .store
            .load_settings()
            .map(|s| s.backups_kept)
            .unwrap_or(5);
        crate::backup::create(
            &self.prefixes_dir,
            &self.backups_dir,
            &record,
            kept,
            (self.clock)(),
            note,
            // Nothing here to stop it with. This is a command a caller makes and waits for, unlike the
            // capture on the launch path, which is one step of something a user can abandon. A token a
            // caller could fire belongs on this method, and it is owed the day a shell offers a way to
            // press cancel.
            &CancellationToken::new(),
        )
    }

    /// This profile's backups, newest first.
    ///
    /// # Errors
    /// [`CoreError::Addons`] if the backup directory cannot be read.
    pub fn backups(&self, profile: Uuid) -> Result<Vec<ArchiveRecord>, CoreError> {
        let record = self.store.load_profile(profile)?;
        let dir = crate::backup::profile_dir(&self.backups_dir, &record);
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        Ok(apogee_addons::backup::archives(&dir).map_err(AddonError::Backup)?)
    }

    /// Restore `archive` into the game config tree of `profile`'s prefix.
    ///
    ///
    /// The tree that was there is renamed aside rather than deleted, so this is undone with one
    /// rename; the report says where it went.
    ///
    /// # Errors
    /// [`CoreError::Store`] if the profile cannot be read, and [`CoreError::Addons`] for anything the
    /// restore refuses, including a platform that cannot carry one out. Refused rather than absent, so
    /// a shell can offer the command everywhere and report why it did not happen.
    pub fn restore_config(
        &self,
        profile: Uuid,
        archive: &Path,
    ) -> Result<RestoreReport, CoreError> {
        let profile_record = self.store.load_profile(profile)?;
        let prefix = self
            .prefixes_dir
            .join(crate::flow::prefix_name(&profile_record));
        let target = apogee_addons::backup::game_config_trees(&prefix)
            .map_err(AddonError::Backup)?
            .into_live();
        // Derived from the archive's own record rather than stated here: a map this layer wrote would
        // be a guess at which roots the archive holds, and a guess that misses one restores less than
        // the archive has while returning like it restored everything.
        let plan = RestorePlan::into_dir(archive, target).map_err(AddonError::Backup)?;
        // Uncancellable for the same reason as the capture above.
        Ok(
            apogee_addons::backup::restore(&plan, &CancellationToken::new())
                .map_err(AddonError::Backup)?,
        )
    }

    /// Prune `profile`'s backups to `keep`, deleting only archives this launcher wrote.
    ///
    /// # Errors
    /// [`CoreError::Addons`] if the directory cannot be read or an archive cannot be removed.
    pub fn prune_backups(
        &self,
        profile: Uuid,
        keep: NonZeroUsize,
    ) -> Result<PruneReport, CoreError> {
        let record = self.store.load_profile(profile)?;
        let dir = crate::backup::profile_dir(&self.backups_dir, &record);
        Ok(apogee_addons::backup::prune(&dir, Retain::keep(keep)).map_err(AddonError::Backup)?)
    }

    /// Run `cmd`, yielding the events it produces.
    ///
    /// `execute` drives the async login-to-play flows; synchronous store CRUD is the direct methods
    /// above (`profiles`, `save_profile`, `settings`, ...), not a command.
    ///
    /// The flow runs on a spawned task, so an ambient Tokio runtime must exist. Use
    /// [`Core::execute_cancellable`] to thread a cancellation token (a shell wires Ctrl-C to it).
    pub fn execute(&self, cmd: Command) -> impl Stream<Item = Event> + Unpin {
        self.execute_cancellable(cmd, CancellationToken::new())
    }

    /// Like [`Core::execute`], but honoring `cancel`: cancelling supervises the game down (a targeted
    /// kill) and ends the stream.
    pub fn execute_cancellable(
        &self,
        cmd: Command,
        cancel: CancellationToken,
    ) -> impl Stream<Item = Event> + Unpin {
        let (tx, rx) = mpsc::unbounded_channel();
        let ctx = self.flow_context();
        tokio::spawn(async move { flow::drive(ctx, cmd, tx, cancel).await });
        UnboundedReceiverStream::new(rx)
    }

    /// A snapshot of the injected seams the flow reads, cheap to clone onto the spawned task.
    fn flow_context(&self) -> FlowContext {
        FlowContext {
            transport: self.transport.clone(),
            patch: self.patch.clone(),
            runtime: self.runtime.clone(),
            launch: self.launch.clone(),
            addons: self.addons.clone(),
            steam: self.steam.clone(),
            otp: self.otp.clone(),
            secrets: self.secrets.shared(),
            sealed_file: self.sealed_file.clone(),
            store: self.store.clone(),
            clock: self.clock.clone(),
            game_tick: host::game_tick,
            driver_version: crate::launch::driver_cache::nvidia_driver_version,
            computer_id: self.computer_id,
            prefixes_dir: self.prefixes_dir.clone(),
            desktop_dir: self.desktop_dir.clone(),
            desktop_config_dir: self.desktop_config_dir.clone(),
            program_opener: self.program_opener.clone(),
            backups_dir: self.backups_dir.clone(),
            frontier: self.frontier.clone(),
        }
    }
}

pub(crate) fn system_report_input(
    store: &Store,
    prefixes_dir: &Path,
    profile: Option<Uuid>,
) -> Result<crate::SystemReportInput, CoreError> {
    let selected = profile.map(|id| stored_profile(store, id)).transpose()?;
    Ok(system_report_input_from_profile(selected, prefixes_dir))
}

fn system_report_input_from_profile(
    selected: Option<Profile>,
    prefixes_dir: &Path,
) -> crate::SystemReportInput {
    let runner = selected.as_ref().map(|profile| match &profile.runner {
        crate::RunnerSelection::Managed { name, version } => format!("{name} {version}"),
        crate::RunnerSelection::Unchosen => "unchosen".to_owned(),
        crate::RunnerSelection::Unsupported { runner } => format!("unsupported {runner}"),
    });
    let prefix_state = selected
        .as_ref()
        .map(|profile| prefixes_dir.join(crate::flow::prefix_name(profile)))
        .map(|path| {
            if path.join(apogee_runtime::PREFIX_JSON).is_file() {
                "present"
            } else {
                "absent"
            }
            .to_owned()
        });
    let companions = selected.as_ref().map(configured_companions);
    crate::SystemReportInput {
        application_version: env!("CARGO_PKG_VERSION").to_owned(),
        target: option_env!("TARGET").unwrap_or("unknown").to_owned(),
        operating_system: Some(std::env::consts::OS.to_owned()),
        kernel: None,
        architecture: Some(std::env::consts::ARCH.to_owned()),
        gpu: None,
        driver: None,
        runner,
        prefix_state,
        companions,
    }
}

/// The companion programs `profile` switches on, and the count of companion rows of the user's own
/// on it, as one report value. Rows are counted rather than named: a row's program path is the
/// user's own filesystem.
fn configured_companions(profile: &Profile) -> String {
    let mut parts: Vec<String> = crate::ProgramName::ALL
        .into_iter()
        .filter(|program| program.needs_consent() && program.is_on(&profile.launch))
        .map(|program| program.key().to_owned())
        .collect();
    match profile.external.len() {
        0 => {}
        1 => parts.push("1 user row".to_owned()),
        rows => parts.push(format!("{rows} user rows")),
    }
    if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join("; ")
    }
}

pub(crate) async fn read_first_run_checkpoint(
    store: Store,
    runtime: Runtime,
    secrets: Arc<dyn apogee_secrets::SecretStore + Send + Sync>,
    sealed_file: Arc<EncryptedFile>,
    cancel: CancellationToken,
) -> Result<crate::FirstRunCheckpoint, CoreError> {
    let read_store = store.clone();
    let mut checkpoint = blocking_read("first-run load", move || {
        read_store
            .load_first_run()
            .map_err(CoreError::from)
            .map_err(Box::new)
    })
    .await?;
    if matches!(
        crate::first_incomplete(&checkpoint),
        crate::FirstRunPosition::WaitingForImportDiscovery
    ) {
        checkpoint = blocking_read("first-run discovery", move || {
            let candidates = crate::xiv_import::candidate_roots()
                .into_iter()
                .filter(|path| crate::xiv_import::scan(path).is_ok())
                .map(|path| crate::FirstRunImportCandidate {
                    source: if path.to_string_lossy().contains(".var/app/") {
                        crate::FirstRunImportSource::Flatpak
                    } else if path.file_name().and_then(|name| name.to_str()) == Some(".xlcore") {
                        crate::FirstRunImportSource::Core
                    } else {
                        crate::FirstRunImportSource::Native
                    },
                    path,
                })
                .collect();
            crate::first_run::transition(
                &checkpoint,
                crate::first_run::FirstRunTransition::RecordImportDiscovery(candidates),
            )
            .map_err(CoreError::from)
            .map_err(Box::new)
        })
        .await?;
    }
    if checkpoint.runners.is_empty()
        && matches!(
            crate::first_incomplete(&checkpoint),
            crate::FirstRunPosition::Step(crate::FirstRunStep::RunnerAndPrefix)
                | crate::FirstRunPosition::Step(crate::FirstRunStep::Ready)
        )
    {
        let (manifest, signature) = crate::launch::runtime_backend::catalog_urls()?;
        let catalog = runtime
            .fetch_catalog(&manifest, &signature, &cancel)
            .await?;
        let catalog_runtime = runtime.clone();
        let rows = blocking_read("first-run runner catalog", move || {
            catalog_runtime
                .runner_catalog_view(&catalog)
                .map_err(CoreError::from)
                .map_err(Box::new)
        })
        .await?;
        checkpoint.runners = rows
            .into_iter()
            .map(|row| crate::RunnerReading {
                selection: crate::FirstRunRunnerSelection::Managed {
                    name: row.name,
                    version: row.version.clone(),
                },
                version: Some(row.version),
                recommended: row.recommended,
                available: row.available,
            })
            .collect();
    }
    if checkpoint.credential_backends.is_empty()
        && matches!(
            crate::first_incomplete(&checkpoint),
            crate::FirstRunPosition::Step(crate::FirstRunStep::CredentialBackend)
                | crate::FirstRunPosition::Step(crate::FirstRunStep::RunnerAndPrefix)
                | crate::FirstRunPosition::Step(crate::FirstRunStep::Ready)
        )
    {
        checkpoint.credential_backends =
            blocking_read("first-run credential backends", move || {
                Ok(first_run_credential_backends(
                    &secrets.probe(),
                    &sealed_file,
                ))
            })
            .await?;
    }
    crate::first_run::refresh_position(&mut checkpoint);
    blocking_read("first-run save", move || {
        store
            .save_first_run(&checkpoint)
            .map_err(CoreError::from)
            .map_err(Box::new)?;
        Ok(checkpoint)
    })
    .await
}

fn first_run_credential_backends(
    active: &BackendReport,
    sealed_file: &EncryptedFile,
) -> Vec<crate::CredentialBackendReading> {
    use apogee_secrets::{Backend, FileState};

    let mut readings = Vec::new();
    let backend = match active.backend {
        Backend::SecretService => Some(crate::CredentialBackend::SecretService),
        Backend::WindowsCredentialManager => {
            Some(crate::CredentialBackend::WindowsCredentialManager)
        }
        Backend::EncryptedFile => Some(crate::CredentialBackend::EncryptedFile),
        _ => None,
    };
    if let Some(backend) = backend {
        let state = if active.is_usable() {
            crate::CredentialBackendState::Ready
        } else {
            crate::CredentialBackendState::Unavailable {
                code: crate::StableCode::code(&active.state).to_owned(),
            }
        };
        readings.push(crate::CredentialBackendReading { backend, state });
    }
    if !readings
        .iter()
        .any(|reading| reading.backend == crate::CredentialBackend::EncryptedFile)
    {
        let state = match sealed_file.inspect() {
            FileState::Absent | FileState::Sealed { .. } if !sealed_file.is_open() => {
                crate::CredentialBackendState::NeedsPassphrase
            }
            FileState::Sealed { .. } => crate::CredentialBackendState::Ready,
            FileState::Unreadable => crate::CredentialBackendState::Unavailable {
                code: "secrets-file-unreadable".to_owned(),
            },
            FileState::Foreign => crate::CredentialBackendState::Unavailable {
                code: "secrets-file-foreign".to_owned(),
            },
            _ => crate::CredentialBackendState::Unavailable {
                code: "secrets-file-unknown".to_owned(),
            },
        };
        readings.push(crate::CredentialBackendReading {
            backend: crate::CredentialBackend::EncryptedFile,
            state,
        });
    }
    readings
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::{Core, CoreConfig, ProfileRemoval, SecretSweep};
    use crate::error::CoreError;
    use crate::model::{Account, AccountKind, Profile};

    fn core() -> (TempDir, Core) {
        let dir = TempDir::new().unwrap();
        let core = Core::new(CoreConfig::with_base(dir.path())).unwrap();
        (dir, core)
    }

    /// Turning a companion on through the plain write is refused and writes nothing; the consented
    /// write lands, and switching it off again needs nothing. A new profile that arrives with one on
    /// is refused the same way, so creating a profile is not a way around the question.
    #[test]
    fn a_companion_switched_on_without_consent_is_refused_and_nothing_is_written() {
        let (_dir, core) = core();
        let account = Account::new("me", AccountKind::Standard);
        core.save_account(&account).unwrap();
        let mut profile = Profile::new(
            "Main",
            account.id,
            "/games/ffxiv".into(),
            crate::RunnerSelection::Unchosen,
        );
        let mut arriving_on = profile.clone();
        arriving_on.launch.act = true;
        assert!(matches!(
            core.save_profile(&arriving_on),
            Err(CoreError::ConsentRequired { ref what, .. }) if what == "act"
        ));
        assert!(matches!(
            core.profile(profile.id),
            Err(CoreError::NoProfile(_))
        ));

        core.save_profile(&profile).unwrap();
        profile.launch.xivalexander = true;
        assert!(matches!(
            core.save_profile(&profile),
            Err(CoreError::ConsentRequired { ref what, .. }) if what == "xivalexander"
        ));
        assert!(!core.profile(profile.id).unwrap().launch.xivalexander);

        let on = core
            .enable_program(
                profile.id,
                crate::ProgramName::Xivalexander,
                crate::ProgramConsent::granted(),
            )
            .unwrap();
        assert!(on.launch.xivalexander);
        // A shell round-tripping the stored profile unchanged is not refused.
        core.save_profile(&on).unwrap();
        let off = core
            .disable_program(profile.id, crate::ProgramName::Xivalexander)
            .unwrap();
        assert!(!off.launch.xivalexander);
    }

    /// Switching an application off takes its menu entry, icon and window rules off the desktop, but
    /// only once no profile has it on; the user's own rules are never touched.
    #[test]
    fn unticking_an_application_takes_it_off_the_desktop_once_no_profile_has_it() {
        let dir = TempDir::new().unwrap();
        let mut config = CoreConfig::with_base(dir.path());
        let data = dir.path().join("data");
        let conf = dir.path().join("conf");
        config.desktop_dir = Some(data.clone());
        config.desktop_config_dir = Some(conf.clone());
        let core = Core::new(config).unwrap();
        let account = Account::new("me", AccountKind::Standard);
        core.save_account(&account).unwrap();
        let profile = |name: &str| {
            let profile = Profile::new(
                name,
                account.id,
                "/games/ffxiv".into(),
                crate::RunnerSelection::Unchosen,
            );
            core.save_profile(&profile).unwrap();
            core.enable_program(
                profile.id,
                crate::ProgramName::Act,
                crate::ProgramConsent::granted(),
            )
            .unwrap();
            profile.id
        };
        let (main, alt) = (profile("Main"), profile("Alt"));

        let act = crate::ProgramName::Act.desktop_app().unwrap();
        let entry = data.join("applications/apogee-act.desktop");
        let icon = data.join("icons/hicolor/256x256/apps/apogee-act.png");
        for path in [&entry, &icon] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::write(
            conf.join("kwinrulesrc"),
            "[General]\ncount=1\nrules=mine\n\n[mine]\nk=v\n",
        )
        .unwrap();
        crate::launch::kwin::sync(&conf, "steam_app_apogee", &[act], &[]).unwrap();

        core.disable_program(main, crate::ProgramName::Act).unwrap();
        assert!(entry.exists(), "another profile still has ACT on");
        let rules = std::fs::read_to_string(conf.join("kwinrulesrc")).unwrap();
        assert!(rules.contains("[apogee-act]"));

        // The other way to flip the switch, as `profile edit` and the shell's profile update do.
        let mut last = core.profile(alt).unwrap();
        last.launch.act = false;
        core.save_profile(&last).unwrap();
        assert!(!entry.exists() && !icon.exists());
        let rules = std::fs::read_to_string(conf.join("kwinrulesrc")).unwrap();
        assert!(!rules.contains("apogee-"), "{rules}");
        assert!(rules.contains("count=1\nrules=mine\n") && rules.contains("[mine]\nk=v\n"));
    }

    /// The report names the companion programs a profile switches on and counts its own rows,
    /// never naming them: a row's program path is the user's own filesystem.
    #[test]
    fn the_report_names_switched_on_programs_and_counts_user_rows() {
        let prefixes = TempDir::new().unwrap();
        let mut profile = Profile::new(
            "Main",
            uuid::Uuid::nil(),
            "/games/ffxiv".into(),
            crate::RunnerSelection::Unchosen,
        );
        profile.launch.act = true;
        profile.external.push(
            apogee_addons::ExternalAddon::new(
                "/home/someone/private/tool.exe",
                Vec::new(),
                apogee_addons::RunIn::Host,
                apogee_addons::Trigger::OnClose,
            )
            .unwrap(),
        );
        let input = super::system_report_input_from_profile(Some(profile.clone()), prefixes.path());
        assert_eq!(input.companions.as_deref(), Some("act; 1 user row"));

        profile.launch.act = false;
        profile.external.clear();
        let input = super::system_report_input_from_profile(Some(profile), prefixes.path());
        assert_eq!(input.companions.as_deref(), Some("none"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn synchronous_read_segments_leave_the_async_caller_thread() {
        let caller = std::thread::current().id();
        let worker = super::blocking_read("test", move || Ok(std::thread::current().id()))
            .await
            .expect("blocking read");

        assert_ne!(worker, caller);
    }

    /// An account that keeps nothing must not have the other launcher's password read at all.
    ///
    /// Reading the source is not free: it connects to the platform store, which can raise the
    /// unlock prompt, or opens the other launcher's plaintext file, and either way the password
    /// exists in this process before the refusal arrives. The refusal is a local record lookup, so
    /// the safe order costs nothing.
    #[test]
    fn an_account_that_keeps_nothing_is_refused_before_its_password_is_read() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use apogee_secrets::{ForeignKey, Import, ImportSource, Secret, SecretsError};

        use crate::model::AccountKind;

        struct Counting(AtomicUsize);

        impl ImportSource for Counting {
            fn password(&self, _key: &ForeignKey) -> Result<Import, SecretsError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(Import::Password(Secret::new(b"hunter2".to_vec())))
            }
        }

        let (_dir, core) = core();
        let account = Account {
            never_store: true,
            ..Account::new("keeps nothing", AccountKind::Standard)
        };
        let id = account.id;
        core.save_account(&account).unwrap();

        let source = Counting(AtomicUsize::new(0));
        let err = core
            .import_password(id, &source, &ForeignKey::from_stored_name("someone"))
            .expect_err("an account that keeps nothing must refuse");

        assert!(matches!(err, CoreError::Secrets(SecretsError::NotStoring)));
        assert_eq!(
            source.0.load(Ordering::Relaxed),
            0,
            "the source was read for an account that keeps nothing"
        );
    }

    #[test]
    fn a_scripted_transport_can_be_injected() {
        use std::sync::Arc;

        use apogee_test_support::transport::FixtureTransport;

        let dir = TempDir::new().unwrap();
        let transport = Arc::new(FixtureTransport::new([]));
        let core = Core::with_transport(CoreConfig::with_base(dir.path()), transport);
        assert!(core.is_ok());
    }

    /// The stored preference decides which store is wired, and a run that cannot prompt still has to
    /// come up: a sealed-file store nobody can unlock reports itself unusable rather than failing
    /// construction, which is what keeps the profile and launch verbs working on a machine whose
    /// secrets are behind a passphrase nobody typed.
    ///
    /// Constructing does no I/O against the store, so a preference selecting a file that was never
    /// created reports having nothing to store into rather than being broken.
    #[test]
    fn the_stored_preference_picks_the_backend() {
        use std::sync::Arc;

        use apogee_secrets::{Backend, BackendState};
        use apogee_test_support::transport::FixtureTransport;

        use crate::model::{SecretBackend, Settings};

        let cases = [
            (SecretBackend::Platform, None),
            (
                SecretBackend::EncryptedFile,
                Some((Backend::EncryptedFile, BackendState::NoDefaultCollection)),
            ),
            (
                SecretBackend::Nothing,
                Some((Backend::Null, BackendState::NotStoring)),
            ),
        ];
        for (chosen, expected) in cases {
            let dir = TempDir::new().unwrap();
            let config = CoreConfig::with_base(dir.path());
            let core = Core::with_transport(config.clone(), Arc::new(FixtureTransport::new([])))
                .expect("construct");
            core.save_settings(&Settings {
                secret_backend: chosen,
                ..Settings::default()
            })
            .unwrap();

            let core = Core::with_transport(config, Arc::new(FixtureTransport::new([])))
                .expect("construct");
            if let Some((backend, state)) = expected {
                let report = core.secrets_report();
                assert_eq!(report.backend, backend, "{chosen:?}");
                assert_eq!(report.state, state, "{chosen:?}");
            }
            // The platform arm is deliberately not asserted on: what it reports is a fact about
            // whatever keyring the machine running the tests has, not about this selection.
        }
    }

    /// The path is on-disk contract. A change orphans every store already written under the old one,
    /// with no error at the point of the change.
    #[test]
    fn the_sealed_store_lives_beside_the_accounts_it_is_keyed_to() {
        let config = CoreConfig::with_base("/base");
        assert_eq!(
            config.secrets_path(),
            std::path::Path::new("/base/store/secrets.apsf")
        );
    }

    #[test]
    fn profile_owned_directories_are_resolved_from_persisted_state() {
        let dir = TempDir::new().unwrap();
        let config = CoreConfig::with_base(dir.path());
        let backups = config.backups_dir.clone();
        let core = Core::new(config).unwrap();
        let account = Account::new("person", AccountKind::Standard);
        let profile = Profile::new(
            "Main",
            account.id,
            dir.path().join("game-root"),
            crate::RunnerSelection::Unchosen,
        );
        core.save_account(&account).unwrap();
        core.save_profile(&profile).unwrap();

        assert_eq!(core.game_directory(profile.id).unwrap(), profile.game_path);
        assert_eq!(
            core.backup_directory(profile.id).unwrap(),
            backups.join(profile.id.to_string())
        );
        assert_eq!(
            core.repair_recycler_directory(profile.id).unwrap(),
            profile.game_path.join("apogee_repair_recycler")
        );
    }

    /// Deleting an account stops when a sweep might have left something *and* the user can do
    /// something about it. Both of the sealed store's own conditions qualify, because a file that
    /// would not open still holds every secret that was in it, an account deleted over one leaves
    /// them unreachable forever, and the file can be fixed and the command run again.
    ///
    /// The two answers that do not block are not the same answer, and the difference is the point of
    /// the enum: one store never spoke, the other spoke and deleted nothing.
    #[test]
    fn a_store_that_would_not_open_blocks_an_account_deletion() {
        use apogee_secrets::SecretsError;

        use super::sweep_outcome;

        assert_eq!(sweep_outcome(&SecretsError::WrongPassphrase), None);
        assert_eq!(
            sweep_outcome(&SecretsError::Corrupt {
                detail: "authentication tag"
            }),
            None
        );
        assert_eq!(sweep_outcome(&SecretsError::Locked), None);
        assert_eq!(
            sweep_outcome(&SecretsError::NoCollection),
            Some(SecretSweep::Unanswered)
        );
        assert_eq!(
            sweep_outcome(&SecretsError::Ambiguous),
            Some(SecretSweep::LeftBehind)
        );
    }

    #[test]
    fn deleting_a_missing_profile_surfaces_as_no_profile() {
        let (_dir, core) = core();
        let account = Account::new("me@example.invalid", AccountKind::Standard);
        let profile = Profile::new(
            "Main",
            account.id,
            "/games/ffxiv".into(),
            crate::RunnerSelection::Unchosen,
        );
        let id = profile.id;

        core.save_account(&account).unwrap();
        core.save_profile(&profile).unwrap();
        assert_eq!(core.profiles().unwrap(), vec![profile]);

        // The first delete removes it; the second finds nothing, and the store's typed miss is
        // mapped to the core's NoProfile carrying the id that was asked for.
        core.delete_profile(id).unwrap();
        match core.delete_profile(id).unwrap_err() {
            CoreError::NoProfile(missing) => assert_eq!(missing, id),
            other => panic!("expected NoProfile, got {other:?}"),
        }
    }

    /// The account lifecycle, driven against an in-memory store.
    ///
    /// Never against the platform one: these call the secret store for real, and the default backend
    /// is whatever keyring the machine running the tests has. A suite that wrote into a developer's
    /// login keyring, or raised its unlock dialog and waited on a human, would be a worse bug than
    /// anything it caught.
    mod lifecycle {
        use std::net::{IpAddr, Ipv6Addr};
        use std::sync::Arc;

        use apogee_secrets::{
            Call, FailAt, ForeignKey, ForeignSecretsFile, MemoryStore, Secret, SecretKind,
            SecretStore, Secrets, SecretsError,
        };
        use apogee_test_support::transport::FixtureTransport;
        use tempfile::TempDir;
        use uuid::Uuid;

        use apogee_otp::ListenerConsent;

        use super::*;
        use crate::ImportOutcome;
        use crate::model::{
            LaunchSettings, ListenerSettings, ListenerSources, OtpDelivery, Settings,
        };

        /// Build a core over `store`, keeping the handle so a test can read back what it recorded.
        ///
        /// The same `Arc` goes in and stays out here: the handle shares its backend, so a test does
        /// not have to wrap the double in a forwarding type to keep hold of it.
        fn core_with(store: Arc<MemoryStore>) -> (TempDir, Core) {
            let dir = TempDir::new().unwrap();
            let core = Core::with_secrets(
                CoreConfig::with_base(dir.path()),
                Arc::new(FixtureTransport::new([])),
                Secrets::with_backend(store),
            )
            .unwrap();
            (dir, core)
        }

        fn seeded(core: &Core, store: &MemoryStore) -> (Account, Profile) {
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            let profile = Profile::new(
                "Main",
                account.id,
                "/games/ffxiv".into(),
                crate::RunnerSelection::Unchosen,
            );
            core.save_account(&account).unwrap();
            core.save_profile(&profile).unwrap();
            for kind in SecretKind::ALL {
                store
                    .set(account.id, kind, Secret::new(b"stored".to_vec()))
                    .unwrap();
            }
            (account, profile)
        }

        fn remove_profile(core: &Core, profile: Uuid) -> Result<ProfileRemoval, CoreError> {
            let plan = core.plan_removal(profile)?;
            core.remove_profile(plan)
        }

        #[test]
        fn defaults_are_independent_of_saved_settings() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(store);
            let mut saved = Settings::default();
            saved.keep_patches = !saved.keep_patches;
            saved.close_after_launch = !saved.close_after_launch;
            core.save_settings(&saved).unwrap();

            let defaults = core.defaults();

            assert_eq!(defaults.settings, Settings::default());
            assert_eq!(defaults.launch, LaunchSettings::default());
            assert_ne!(defaults.settings, saved);
        }

        #[test]
        fn removal_plan_changes_nothing_and_matches_account_ownership() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let (account, first) = seeded(&core, &store);

            let last_plan = core.plan_removal(first.id).unwrap();
            assert_eq!(last_plan.profile(), first.id);
            assert_eq!(last_plan.account_removed(), Some(account.id));
            assert_eq!(core.profile(first.id).unwrap().id, first.id);
            assert_eq!(store.len(), SecretKind::ALL.len());

            let second = Profile::new(
                "Alt",
                account.id,
                "/games/ffxiv".into(),
                crate::RunnerSelection::Unchosen,
            );
            core.save_profile(&second).unwrap();
            let shared_plan = core.plan_removal(first.id).unwrap();
            assert_eq!(shared_plan.profile(), first.id);
            assert_eq!(shared_plan.account_removed(), None);
            assert_eq!(core.profiles().unwrap().len(), 2);
            assert_eq!(store.len(), SecretKind::ALL.len());
        }

        #[test]
        fn a_stale_removal_plan_changes_nothing() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let (account, first) = seeded(&core, &store);
            let plan = core.plan_removal(first.id).unwrap();

            let second = Profile::new(
                "Alt",
                account.id,
                "/games/ffxiv".into(),
                crate::RunnerSelection::Unchosen,
            );
            core.save_profile(&second).unwrap();
            let error = core.remove_profile(plan).unwrap_err();

            assert!(matches!(
                error,
                CoreError::RemovalPlanChanged { profile } if profile == first.id
            ));
            assert!(core.profile(first.id).is_ok());
            assert!(core.profile(second.id).is_ok());
            assert!(core.account(account.id).is_ok());
            assert_eq!(store.len(), SecretKind::ALL.len());
        }

        /// Where the cached session for `account` lands under a core built with
        /// [`CoreConfig::with_base`]. Written and read as a path rather than through the store,
        /// which is private: what is being asserted is that no file survives, and that is a fact
        /// about the directory.
        fn uid_cache_path(base: &std::path::Path, account: Uuid) -> std::path::PathBuf {
            base.join("store")
                .join("uid-cache")
                .join(format!("{account}.json"))
        }

        /// The last profile out takes the account with it, and everything the account left behind:
        /// both stored secrets and the cached session. The cache is the one that had no caller on
        /// this path, so an account could be deleted while its session token stayed on disk.
        #[test]
        fn the_last_profile_removed_takes_the_account_and_its_residue() {
            let store = Arc::new(MemoryStore::new());
            let (dir, core) = core_with(Arc::clone(&store));
            let (account, profile) = seeded(&core, &store);
            let cached = uid_cache_path(dir.path(), account.id);
            std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
            std::fs::write(&cached, "{}").unwrap();

            let removal = remove_profile(&core, profile.id).unwrap();

            assert_eq!(removal.account_removed, Some(account.id));
            assert!(store.is_empty(), "a secret survived the account");
            assert!(matches!(
                core.account(account.id),
                Err(CoreError::Store { .. } | CoreError::NoAccount(_))
            ));
            assert!(!cached.exists(), "the cached session survived the account");
        }

        /// An account shared by two profiles must survive the first of them. Sweeping its secrets
        /// here would log the other profile out of a login it still has.
        #[test]
        fn a_shared_account_survives_a_profile_that_used_it() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let (account, profile) = seeded(&core, &store);
            let second = Profile::new(
                "Alt",
                account.id,
                "/games/ffxiv".into(),
                crate::RunnerSelection::Unchosen,
            );
            core.save_profile(&second).unwrap();

            let removal = remove_profile(&core, profile.id).unwrap();

            assert_eq!(removal.account_removed, None);
            assert_eq!(store.len(), SecretKind::ALL.len());
            assert_eq!(core.account(account.id).unwrap().sqex_id, account.sqex_id);
        }

        /// A store that would not give a secret up blocks the deletion rather than orphaning it. The
        /// secrets are keyed by the account id, so an account removed while its password survived
        /// would leave that password with nothing left to name it.
        ///
        /// The profile has to survive too, and that is the half worth pinning: the account is
        /// reachable only through a profile, so a run that unlinked the profile and then failed the
        /// sweep would leave both the account and its secrets with nothing able to address them, and
        /// re-running the same command would report that there is no such profile.
        #[test]
        fn a_sweep_that_could_have_left_a_secret_stops_the_deletion() {
            let store =
                Arc::new(MemoryStore::new().failing(FailAt::Delete(Some(SecretKind::Password))));
            let (_dir, core) = core_with(Arc::clone(&store));
            let (account, profile) = seeded(&core, &store);

            let err = remove_profile(&core, profile.id).unwrap_err();

            assert!(matches!(err, CoreError::Secrets(_)), "{err:?}");
            assert_eq!(core.account(account.id).unwrap().sqex_id, account.sqex_id);
            assert_eq!(
                core.profile(profile.id).unwrap().id,
                profile.id,
                "the profile was unlinked before the sweep, so the removal cannot be retried"
            );
            // Both kinds were still attempted. Giving up on the first would leave the other behind.
            assert_eq!(
                store.calls(),
                vec![
                    Call::Set(account.id, SecretKind::Password),
                    Call::Set(account.id, SecretKind::TotpSecret),
                    Call::Delete(account.id, SecretKind::Password),
                    Call::Delete(account.id, SecretKind::TotpSecret),
                ]
            );
        }

        /// The retry the failure path exists to allow. Once the store starts cooperating, the same
        /// command completes: nothing about the first attempt left the profile in a state the second
        /// cannot act on.
        #[test]
        fn a_removal_that_failed_on_the_sweep_succeeds_when_it_is_retried() {
            let failing =
                Arc::new(MemoryStore::new().failing(FailAt::Delete(Some(SecretKind::Password))));
            let (dir, core) = core_with(Arc::clone(&failing));
            let (account, profile) = seeded(&core, &failing);
            remove_profile(&core, profile.id).unwrap_err();

            // The same store, now cooperating, reached through a second core over the same files.
            let working = Arc::new(MemoryStore::new());
            let core = Core::with_secrets(
                CoreConfig::with_base(dir.path()),
                Arc::new(FixtureTransport::new([])),
                Secrets::with_backend(Arc::clone(&working) as Arc<dyn SecretStore + Send + Sync>),
            )
            .unwrap();

            let removal = remove_profile(&core, profile.id).unwrap();

            assert_eq!(removal.account_removed, Some(account.id));
            assert_eq!(removal.secret_sweep, Some(SecretSweep::Swept));
        }

        /// A store that answered nothing is reported rather than assumed empty. Its deletes did not
        /// happen, so anything it holds for this account has outlived the record naming it, and a
        /// caller has to be able to say so instead of printing a clean removal.
        #[test]
        fn a_removal_over_an_unreachable_store_says_the_secrets_were_not_swept() {
            let store = Arc::new(
                MemoryStore::new().failing_with(FailAt::Everything, || SecretsError::NoBackend),
            );
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            let profile = Profile::new(
                "Main",
                account.id,
                "/games/ffxiv".into(),
                crate::RunnerSelection::Unchosen,
            );
            core.save_account(&account).unwrap();
            core.save_profile(&profile).unwrap();

            let removal = remove_profile(&core, profile.id).unwrap();

            assert_eq!(removal.account_removed, Some(account.id));
            assert_eq!(
                removal.secret_sweep,
                Some(SecretSweep::Unanswered),
                "an unreachable store was reported as a clean sweep"
            );
        }

        /// A store that answered and deleted nothing is the other dead end, and it used to be
        /// permanent: one foreign credential-store item carrying this launcher's exact attribute set
        /// makes every delete for that account ambiguous, no retry ever resolves it, and the account
        /// could not be removed from inside the launcher at all.
        ///
        /// It is separated from the unreachable store rather than folded in with it. There the
        /// residue is possible; here the store answered, so it is certain, and only one of the two
        /// sends the user off to the platform's own tool.
        #[test]
        fn a_removal_over_an_ambiguous_store_proceeds_and_reports_certain_residue() {
            let store = Arc::new(
                MemoryStore::new().failing_with(FailAt::Everything, || SecretsError::Ambiguous),
            );
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            let profile = Profile::new(
                "Main",
                account.id,
                "/games/ffxiv".into(),
                crate::RunnerSelection::Unchosen,
            );
            core.save_account(&account).unwrap();
            core.save_profile(&profile).unwrap();

            let removal = remove_profile(&core, profile.id).unwrap();

            assert_eq!(removal.account_removed, Some(account.id));
            assert_eq!(
                removal.secret_sweep,
                Some(SecretSweep::LeftBehind),
                "certain residue was reported as the possible kind"
            );
            // The whole point of unblocking it: the records are gone, so the user is not stuck with
            // an account they can see and cannot delete.
            assert!(core.profile(profile.id).is_err());
            assert!(core.account(account.id).is_err());
        }

        /// Which conditions block a deletion and which do not, asserted one variant at a time.
        ///
        /// Both directions matter and they fail differently. A condition wrongly treated as
        /// dangerous strands a user with no keyring, who can then never remove a profile; one
        /// wrongly treated as harmless deletes the account on top of a secret the store still holds.
        #[test]
        fn only_a_store_that_answered_blocks_a_deletion() {
            let cases: [(fn() -> SecretsError, bool); 8] = [
                (|| SecretsError::NoBackend, false),
                (|| SecretsError::NoCollection, false),
                (|| SecretsError::NotStoring, false),
                // Answered, and still not blocking: nothing a user does makes the store able to tell
                // our item from the other program's, so blocking would be forever.
                (|| SecretsError::Ambiguous, false),
                (|| SecretsError::Locked, true),
                (|| SecretsError::Denied, true),
                // The sealed-file store's two conditions, which reach here through the catch-all.
                (|| SecretsError::WrongPassphrase, true),
                (
                    || SecretsError::Corrupt {
                        detail: "file magic",
                    },
                    true,
                ),
            ];

            for (error, blocks) in cases {
                let store = Arc::new(MemoryStore::new().failing_with(FailAt::Everything, error));
                let (_dir, core) = core_with(Arc::clone(&store));
                let account = Account::new("me@example.invalid", AccountKind::Standard);
                let profile = Profile::new(
                    "Main",
                    account.id,
                    "/games/ffxiv".into(),
                    crate::RunnerSelection::Unchosen,
                );
                core.save_account(&account).unwrap();
                core.save_profile(&profile).unwrap();

                let removed = remove_profile(&core, profile.id);
                let condition = error();

                assert_eq!(
                    removed.is_err(),
                    blocks,
                    "{condition} blocked the deletion: {blocks}"
                );
                // A blocked deletion leaves the profile behind, which is what makes it retryable.
                assert_eq!(core.profile(profile.id).is_ok(), blocks, "{condition}");
            }
        }

        /// The switch is enforced where the policy lives, not by whatever store happens to be wired:
        /// one `Secrets` serves every account, so a per-account rule cannot be a backend swap.
        #[test]
        fn an_account_set_to_keep_nothing_refuses_a_write() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                never_store: true,
                ..Account::new("me@example.invalid", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();

            let err = core
                .store_secret(
                    account.id,
                    SecretKind::Password,
                    Secret::new(b"pw".to_vec()),
                )
                .unwrap_err();

            assert!(
                matches!(err, CoreError::Secrets(SecretsError::NotStoring)),
                "{err:?}"
            );
            assert!(store.is_empty(), "the refusal still reached the store");
        }

        #[test]
        fn deleting_a_password_leaves_the_totp_secret_and_delivery_mode() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                use_otp: true,
                otp_delivery: OtpDelivery::Generate,
                ..Account::new("me@example.invalid", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();
            store
                .set(
                    account.id,
                    SecretKind::Password,
                    Secret::new(b"pw".to_vec()),
                )
                .unwrap();
            store
                .set(
                    account.id,
                    SecretKind::TotpSecret,
                    Secret::new(b"totp".to_vec()),
                )
                .unwrap();

            core.delete_secret(account.id, SecretKind::Password)
                .unwrap();

            assert_eq!(store.stored(account.id, SecretKind::Password), None);
            assert_eq!(
                store.stored(account.id, SecretKind::TotpSecret),
                Some(b"totp".to_vec())
            );
            assert_eq!(
                core.account(account.id).unwrap().otp_delivery,
                OtpDelivery::Generate
            );
        }

        #[test]
        fn deleting_a_totp_secret_moves_the_account_back_to_typed_codes() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                use_otp: true,
                otp_delivery: OtpDelivery::Generate,
                ..Account::new("me@example.invalid", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();
            store
                .set(
                    account.id,
                    SecretKind::TotpSecret,
                    Secret::new(b"totp".to_vec()),
                )
                .unwrap();

            core.delete_secret(account.id, SecretKind::TotpSecret)
                .unwrap();

            assert_eq!(store.stored(account.id, SecretKind::TotpSecret), None);
            assert_eq!(
                core.account(account.id).unwrap().otp_delivery,
                OtpDelivery::Ask
            );
        }

        #[test]
        fn a_failed_totp_delete_never_leaves_generate_pointing_at_missing_material() {
            let store =
                Arc::new(MemoryStore::new().failing(FailAt::Delete(Some(SecretKind::TotpSecret))));
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                use_otp: true,
                otp_delivery: OtpDelivery::Generate,
                ..Account::new("me@example.invalid", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();
            store
                .set(
                    account.id,
                    SecretKind::TotpSecret,
                    Secret::new(b"totp".to_vec()),
                )
                .unwrap();

            assert!(
                core.delete_secret(account.id, SecretKind::TotpSecret)
                    .is_err()
            );

            assert_eq!(
                core.account(account.id).unwrap().otp_delivery,
                OtpDelivery::Ask
            );
            assert_eq!(
                store.stored(account.id, SecretKind::TotpSecret),
                Some(b"totp".to_vec())
            );
        }

        #[test]
        fn deleting_a_secret_for_a_missing_account_never_touches_the_store() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));

            let error = core
                .delete_secret(Uuid::new_v4(), SecretKind::Password)
                .unwrap_err();

            assert!(matches!(error, CoreError::NoAccount(_)));
            assert!(store.calls().is_empty());
        }

        #[test]
        fn enabling_never_store_sweeps_before_persisting_the_policy() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                use_otp: true,
                otp_delivery: OtpDelivery::Generate,
                ..Account::new("me@example.invalid", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();
            for kind in SecretKind::ALL {
                store
                    .set(account.id, kind, Secret::new(vec![kind as u8]))
                    .unwrap();
            }

            let sweep = core.set_never_store(account.id, true).unwrap();

            assert_eq!(sweep, Some(SecretSweep::Swept));
            let updated = core.account(account.id).unwrap();
            assert!(updated.never_store);
            assert_eq!(updated.otp_delivery, OtpDelivery::Ask);
            assert!(store.is_empty());
        }

        #[test]
        fn a_blocked_never_store_sweep_leaves_the_policy_disabled() {
            let store =
                Arc::new(MemoryStore::new().failing(FailAt::Delete(Some(SecretKind::Password))));
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();
            store
                .set(
                    account.id,
                    SecretKind::Password,
                    Secret::new(b"pw".to_vec()),
                )
                .unwrap();

            assert!(core.set_never_store(account.id, true).is_err());

            assert!(!core.account(account.id).unwrap().never_store);
        }

        #[test]
        fn disabling_never_store_does_not_touch_the_secret_backend() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                never_store: true,
                ..Account::new("me@example.invalid", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();

            let sweep = core.set_never_store(account.id, false).unwrap();

            assert_eq!(sweep, None);
            assert!(!core.account(account.id).unwrap().never_store);
            assert!(store.calls().is_empty());
        }

        #[test]
        fn classified_never_store_residue_is_returned_and_the_policy_is_enabled() {
            let cases: [(fn() -> SecretsError, SecretSweep); 2] = [
                (|| SecretsError::NoBackend, SecretSweep::Unanswered),
                (|| SecretsError::Ambiguous, SecretSweep::LeftBehind),
            ];

            for (failure, expected) in cases {
                let store = Arc::new(MemoryStore::new().failing_with(FailAt::Everything, failure));
                let (_dir, core) = core_with(Arc::clone(&store));
                let account = Account::new("me@example.invalid", AccountKind::Standard);
                core.save_account(&account).unwrap();

                let sweep = core.set_never_store(account.id, true).unwrap();

                assert_eq!(sweep, Some(expected));
                assert!(core.account(account.id).unwrap().never_store);
            }
        }

        /// The import reads the other launcher's copy and writes ours. Its copy is not this
        /// program's to remove, and a user who tries this launcher and goes back must find their
        /// old one working.
        #[test]
        fn an_imported_password_is_copied_and_the_source_is_left_alone() {
            let store = Arc::new(MemoryStore::new());
            let (dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("Me@Example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();
            let path = dir.path().join("secrets.json");
            std::fs::write(&path, r#"{"me@example.invalid":"imported-pw"}"#).unwrap();
            let source = ForeignSecretsFile::at(&path);
            let key = ForeignKey::from_stored_name(account.sqex_id.to_lowercase());

            assert_eq!(
                core.import_password(account.id, &source, &key).unwrap(),
                ImportOutcome::Imported
            );

            assert_eq!(
                store.stored(account.id, SecretKind::Password),
                Some(b"imported-pw".to_vec())
            );
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                r#"{"me@example.invalid":"imported-pw"}"#,
                "the other launcher's copy was modified"
            );
        }

        /// Nothing to import is an answer, not a failure: it is what a user who never saved a
        /// password there sees, and it must not look like a broken import. `Nothing` specifically,
        /// and not `Unsupported`: a source that was read and held nothing has to stay tellable from
        /// one that was never read, since only the first is news about the other launcher.
        #[test]
        fn an_account_the_other_launcher_never_saved_imports_nothing() {
            let store = Arc::new(MemoryStore::new());
            let (dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();
            let path = dir.path().join("secrets.json");
            std::fs::write(&path, r#"{"someone-else":"pw"}"#).unwrap();

            let imported = core
                .import_password(
                    account.id,
                    &ForeignSecretsFile::at(&path),
                    &ForeignKey::from_stored_name("me@example.invalid"),
                )
                .unwrap();

            assert_eq!(imported, ImportOutcome::Nothing);
            assert!(store.is_empty());
        }

        /// A source with no reader on this target is its own answer, and it must not be folded into
        /// the one above: the two store the same nothing and mean opposite things to a user.
        #[test]
        fn a_source_that_cannot_be_read_here_is_not_reported_as_nothing_saved() {
            use apogee_secrets::{Import, ImportSource, SecretsError};

            struct NoReader;

            impl ImportSource for NoReader {
                fn password(&self, _key: &ForeignKey) -> Result<Import, SecretsError> {
                    Ok(Import::Unsupported)
                }
            }

            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();

            let outcome = core
                .import_password(
                    account.id,
                    &NoReader,
                    &ForeignKey::from_stored_name("me@example.invalid"),
                )
                .unwrap();

            assert_eq!(outcome, ImportOutcome::Unsupported);
            assert!(store.is_empty());
        }

        /// The example key from the format's own documentation, doubled to reach the length a key
        /// has to be. Synthetic, and the only secret these tests use.
        fn offered_secret() -> &'static str {
            "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        }

        /// Refused before the text is parsed at all, matching the password import. An account whose
        /// whole setting is that nothing is kept should not have a shared secret decoded into this
        /// process on its behalf, and the refusal is a local record lookup.
        #[test]
        fn an_account_that_keeps_nothing_refuses_a_one_time_password_secret() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                never_store: true,
                ..Account::new("keeps nothing", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();

            let err = core
                .import_totp_secret(account.id, offered_secret())
                .unwrap_err();

            assert!(
                matches!(err, CoreError::Secrets(SecretsError::NotStoring)),
                "{err:?}"
            );
            assert!(store.calls().is_empty(), "the refusal reached the store");
            assert!(!core.account(account.id).unwrap().use_otp);
        }

        /// Text that is not a usable secret is refused where it is read, so nothing lands in the
        /// store and no flag moves. An account left set to generate from a secret that failed to
        /// store would be gated on a code nothing can derive.
        #[test]
        fn text_that_is_not_a_secret_leaves_the_account_alone() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();

            let err = core
                .import_totp_secret(account.id, "https://example.invalid/not-a-secret")
                .unwrap_err();

            assert!(matches!(err, CoreError::Otp(_)), "{err:?}");
            assert!(store.calls().is_empty(), "the refusal reached the store");
            let saved = core.account(account.id).unwrap();
            assert!(!saved.use_otp);
            assert_eq!(saved.otp_delivery, OtpDelivery::Ask);
        }

        /// Importing is the verb that turns the one-time password on and points it at the stored
        /// secret. Nothing else moves either flag, so a secret imported without them would be one
        /// the login gate never consults.
        #[test]
        fn an_imported_secret_switches_the_account_to_generating() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();

            let deviations = core
                .import_totp_secret(account.id, offered_secret())
                .unwrap();

            assert!(deviations.is_empty(), "{deviations:?}");
            let saved = core.account(account.id).unwrap();
            assert!(saved.use_otp);
            assert_eq!(saved.otp_delivery, OtpDelivery::Generate);
            let stored = store.stored(account.id, SecretKind::TotpSecret).unwrap();
            let stored = String::from_utf8(stored).unwrap();
            assert!(stored.contains(offered_secret()), "{stored}");
            assert!(stored.contains("digits=6"), "{stored}");
            assert_eq!(
                store.calls(),
                vec![Call::Set(account.id, SecretKind::TotpSecret)],
                "nothing else in the store was touched"
            );
        }

        /// A secret whose parameters the login server will not take is stored exactly as it was
        /// given and reported, never quietly rewritten to the ones that would be accepted: rewriting
        /// produces wrong codes with nothing said, and the answer a user needs is that this secret
        /// is for somewhere else.
        #[test]
        fn a_secret_the_login_server_will_not_take_is_stored_as_given_and_reported() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();

            let offered = format!(
                "otpauth://totp/Example:me?secret={}&algorithm=SHA512&digits=8&period=60",
                offered_secret()
            );
            let deviations = core.import_totp_secret(account.id, &offered).unwrap();

            assert_eq!(deviations.len(), 3, "{deviations:?}");
            let stored =
                String::from_utf8(store.stored(account.id, SecretKind::TotpSecret).unwrap())
                    .unwrap();
            assert!(stored.contains("algorithm=SHA512"), "{stored}");
            assert!(stored.contains("digits=8"), "{stored}");
            assert!(stored.contains("period=60"), "{stored}");
            // The label the user's export carried does not travel into the store.
            assert!(!stored.contains("Example"), "{stored}");
        }

        /// Every regular file under `root`, as bytes. A helper rather than a walk inlined in the
        /// test, and it answers with what it managed to read rather than unwrapping its way there.
        fn files_under(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
            let mut found = Vec::new();
            let mut pending = vec![root.to_path_buf()];
            while let Some(directory) = pending.pop() {
                let Ok(entries) = std::fs::read_dir(&directory) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        pending.push(path);
                    } else if let Ok(bytes) = std::fs::read(&path) {
                        found.push((path, bytes));
                    }
                }
            }
            found
        }

        /// Importing writes the secret to the store and to nowhere else. The account record is the
        /// one thing importing also touches, and it is the one thing a front end may read back, so a
        /// field that carried any of the secret would put it in a settings file that is not
        /// encrypted, is not swept by forgetting an account, and is the file a bug report attaches.
        ///
        /// Asserted over the whole tree rather than over the account file, because the point is that
        /// there is no second copy anywhere, and a cache written beside it would be a new file.
        #[test]
        fn an_imported_secret_reaches_the_store_and_no_file_on_disk() {
            let store = Arc::new(MemoryStore::new());
            let (dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();

            core.import_totp_secret(account.id, offered_secret())
                .unwrap();

            assert!(store.stored(account.id, SecretKind::TotpSecret).is_some());
            let written = files_under(dir.path());
            assert!(!written.is_empty(), "the account file was never written");
            for (path, bytes) in written {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains(offered_secret()),
                    "the secret reached {}",
                    path.display()
                );
            }

            // Nor does the one record a front end reads back carry it, in any rendering.
            let saved = core.account(account.id).unwrap();
            assert!(!format!("{saved:?}").contains(offered_secret()));
            assert!(saved.use_otp);
        }

        /// A sweep takes the secret and the setting that pointed at it together.
        ///
        /// Left behind, the setting says a code is derived from something that is no longer there:
        /// a shell reading it asks for nothing, the flow can mint nothing, and the login stops on
        /// needing a code that nobody is ever asked for. The one-time password stays on, because the
        /// account still has one; it goes back to being typed.
        #[test]
        fn forgetting_the_secrets_puts_the_account_back_to_typing_its_code() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();
            core.import_totp_secret(account.id, offered_secret())
                .unwrap();

            assert_eq!(core.forget_secrets(account.id).unwrap(), SecretSweep::Swept);

            let saved = core.account(account.id).unwrap();
            assert!(
                saved.use_otp,
                "the account stopped using a one-time password"
            );
            assert_eq!(saved.otp_delivery, OtpDelivery::Ask);
            assert!(store.stored(account.id, SecretKind::TotpSecret).is_none());

            // And importing again is still the way back to generating them.
            core.import_totp_secret(account.id, offered_secret())
                .unwrap();
            assert_eq!(
                core.account(account.id).unwrap().otp_delivery,
                OtpDelivery::Generate
            );
        }

        /// A sweep leaves an account that receives its codes from a companion where it is.
        ///
        /// The rule the sweep follows is about a secret it took: an account pointing at one that has
        /// been deleted is gated on a code nothing can produce. Nothing the listener needs is stored,
        /// so nothing is owed, and moving it would silently start prompting for a typed code on the
        /// next login with nothing said about why.
        #[test]
        fn a_listening_account_survives_a_secret_sweep() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();
            core.use_pushed_codes(account.id, ListenerConsent::granted())
                .unwrap();

            assert_eq!(core.forget_secrets(account.id).unwrap(), SecretSweep::Swept);

            let saved = core.account(account.id).unwrap();
            assert!(saved.use_otp, "the account stopped owing a code");
            assert_eq!(saved.otp_delivery, OtpDelivery::Listen);
        }

        /// Importing a secret takes an account off the listener.
        ///
        /// The design's own rule that a generator beats a listener when both are configured. Correct,
        /// and surprising enough to owe a test: importing a secret closes the port that account would
        /// otherwise have opened.
        #[test]
        fn importing_a_secret_takes_an_account_off_the_listener() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();
            core.use_pushed_codes(account.id, ListenerConsent::granted())
                .unwrap();

            core.import_totp_secret(account.id, offered_secret())
                .unwrap();

            assert_eq!(
                core.account(account.id).unwrap().otp_delivery,
                OtpDelivery::Generate
            );
        }

        /// An account that stores nothing may still receive pushed codes.
        ///
        /// Importing a secret refuses such an account, because it is about to write one. Nothing is
        /// written here at all: an account that keeps nothing and takes its codes from a phone is
        /// arguably the best configuration on a shared machine, so the symmetry with importing must
        /// not be followed.
        #[test]
        fn an_account_that_stores_nothing_may_still_receive_pushed_codes() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account {
                never_store: true,
                ..Account::new("me@example.invalid", AccountKind::Standard)
            };
            core.save_account(&account).unwrap();

            core.use_pushed_codes(account.id, ListenerConsent::granted())
                .unwrap();

            let saved = core.account(account.id).unwrap();
            assert_eq!(saved.otp_delivery, OtpDelivery::Listen);
            assert!(saved.use_otp);
            // And the way back off touches nothing else.
            core.ask_for_pushed_codes_no_longer(account.id).unwrap();
            assert_eq!(
                core.account(account.id).unwrap().otp_delivery,
                OtpDelivery::Ask
            );
        }

        /// Tuning the listener cannot point an account at it.
        ///
        /// The two are separate calls because only one of them opens a port, and only that one takes
        /// the acknowledgment. A tuning verb that could also enable would be a way around it.
        #[test]
        fn tuning_the_listener_enables_nothing() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();

            core.set_listener_settings(ListenerSettings {
                port: 5000,
                ..ListenerSettings::default()
            })
            .unwrap();

            assert_eq!(core.settings().unwrap().otp_listener.port, 5000);
            let saved = core.account(account.id).unwrap();
            assert_eq!(saved.otp_delivery, OtpDelivery::Ask);
            assert!(!saved.use_otp);
        }

        #[test]
        fn settings_refuse_unusable_listener_allowlists_before_writing() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(store);
            let original = core.settings().unwrap();

            let mut empty = original.clone();
            empty.otp_listener.sources = ListenerSources::Only {
                addresses: Vec::new(),
            };
            assert!(matches!(
                core.save_settings(&empty),
                Err(CoreError::Config { .. })
            ));
            assert_eq!(core.settings().unwrap(), original);

            let mut link_local = original.clone();
            link_local.otp_listener.sources = ListenerSources::Only {
                addresses: vec![IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))],
            };
            assert!(matches!(
                core.set_listener_settings(link_local.otp_listener),
                Err(CoreError::Config { .. })
            ));
            assert_eq!(core.settings().unwrap(), original);
        }

        #[test]
        fn settings_normalize_a_zero_frontier_poll_interval_before_writing() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(store);
            let settings = Settings {
                frontier_poll_seconds: 0,
                ..Settings::default()
            };

            core.save_settings(&settings).unwrap();

            assert_eq!(core.settings().unwrap().frontier_poll_seconds, 1);
        }

        /// A sweep for an account that was already typing its codes leaves the record alone, and one
        /// for an account that is not there at all is still a sweep: forgetting runs on the way out
        /// of deleting an account, after which there is no record to rewrite.
        #[test]
        fn forgetting_the_secrets_of_an_account_with_no_record_still_sweeps() {
            let store = Arc::new(MemoryStore::new());
            let (_dir, core) = core_with(Arc::clone(&store));
            assert_eq!(
                core.forget_secrets(Uuid::from_u128(0x9e4e4)).unwrap(),
                SecretSweep::Swept
            );

            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();
            assert_eq!(core.forget_secrets(account.id).unwrap(), SecretSweep::Swept);
            assert_eq!(
                core.account(account.id).unwrap(),
                account,
                "an account already typing its codes was rewritten"
            );
        }

        /// The flags move only after the secret is written. Set over a store that refused, they
        /// would gate every login on a code nothing can derive, and the store the write failed
        /// against is exactly the store that cannot answer the next mint either.
        #[test]
        fn a_secret_that_could_not_be_stored_moves_no_flag() {
            let store = Arc::new(
                MemoryStore::new().failing_with(FailAt::Set(Some(SecretKind::TotpSecret)), || {
                    SecretsError::Locked
                }),
            );
            let (_dir, core) = core_with(Arc::clone(&store));
            let account = Account::new("me@example.invalid", AccountKind::Standard);
            core.save_account(&account).unwrap();

            let err = core
                .import_totp_secret(account.id, offered_secret())
                .unwrap_err();

            assert!(
                matches!(err, CoreError::Secrets(SecretsError::Locked)),
                "{err:?}"
            );
            let saved = core.account(account.id).unwrap();
            assert!(!saved.use_otp);
            assert_eq!(saved.otp_delivery, OtpDelivery::Ask);
        }
    }
}
