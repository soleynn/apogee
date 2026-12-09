//! The launch backend that drives `apogee-runtime`.
//!
//! Runners are fetched and verified from the signed catalog. The plan the flow hands over is spawned as it stands, and the real game
//! process supervised: what it launches was settled before it got here.

use std::path::Path;

use apogee_runtime::{
    Catalog, DxvkEnv, DxvkRef, GameSession, HostCaps, LaunchPlan, NvapiOverride, Prefix,
    PrefixWants, Progress, RunnerKind, Runtime, RuntimeError, RuntimeEvent,
};
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::{Examined, GameHandle, Joining, LaunchBackend, PrefixRequest, Prepared};
use crate::command::{Event, LaunchProgramExit, Progress as CoreProgress};
use crate::error::CoreError;

/// Whether a prefix has been created at `dir`, by the record every prepared one carries.
fn prefix_exists(dir: &Path) -> bool {
    dir.join(apogee_runtime::PREFIX_JSON).is_file()
}

/// The half of a health check the prefix cannot answer about itself: what the profile asked of it.
///
/// The runtime diagnoses a prefix against its own record, which says what the prefix *has*, so a
/// profile that wants the companion on a prefix without it reads as nothing wrong unless the wish is
/// handed down. This is the same composition as [`PrefixReport`](crate::PrefixReport), one layer
/// lower: the runtime holds the facts about the prefix, this crate holds the profile, and putting
/// them together is what a composition root is for.
fn wants(request: &PrefixRequest) -> PrefixWants {
    PrefixWants {
        nvapi: request.nvapi,
    }
}

/// Whether a check's findings need the DXVK install re-run, and whether it has to be forced past the
/// version gate. `None` is nothing for the install to do.
///
/// Two problems resolve this way rather than by a repair, and only one of them wants the force. A DLL
/// the record claims and the prefix does not have is the one case where the version gate is the wrong
/// answer, since the record already says the published version is installed. A companion that was
/// asked for and never placed is *not* current by that same gate, so it installs on its own; forcing
/// there would re-download the whole of DXVK to reach a conclusion the gate had already reached.
fn dxvk_install_for(issues: &[apogee_runtime::HealthIssue]) -> Option<bool> {
    use apogee_runtime::HealthIssue;
    let missing_dll = issues
        .iter()
        .any(|issue| matches!(issue, HealthIssue::MissingDxvkDll { .. }));
    let missing_nvapi = issues
        .iter()
        .any(|issue| matches!(issue, HealthIssue::MissingNvapi));
    (missing_dll || missing_nvapi).then_some(missing_dll)
}

/// Whether the prefix already has everything an install would place: the version the catalog
/// publishes, and the `dxvk-nvapi` companion where one was asked for *and* the catalog pins one.
///
/// A free function so each half is reachable on its own. The companion half is the one with no other
/// way to be noticed: a prefix on the published version whose profile has just opted into the
/// companion passes a version-only gate, and passing it means the companion's DLLs are never placed,
/// because the install that would place them is the only thing that ever does.
///
/// `nvapi` is what the *catalog* can deliver rather than what the profile asked for, since an install
/// only ever records what it placed. Reading the profile's wish here instead makes a row that pins no
/// companion re-download and re-copy the whole of DXVK on every single launch, chasing a record the
/// install cannot write.
fn dxvk_is_current(recorded: Option<&DxvkRef>, version: &str, nvapi: bool) -> bool {
    let Some(recorded) = recorded else {
        return false;
    };
    recorded.version == version && (recorded.nvapi || !nvapi)
}

/// What this launch says about the prefix's nvapi DLLs.
///
/// Two facts, three answers. The record is what an Apogee install placed, which it does only where the
/// catalog pins a companion; the flag is what the profile asked for. **The record gates everything**:
/// what a launch may say about these DLLs is scoped to the install this launcher performed, in both
/// directions.
///
/// - Installed, and asked for: override them to that native build.
/// - Installed, and not asked for: **disable** them. This is the whole of "off", because nothing
///   uninstalls the companion and a launch that merely stays quiet does not turn it off (measured on
///   wine 10.0: a `system32` copy no override names is loaded anyway, there being no builtin `nvapi64`
///   for the loader to prefer). Per launch rather than per prefix, which is what lets two profiles
///   share one prefix and disagree.
/// - Not installed, either way: say nothing. Overriding to native would name a file that may not be
///   there; disabling would reach past this launcher's own doing and switch off a runner's built-in
///   nvapi, which is what a Proton prefix has from the moment it is built. A user who has never touched
///   the setting (it is off by default) must not silently lose what their runner already gave them.
fn activates_nvapi(recorded: Option<&DxvkRef>, nvapi: bool) -> NvapiOverride {
    if !recorded.is_some_and(|dxvk| dxvk.nvapi) {
        return NvapiOverride::Unset;
    }
    if nvapi {
        NvapiOverride::Native
    } else {
        NvapiOverride::Disabled
    }
}

/// The real launch backend over `apogee-runtime`.
pub(crate) struct RuntimeLauncher {
    runtime: Runtime,
}

impl RuntimeLauncher {
    /// Construct over an already-built runtime.
    pub(crate) fn new(runtime: Runtime) -> Self {
        Self { runtime }
    }

    /// Bring the prefix's graphics translation up to what the catalog publishes, and describe what it
    /// ended up with.
    ///
    /// Never fails a launch. Translation is an improvement to a launch rather than a precondition for
    /// one, so a catalog that cannot be reached, or an install that goes wrong, leaves the game to
    /// start on whatever the prefix already had. `catalog` is the one already fetched to resolve a
    /// managed runner; `None` means fetch it, which is why an unreachable one has to be survivable.
    ///
    /// Installing is gated on what the prefix records, because the install itself is not idempotent:
    /// it re-downloads and re-copies every time it runs, and a launch is not the place for that.
    ///
    /// `nvapi` is the profile's opt-in to the `dxvk-nvapi` companion. It decides two separate things:
    /// whether an install places the companion's DLLs, and whether this launch overrides onto them.
    /// Only the first is permanent, which is what lets two profiles share one prefix and disagree.
    async fn ensure_dxvk(
        &self,
        prefix: &Prefix,
        catalog: Option<&Catalog>,
        nvapi: bool,
        force: bool,
        cancel: &CancellationToken,
        progress: &Progress,
    ) -> Result<Option<DxvkEnv>, CoreError> {
        let fetched;
        let catalog = match catalog {
            Some(catalog) => catalog,
            None => {
                let (manifest, signature) = catalog_urls()?;
                match self
                    .runtime
                    .fetch_catalog(&manifest, &signature, cancel)
                    .await
                {
                    Ok(catalog) => {
                        fetched = catalog;
                        &fetched
                    }
                    // A stop is the user's decision, not a catalog that could not be reached.
                    Err(error) if error.is_cancellation() => return Err(error.into()),
                    Err(error) => {
                        tracing::info!(%error, "no catalog reached; leaving the prefix as it is");
                        return Ok(self.recorded_dxvk(prefix, nvapi));
                    }
                }
            }
        };
        // A catalog that publishes none leaves whatever is already there active, rather than
        // deactivating an install an earlier build made.
        let Some(entry) = catalog.default_dxvk() else {
            return Ok(self.recorded_dxvk(prefix, nvapi));
        };

        let recorded = prefix.metadata().ok().flatten().and_then(|meta| meta.dxvk);
        // What the install would actually place: the companion only where the row pins one.
        let places_nvapi = nvapi && entry.nvapi.is_some();
        let installed = dxvk_is_current(recorded.as_ref(), &entry.version, places_nvapi);
        // `force` is the repair case: the record says the right version is installed and the files
        // are not there, which is the one situation where the version gate is the wrong answer.
        if force || !installed {
            match self
                .runtime
                .install_dxvk(entry, prefix, nvapi, cancel, progress)
                .await
            {
                Ok(()) => {}
                // A stopped install stops the launch. Carrying on would spawn the game while the
                // user was still waiting for the thing they asked to stop.
                Err(error) if error.is_cancellation() => return Err(error.into()),
                Err(error) => {
                    tracing::warn!(%error, "graphics translation was not installed");
                    return Ok(self.recorded_dxvk(prefix, nvapi));
                }
            }
        }
        // Read again rather than reusing what the gate saw: an install rewrites the record, and what
        // it wrote is the only account of whether the companion was actually placed.
        let recorded = prefix.metadata().ok().flatten().and_then(|meta| meta.dxvk);
        Ok(Some(self.dxvk_env(
            prefix,
            activates_nvapi(recorded.as_ref(), nvapi),
        )))
    }

    /// What the prefix already records, for the paths that could not install anything. `nvapi` is the
    /// profile's opt-in, resolved against the record by [`activates_nvapi`].
    fn recorded_dxvk(&self, prefix: &Prefix, nvapi: bool) -> Option<DxvkEnv> {
        let recorded = prefix.metadata().ok().flatten()?.dxvk?;
        Some(self.dxvk_env(prefix, activates_nvapi(Some(&recorded), nvapi)))
    }

    /// The environment that activates a prefix's translation, with its shader cache kept beside the
    /// prefix it belongs to rather than in a location shared between prefixes.
    fn dxvk_env(&self, prefix: &Prefix, nvapi: NvapiOverride) -> DxvkEnv {
        let cache = prefix.path().join("dxvk_cache");
        // Created here because the translation opens a file inside it rather than creating the path,
        // so a directory that is not there is a cache that silently never persists.
        if let Err(error) = std::fs::create_dir_all(&cache) {
            tracing::warn!(%error, path = %cache.display(), "no shader cache directory");
            return DxvkEnv {
                state_cache: None,
                nvapi,
            };
        }
        DxvkEnv {
            state_cache: Some(cache),
            nvapi,
        }
    }

    /// Prepare the prefix `request` asks for, downloading a managed runner (and its umu tool) when
    /// needed.
    async fn prepare_prefix(
        &self,
        request: &PrefixRequest,
        prefix_dir: &Path,
        cancel: &CancellationToken,
        progress: &Progress,
    ) -> Result<Prepared, CoreError> {
        // The host's own capabilities, before the runner narrows them.
        let host = HostCaps::detect();
        let (name, version) = (&request.runner_name, &request.runner_version);
        let (manifest, signature) = catalog_urls()?;
        let catalog = self
            .runtime
            .fetch_catalog(&manifest, &signature, cancel)
            .await?;
        let entry = catalog
            .runner(name, version)
            .ok_or_else(|| {
                CoreError::from(RuntimeError::RunnerUnavailable {
                    name: name.clone(),
                    version: version.clone(),
                })
            })?
            .clone();
        if entry.kind == RunnerKind::ProtonUmu
            && let Some(tool) = catalog.tool("umu-launcher")
        {
            self.runtime.ensure_tool(tool, cancel, progress).await?;
        }
        let prefix = self
            .runtime
            .prepare(&entry, prefix_dir, cancel, progress)
            .await?;
        let dxvk = self.recorded_dxvk(&prefix, request.nvapi);
        Ok(Prepared {
            prefix: Some(prefix),
            caps: host.for_runner(&entry),
            dxvk,
            catalog: Some(catalog),
            runner: Some(entry.kind),
        })
    }
}

#[async_trait::async_trait]
impl LaunchBackend for RuntimeLauncher {
    async fn prepare(
        &self,
        request: &PrefixRequest,
        prefix_dir: &Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Prepared, CoreError> {
        let progress = relay_progress(events);
        let mut prepared = self
            .prepare_prefix(request, prefix_dir, cancel, &progress)
            .await?;
        if let Some(prefix) = &prepared.prefix {
            prepared.dxvk = self
                .ensure_dxvk(
                    prefix,
                    prepared.catalog.as_ref(),
                    request.nvapi,
                    false,
                    cancel,
                    &progress,
                )
                .await?;
        }
        Ok(prepared)
    }

    async fn joining(&self, prefix: &Prefix, game_pid: i32) -> Joining {
        if prefix.runner().kind() == RunnerKind::ProtonUmu {
            return container_joining(session_bus_present(&session_bus_name(prefix.path())).await);
        }
        // Plain wine shares a session through the prefix's server, which a program reaches only with
        // the same synchronization choice the game was started with: read it off the game itself.
        let environ = std::fs::read(format!("/proc/{game_pid}/environ")).unwrap_or_default();
        Joining {
            env: environ
                .split(|&byte| byte == 0)
                .filter_map(|entry| std::str::from_utf8(entry).ok())
                .filter_map(|entry| entry.split_once('='))
                .filter(|(name, _)| matches!(*name, "WINEFSYNC" | "WINEESYNC"))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            through_game: false,
        }
    }

    async fn check_prefix(
        &self,
        request: &PrefixRequest,
        prefix_dir: &Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Option<Examined>, CoreError> {
        // A prefix that was never created has no drift, and building one to say so would be a
        // question about what is wrong creating the thing it asked about.
        if !prefix_exists(prefix_dir) {
            return Ok(None);
        }
        let progress = relay_progress(events);
        let prepared = self
            .prepare_prefix(request, prefix_dir, cancel, &progress)
            .await?;
        let Some(prefix) = prepared.prefix else {
            return Ok(None);
        };
        let health = self.runtime.check_prefix(&prefix, &wants(request)).await?;
        Ok(Some(Examined {
            prefix: Some(prefix),
            health,
        }))
    }

    async fn fix_prefix(
        &self,
        request: &PrefixRequest,
        prefix_dir: &Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Option<Examined>, CoreError> {
        let progress = relay_progress(events);
        let prepared = self
            .prepare_prefix(request, prefix_dir, cancel, &progress)
            .await?;
        let Some(prefix) = prepared.prefix else {
            return Ok(None);
        };
        let health = self.runtime.check_prefix(&prefix, &wants(request)).await?;
        if health.is_healthy() {
            return Ok(Some(Examined {
                prefix: Some(prefix),
                health,
            }));
        }
        if let Some(force) = dxvk_install_for(&health.issues) {
            self.ensure_dxvk(
                &prefix,
                prepared.catalog.as_ref(),
                request.nvapi,
                force,
                cancel,
                &progress,
            )
            .await?;
        }
        let residual = self
            .runtime
            .repair_prefix(&prefix, &health.issues, &wants(request), cancel, &progress)
            .await?;
        Ok(Some(Examined {
            prefix: Some(prefix),
            health: residual,
        }))
    }

    async fn recreate_prefix(
        &self,
        request: &PrefixRequest,
        prefix_dir: &Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Option<apogee_runtime::Prefix>, CoreError> {
        let progress = relay_progress(events);
        // Preparing an absent prefix already builds a fresh one, so tearing it down to build it
        // again would be paying twice for the same result.
        let existed = prefix_exists(prefix_dir);
        let prepared = self
            .prepare_prefix(request, prefix_dir, cancel, &progress)
            .await?;
        let Some(prefix) = prepared.prefix else {
            return Ok(None);
        };
        let prefix = if existed {
            self.runtime
                .recreate_prefix(&prefix, cancel, &progress)
                .await?
        } else {
            prefix
        };
        self.ensure_dxvk(
            &prefix,
            prepared.catalog.as_ref(),
            request.nvapi,
            false,
            cancel,
            &progress,
        )
        .await?;
        Ok(Some(prefix))
    }

    async fn launch(
        &self,
        plan: LaunchPlan,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Box<dyn GameHandle>, CoreError> {
        let progress = relay_progress(events);
        end_leftover_session(&self.runtime, &plan).await;
        let session = self.runtime.launch(plan, cancel, &progress).await?;
        #[cfg(target_os = "linux")]
        crate::launch::leftover::record(session.prefix().path(), session.game_pid());
        Ok(Box::new(RuntimeGameHandle { session }))
    }
}

/// End a wine session still running in the plan's prefix, with no game in it, before a new launch.
///
/// A program that outlived its game, or a crash, can leave the prefix's session up. Under umu a launch
/// that lets programs join it would join that session's container rather than start its own, and the
/// game never appears where the launch looks for it. A session is found two ways, because either can
/// be hidden: by the prefix's wine server among the processes this launcher can read, and by the
/// session-bus name umu registers for the prefix's container, which a launcher sandboxed in another
/// user namespace still sees. The game is looked for by its install, from command lines and working
/// directories that every namespace can read; when it is running, or that cannot be told, the session
/// is left alone, since stopping a game is never this function's call.
async fn end_leftover_session(runtime: &Runtime, plan: &LaunchPlan) {
    let Some(prefix) = plan.prefix() else {
        return;
    };
    let game_running = plan
        .working_dir()
        .and_then(std::path::Path::parent)
        .is_none_or(|root| apogee_runtime::game_running(root).unwrap_or(true));
    // Asked of the recorded session too, which still answers where the install check cannot see the
    // game, from inside another namespace.
    #[cfg(target_os = "linux")]
    let game_running =
        game_running || crate::launch::leftover::session_game(prefix.path()).is_some();
    if game_running {
        return;
    }
    // The session this launcher recorded is ended by its process tree, which reaches every program in
    // it whatever sandbox either side runs in. Asking wine below is for a session with no record.
    #[cfg(target_os = "linux")]
    crate::launch::leftover::end_recorded(prefix.path()).await;
    let bus = session_bus_name(prefix.path());
    let live = || async {
        apogee_runtime::prefix_processes(prefix, "wineserver")
            .await
            .is_ok_and(|pids| !pids.is_empty())
            || session_bus_present(&bus).await
    };
    if !live().await {
        return;
    }
    tracing::info!("ending a session left running in the prefix before launching");
    match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        runtime.kill_prefix(prefix),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, "stopping the leftover session failed"),
        Err(_) => tracing::warn!("stopping the leftover session did not finish in time"),
    }
    for _ in 0..30 {
        if !live().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    tracing::warn!("a session left running in the prefix did not end; launching anyway");
}

/// The session-bus name umu gives the container of a session in the prefix at `path`: the MD5 of the
/// resolved prefix path, as umu computes it.
fn session_bus_name(path: &std::path::Path) -> String {
    use md5::Digest as _;
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let digest = md5::Md5::digest(resolved.as_os_str().as_encoded_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("com.steampowered.App{hex}")
}

/// How a program joins a game running in umu's container, given whether the container's service is
/// on the session bus.
///
/// The service is hosted by the program the container was started for. While it is up, umu joins
/// through it. It goes when that program does, which is at once when a loader started the game and
/// left, and whenever the game replaced itself; it was never there for a game started with nothing
/// to join. Asking umu to join then would start a second container, so the program enters through
/// the game's own process instead, which works for as long as the game is running.
fn container_joining(service_present: bool) -> Joining {
    if service_present {
        Joining {
            env: std::collections::BTreeMap::from([(
                "UMU_CONTAINER_NSENTER".to_owned(),
                "1".to_owned(),
            )]),
            through_game: false,
        }
    } else {
        Joining {
            env: std::collections::BTreeMap::new(),
            through_game: true,
        }
    }
}

/// Whether `name` is on the user's session bus. A bus that cannot be asked answers no.
async fn session_bus_present(name: &str) -> bool {
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new("busctl")
            .args(["--user", "list", "--no-pager", "--no-legend"])
            .stderr(std::process::Stdio::null())
            .output()
            .is_ok_and(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .any(|word| word == name)
            })
    })
    .await
    .unwrap_or(false)
}

/// Wraps `apogee-runtime`'s supervised session, normalizing the opaque exit marker to `()`.
struct RuntimeGameHandle {
    session: GameSession,
}

#[async_trait::async_trait]
impl GameHandle for RuntimeGameHandle {
    #[cfg(not(target_os = "windows"))]
    fn prefix(&self) -> Option<apogee_runtime::Prefix> {
        Some(self.session.prefix().clone())
    }

    /// A Windows launch runs the game directly, so there is no prefix for a companion to be placed in.
    #[cfg(target_os = "windows")]
    fn prefix(&self) -> Option<apogee_runtime::Prefix> {
        None
    }

    fn game_pid(&self) -> i32 {
        self.session.game_pid()
    }

    #[cfg(target_os = "linux")]
    fn tracker(&self) -> Option<apogee_runtime::GameTracker> {
        Some(self.session.tracker())
    }

    /// No target but Linux follows the game.
    #[cfg(not(target_os = "linux"))]
    fn tracker(&self) -> Option<apogee_runtime::GameTracker> {
        None
    }

    async fn settle(
        &self,
        cancel: &CancellationToken,
    ) -> Result<apogee_runtime::GameStart, CoreError> {
        Ok(self.session.settle(cancel).await?)
    }

    async fn wait(&self) -> Result<(), CoreError> {
        self.session.wait().await?;
        Ok(())
    }

    async fn kill(&self) -> Result<(), CoreError> {
        self.session.kill().await?;
        Ok(())
    }
}

/// Spawn a task relaying the runtime's stream onto `events`, returning the runtime progress sink to
/// hand to `apogee-runtime`.
///
/// The task outlives the call it was made for: a launch keeps a clone of the sink alive to report the
/// status of the program it spawned, and under a container-style runner that program outlives the whole
/// session. So the relay holds a **weak** sender. A strong one would keep the flow's event stream open
/// for as long as that program ran, and a launcher told to detach once the game is up would sit there
/// for the rest of the session instead, looking like it had hung.
///
/// Upgrading per send is also what implements "a late status is dropped rather than held for": once the
/// flow has finished and let go of its sender there is nobody left to tell, so the report goes nowhere.
/// The flow holds its sender across every call that relays here, so nothing in flight is lost.
fn relay_progress(events: &UnboundedSender<Event>) -> Progress {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let events = events.downgrade();
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let Some(event) = to_core_event(event) else {
                continue;
            };
            let Some(sender) = events.upgrade() else {
                break;
            };
            let _ = sender.send(event);
        }
    });
    Progress::new(tx)
}

/// The core event one runtime event becomes, or `None` for one the shell has no use for.
///
/// Most of the stream is the runtime narrating its own steps to itself; what crosses this seam is what
/// a user waits on (bytes) or has to be told (a companion's own report about whether it loaded).
fn to_core_event(event: RuntimeEvent) -> Option<Event> {
    match event {
        RuntimeEvent::Download(p) => Some(Event::Progress(CoreProgress {
            completed: p.bytes_done,
            total: p.total.unwrap_or(0),
            recoveries: p.recoveries,
        })),
        // Passed through with the status untouched. This layer knows a program was redirected and not
        // which companion did it, so it adds nothing and hides nothing.
        RuntimeEvent::LaunchProgramExited {
            program,
            status,
            game_restarted,
        } => Some(Event::LaunchProgramExited(LaunchProgramExit {
            game_restarted,
            program,
            status,
        })),
        _ => None,
    }
}

/// Resolve the runner catalog manifest and signature URLs. The catalog is hosted at a fixed HTTPS
/// location with the detached signature beside it under the same name plus `.sig`.
/// `APOGEE_RUNNER_CATALOG_URL` overrides the manifest URL for a mirror or a pre-deploy test. The
/// override cannot weaken trust: the Ed25519 signature over the manifest is the authenticity gate
/// regardless of origin, and the fetcher refuses plain `http`.
pub(crate) fn catalog_urls() -> Result<(Url, Url), CoreError> {
    let manifest = std::env::var("APOGEE_RUNNER_CATALOG_URL")
        .unwrap_or_else(|_| "https://soleynn.github.io/apogee/runners/manifest.json".to_owned());
    let signature = format!("{manifest}.sig");
    Ok((parse_url(&manifest)?, parse_url(&signature)?))
}

fn parse_url(raw: &str) -> Result<Url, CoreError> {
    Url::parse(raw).map_err(|e| CoreError::Launch {
        detail: format!("catalog url {raw:?}: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// With the container's service up, umu joins through it.
    #[test]
    fn a_container_with_its_service_up_is_joined_through_umu() {
        let joining = container_joining(true);
        assert_eq!(
            joining.env.get("UMU_CONTAINER_NSENTER").map(String::as_str),
            Some("1")
        );
        assert!(!joining.through_game);
    }

    /// A loader that started the game and left takes the service with it. The program still joins,
    /// through the game, and umu is not asked to: that would start a second container.
    #[test]
    fn a_container_whose_service_has_gone_is_entered_through_the_game() {
        let joining = container_joining(false);
        assert!(joining.through_game);
        assert!(!joining.env.contains_key("UMU_CONTAINER_NSENTER"));
    }

    /// The name must be umu's own derivation exactly, or a leftover container is never found.
    #[test]
    fn the_session_bus_name_is_umus_md5_of_the_prefix_path() {
        assert_eq!(
            session_bus_name(std::path::Path::new("/nonexistent/apogee/prefixes/abc")),
            "com.steampowered.App7503fbd4681c542e7f0cfa763c212905"
        );
    }

    /// A download's recovery tally survives the seam into the core event stream.
    ///
    /// This is the exact conversion that has always dropped `phase`, and it drops it silently
    /// because nothing here has to acknowledge the field. The tally would have gone the same way.
    #[test]
    fn a_download_relays_its_recovery_tally_to_the_shell() {
        let mut progress = apogee_fetch::Progress::default();
        progress.bytes_done = 4096;
        progress.total = Some(8192);
        progress.recoveries.retries = 3;
        progress.recoveries.stalls = 1;
        progress.recoveries.demoted = true;

        let event = to_core_event(RuntimeEvent::Download(progress));

        let Some(Event::Progress(relayed)) = event else {
            panic!("a download must relay as a progress event, got {event:?}");
        };
        assert_eq!(relayed.completed, 4096);
        assert_eq!(relayed.total, 8192);
        assert_eq!(relayed.recoveries.retries, 3);
        assert_eq!(relayed.recoveries.stalls, 1);
        assert!(relayed.recoveries.demoted);
    }

    /// The ordinary case still arrives clean, so the field above is the transfer's own trouble and
    /// not something this seam invents.
    #[test]
    fn a_healthy_download_relays_a_clean_tally() {
        let mut progress = apogee_fetch::Progress::default();
        progress.bytes_done = 1024;
        progress.total = Some(1024);
        let Some(Event::Progress(relayed)) = to_core_event(RuntimeEvent::Download(progress)) else {
            panic!("a download must relay as a progress event");
        };
        assert!(relayed.recoveries.is_clean());
    }

    /// A record for `version`, with or without the companion.
    fn recorded(version: &str, nvapi: bool) -> DxvkRef {
        DxvkRef {
            version: version.to_owned(),
            nvapi,
        }
    }

    /// The version gate on its own: a prefix on the published build has nothing to do, and one on an
    /// older build or none at all does.
    #[test]
    fn the_published_version_is_installed_only_when_the_prefix_is_behind_it() {
        assert!(dxvk_is_current(Some(&recorded("2.7", false)), "2.7", false));
        assert!(!dxvk_is_current(
            Some(&recorded("2.6", false)),
            "2.7",
            false
        ));
        assert!(!dxvk_is_current(None, "2.7", false));
    }

    /// Opting into the companion on a prefix that is already on the published version still installs.
    ///
    /// The version gate passes here, and passing it is the whole problem: the install is the only
    /// thing that ever places the companion's DLLs, so a gate that reads the version alone leaves
    /// the opt-in unable to take effect on any prefix that is up to date, which is all of them.
    #[test]
    fn asking_for_the_companion_installs_though_the_version_already_matches() {
        assert!(!dxvk_is_current(Some(&recorded("2.7", false)), "2.7", true));
    }

    /// Once it is there, asking for it again is nothing to do: the install re-downloads and re-copies
    /// every time it runs, and every launch would pay for it.
    #[test]
    fn a_prefix_that_already_has_the_companion_installs_nothing() {
        assert!(dxvk_is_current(Some(&recorded("2.7", true)), "2.7", true));
    }

    /// Not asking for it does not reinstall to take it away. The DLLs stay where they are and the
    /// launch simply does not override onto them, so the profile that shares this prefix and does
    /// want them keeps working.
    #[test]
    fn not_asking_for_the_companion_leaves_an_installed_one_alone() {
        assert!(dxvk_is_current(Some(&recorded("2.7", true)), "2.7", false));
    }

    /// A launch speaks about these DLLs only where this launcher put them there, and then says one of
    /// two opposite things.
    ///
    /// The record gating both directions is the point. Overriding `nvapi64` to native onto a DLL no
    /// install ever placed is a game that does not start; disabling one this launcher never installed
    /// reaches past its own doing and switches off the nvapi a Proton prefix ships with, which for a
    /// user who never touched the setting (it is off by default) is taking away something their runner
    /// gave them. Where the install *did* run, off has to say something rather than nothing: a
    /// `system32` copy that no override names is loaded anyway (measured on wine 10.0, which ships no
    /// builtin `nvapi64` for the loader to prefer), so the disable is the only thing that turns the
    /// companion off at all.
    #[rstest::rstest]
    #[case(Some(&recorded("2.7", true)), true, NvapiOverride::Native)]
    #[case(Some(&recorded("2.7", true)), false, NvapiOverride::Disabled)]
    #[case(Some(&recorded("2.7", false)), true, NvapiOverride::Unset)]
    #[case(Some(&recorded("2.7", false)), false, NvapiOverride::Unset)]
    #[case(None, true, NvapiOverride::Unset)]
    #[case(None, false, NvapiOverride::Unset)]
    fn the_companion_is_spoken_about_only_where_this_launcher_installed_it(
        #[case] recorded: Option<&DxvkRef>,
        #[case] nvapi: bool,
        #[case] expected: NvapiOverride,
    ) {
        assert_eq!(activates_nvapi(recorded, nvapi), expected);
    }

    /// What a fix hands the install, for each thing a check can find.
    ///
    /// The companion arm is the point: a check that names it and a fix that does not act on it would
    /// leave the one command that exists to resolve what a check reports refusing to resolve it. The
    /// force flag stays the missing-DLL's alone, and the third case is what keeps a drive-map repair
    /// from dragging a DXVK download along with it.
    #[test]
    fn the_problems_an_install_resolves_are_the_two_it_can() {
        use apogee_runtime::HealthIssue;

        let dll = HealthIssue::MissingDxvkDll {
            dll: "dxgi.dll".to_owned(),
            path: PathBuf::from("/prefix/drive_c/windows/system32/dxgi.dll"),
        };
        assert_eq!(dxvk_install_for(std::slice::from_ref(&dll)), Some(true));
        assert_eq!(dxvk_install_for(&[HealthIssue::MissingNvapi]), Some(false));
        assert_eq!(
            dxvk_install_for(&[dll, HealthIssue::MissingNvapi]),
            Some(true)
        );
        assert_eq!(
            dxvk_install_for(&[HealthIssue::MissingSkeleton {
                path: PathBuf::from("/prefix/system.reg")
            }]),
            None
        );
        assert_eq!(dxvk_install_for(&[]), None);
    }

    /// The profile's wish reaches the layer that can only see the prefix's own record.
    #[test]
    fn a_prefix_verb_hands_the_runtime_what_the_profile_asked_for() {
        for nvapi in [true, false] {
            let request = PrefixRequest {
                runner_name: "wine-xiv".to_owned(),
                runner_version: "test".to_owned(),
                nvapi,
            };
            assert_eq!(wants(&request), PrefixWants { nvapi });
        }
    }

    /// A catalog row that pins no companion is nothing to chase.
    ///
    /// The gate reads what an install would place, not what the profile asked for, and this is why: an
    /// install only records what it placed, so a wish it cannot honor would leave the record short of
    /// the gate forever. Every launch would then re-download and re-copy the whole of DXVK to write
    /// the same record again.
    #[test]
    fn a_catalog_with_no_companion_settles_instead_of_reinstalling_every_launch() {
        // What `ensure_dxvk` computes for a row whose `nvapi` pin is absent.
        let places_nvapi = false;
        assert!(dxvk_is_current(
            Some(&recorded("2.7", false)),
            "2.7",
            places_nvapi
        ));
    }

    /// The one report a launch cannot reconstruct from anything else has to cross the seam, and cross it
    /// with the status as it was read. A relay that dropped it is the hole this arm exists to close.
    #[test]
    fn a_launch_programs_status_reaches_the_shell_uninterpreted() {
        let event = to_core_event(RuntimeEvent::LaunchProgramExited {
            program: "/loader/Loader.exe".to_owned(),
            status: apogee_runtime::ProgramStatus::Code(3),
            game_restarted: true,
        });

        let Some(Event::LaunchProgramExited(exit)) = event else {
            panic!("the status did not reach the shell: {event:?}");
        };
        assert_eq!(exit.program, "/loader/Loader.exe");
        assert_eq!(exit.status, apogee_runtime::ProgramStatus::Code(3));
        // Said alongside the status, so the loader giving up on a copy of the game that replaced
        // itself does not read as a second failure.
        assert!(exit.game_restarted);
    }

    /// The rest of the runtime's stream is it narrating its own steps. Forwarding those would put a line
    /// in front of the user for every prefix and every scan, none of which is theirs to act on.
    #[test]
    fn the_runtimes_own_steps_stop_at_the_seam() {
        assert!(to_core_event(RuntimeEvent::GameResolved { pid: 42 }).is_none());
        assert!(to_core_event(RuntimeEvent::PrefixReady).is_none());
    }

    /// A launch holds its progress sink open until the program it spawned exits, which under a
    /// container-style runner is the whole session. The relay must not turn that into a hold on the
    /// flow's own stream: a launcher told to detach once the game is up would stay attached for hours,
    /// which is indistinguishable from having hung.
    #[tokio::test]
    async fn the_event_stream_closes_though_a_launchs_program_is_still_running() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let progress = relay_progress(&tx);

        // The flow finished and let go of its sender; the launch's sink is still alive.
        drop(tx);

        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await;
        assert!(
            matches!(ended, Ok(None)),
            "the stream was held open by the relay: {ended:?}"
        );
        drop(progress);
    }
}
