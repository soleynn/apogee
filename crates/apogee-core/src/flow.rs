//! The login-to-play orchestration: a typed async state machine over the injected subsystems.
//!
//! [`drive`] runs one [`Command`] to completion, emitting [`Event`]s. It reads the injected seams
//! through a cheap [`FlowContext`] clone (so the whole flow runs on a spawned task), narrating each
//! disposition as a [`FlowState`] rather than a failure. The session cache lets a re-login inside its
//! window skip authentication and registration entirely.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use apogee_otp::{
    ClockSkew, Code, Listener, ListenerConfig, Minted, Otp, OtpError, OtpSource, Prepared,
    SourceFilter,
};
use apogee_patcher::{InstallRequest, Repo, SePatch};
use apogee_runtime::{EnvConfig, LaunchPlan, compute_environment};
use apogee_secrets::{Secret, SecretKind, SecretStore};
use sqex_crypto::{ArgKey, ArgumentBuilder, ObfuscatedTicket, ServerTime};
use sqex_proto::{
    Authenticated, ClientContext, ComputerId, Credentials, FrontierContext, InstallPaths,
    LoginKind, OauthContext, PatchListEntry, Registration, Transport, VersionReport, begin_login,
    check_boot_version, check_gate_status, check_login_status, fetch_news, register_session,
};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::StableCode;
use crate::addons::AddonBackend;
use crate::command::{
    Command, Event, FirstRunRequest, FlowState, FrontierData, FrontierQuery, GateData, ImportData,
    ImportXivLauncher, NewsData, NewsRow, Notice, PasswordSource, PrefixAction, PrefixReport,
    RunOutcome, SupportBundleData,
};
use crate::error::CoreError;
use crate::host::{self, Clock};
use crate::launch::{LaunchBackend, PrefixRequest};
use crate::model::{
    Account, AccountKind, ListenerSettings, ListenerSources, Profile, Region,
    STEAM_FREE_TRIAL_APP_ID, Settings,
};
use crate::patch::{PatchBackend, RepairPlan, RepairRepoPlan, classify_repo, repo_ver_path};
use crate::status::{PendingPatch, PendingRepo, StatusRecord, StoredDisposition, StoredPending};
use crate::steam::SteamBackend;
use crate::store::{Store, StoreError, UidCacheEntry};

/// The most register→patch rounds a single flow will attempt before giving up. The normal chain is
/// at most three (boot patch → game patch → current); the cap only guards against a server that keeps
/// answering "still pending" without progress.
const MAX_REGISTER_ROUNDS: usize = 8;

/// Whether a patch flow updates an existing install or brings one up from nothing. The mode selects
/// the version-report posture (strict vs. base-sentinel) and whether the session-cache fast path and
/// the up-front boot bring-up apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallMode {
    /// Patch an existing install: strict version reporting, and a valid cached session skips the work.
    Update,
    /// Install into an empty directory: report the base sentinel so Square Enix returns the full
    /// chain, bring boot up before the first registration, and never take the cache fast path.
    FromNothing,
}

/// A cached session stays usable for one day, matching the reference launcher's window.
const UID_CACHE_TTL_SECS: u64 = 24 * 60 * 60;

/// The injected seams a flow reads, cloned onto the spawned task. Every field is a cheap handle.
#[derive(Clone)]
pub(crate) struct FlowContext {
    pub(crate) transport: Arc<dyn Transport>,
    pub(crate) patch: Arc<dyn PatchBackend>,
    pub(crate) runtime: apogee_runtime::Runtime,
    pub(crate) launch: Arc<dyn LaunchBackend>,
    pub(crate) addons: Arc<dyn AddonBackend>,
    pub(crate) steam: Arc<dyn SteamBackend>,
    /// Where a generated one-time code comes from, and what remembers the last one submitted.
    pub(crate) otp: Otp,
    /// The account-scoped password store. It is intentionally reachable only inside the flow.
    pub(crate) secrets: Arc<dyn SecretStore + Send + Sync>,
    pub(crate) sealed_file: Arc<apogee_secrets::EncryptedFile>,
    pub(crate) store: Store,
    pub(crate) clock: Clock,
    pub(crate) game_tick: host::TickSource,
    /// Which GPU driver is loaded, read at launch to decide whether a prefix's driver cache is stale.
    pub(crate) driver_version: crate::launch::driver_cache::DriverVersionSource,
    pub(crate) computer_id: ComputerId,
    pub(crate) prefixes_dir: std::path::PathBuf,
    /// The desktop's data home for the game's taskbar identity, `None` to leave the desktop alone.
    pub(crate) desktop_dir: Option<std::path::PathBuf>,
    /// The desktop's configuration home for the overlay window rule, `None` to leave it alone.
    pub(crate) desktop_config_dir: Option<std::path::PathBuf>,
    /// The command line a program's menu entry runs to open it into the running game, with
    /// `{program}` and `{profile}` standing for the program and the profile.
    pub(crate) program_opener: Option<Vec<String>>,
    pub(crate) backups_dir: std::path::PathBuf,
    pub(crate) frontier: crate::frontier::FrontierAssets,
}

/// Run `cmd` to completion, emitting its events on `tx`. A failure becomes an [`Event::Error`]; a run
/// the token stopped becomes [`FlowState::Cancelled`], which is not one.
pub(crate) async fn drive(
    ctx: FlowContext,
    cmd: Command,
    outward: UnboundedSender<Event>,
    cancel: CancellationToken,
) {
    let status_profile = command_profile(&cmd);
    let status_store = ctx.store.clone();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let running = run_command(ctx, cmd, tx.clone(), cancel.clone());
    tokio::pin!(running);

    let mut finished = None;
    let mut saw_error = false;
    let mut saw_cancelled = false;
    while finished.is_none() {
        tokio::select! {
            result = &mut running => finished = Some(result),
            event = rx.recv() => {
                let Some(event) = event else { break };
                observe_and_forward(
                    event,
                    &outward,
                    &status_store,
                    status_profile,
                    &mut saw_error,
                    &mut saw_cancelled,
                );
            }
        }
    }
    drop(tx);
    while let Ok(event) = rx.try_recv() {
        observe_and_forward(
            event,
            &outward,
            &status_store,
            status_profile,
            &mut saw_error,
            &mut saw_cancelled,
        );
    }

    let terminal = if saw_error {
        RunOutcome::Failed
    } else if saw_cancelled || cancel.is_cancelled() {
        RunOutcome::Cancelled
    } else {
        RunOutcome::Succeeded
    };
    let _ = outward.send(Event::Outcome(terminal));
}

fn command_profile(command: &Command) -> Option<Uuid> {
    match command {
        Command::Login { profile, .. }
        | Command::Launch { profile }
        | Command::PatchAndPlay { profile, .. }
        | Command::Patch { profile, .. }
        | Command::Install { profile, .. }
        | Command::Repair { profile, .. }
        | Command::Prefix { profile, .. }
        | Command::InstallProgram { profile, .. }
        | Command::OpenProgram { profile, .. } => Some(*profile),
        Command::FirstRun(_)
        | Command::ImportXivLauncher(_)
        | Command::Frontier(_)
        | Command::SupportBundle { .. } => None,
    }
}

/// Execute one command and normalize its top-level result onto the same event stream its nested
/// subsystems use. [`drive`] observes that stream before appending the authoritative outcome.
async fn run_command(
    ctx: FlowContext,
    cmd: Command,
    tx: UnboundedSender<Event>,
    cancel: CancellationToken,
) {
    let result = match cmd {
        Command::Login {
            profile,
            password,
            otp,
        } => login(&ctx, profile, password, otp, &tx, &cancel).await,
        Command::Launch { profile } => launch_cached(&ctx, profile, &tx, &cancel).await,
        Command::PatchAndPlay {
            profile,
            password,
            otp,
        } => {
            play(
                &ctx,
                profile,
                password,
                otp,
                InstallMode::Update,
                true,
                &tx,
                &cancel,
            )
            .await
        }
        Command::Patch {
            profile,
            password,
            otp,
        } => {
            play(
                &ctx,
                profile,
                password,
                otp,
                InstallMode::Update,
                false,
                &tx,
                &cancel,
            )
            .await
        }
        Command::Install {
            profile,
            password,
            otp,
        } => {
            play(
                &ctx,
                profile,
                password,
                otp,
                InstallMode::FromNothing,
                true,
                &tx,
                &cancel,
            )
            .await
        }
        Command::Repair {
            profile,
            local_indexes,
        } => repair(&ctx, profile, local_indexes, &tx, &cancel).await,
        Command::Prefix { profile, action } => prefix(&ctx, profile, action, &tx, &cancel).await,
        Command::InstallProgram { profile, program } => {
            install_program(&ctx, profile, program, &tx, &cancel).await
        }
        Command::OpenProgram { profile, program } => {
            open_program(&ctx, profile, program, &tx, &cancel).await
        }
        Command::FirstRun(request) => first_run(&ctx, request, &tx, &cancel).await,
        Command::ImportXivLauncher(command) => import_xivlauncher(&ctx, command, &tx),
        Command::Frontier(query) => frontier(&ctx, query, &tx, &cancel).await,
        Command::SupportBundle { profile, facts } => {
            support_bundle(&ctx, profile, facts, &tx).await
        }
    };
    match result {
        Ok(()) => {}
        // Read here rather than at each call site, so every flow that carries the token reports being
        // stopped the same way: one disposition on the stream, and nothing a shell counts as a failure.
        Err(error) if is_cancellation(&error) => {
            emit(&tx, FlowState::Cancelled);
        }
        Err(error) => {
            let _ = tx.send(Event::Error(error));
        }
    }
}

async fn first_run(
    ctx: &FlowContext,
    request: FirstRunRequest,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let (checkpoint, start) = match request {
        FirstRunRequest::Read => (
            crate::composition::read_first_run_checkpoint(
                ctx.store.clone(),
                ctx.runtime.clone(),
                Arc::clone(&ctx.secrets),
                Arc::clone(&ctx.sealed_file),
                cancel.clone(),
            )
            .await?,
            false,
        ),
        FirstRunRequest::Advance(action) => {
            let start = matches!(action, crate::FirstRunAction::StartReady);
            (advance_first_run(ctx, action, tx, cancel).await?, start)
        }
    };
    let _ = tx.send(Event::FirstRun(Box::new(checkpoint)));
    if start {
        let checkpoint = ctx.store.load_first_run()?;
        let profile = checkpoint.profile_id.ok_or_else(|| CoreError::Init {
            detail: "first-run profile identity is missing".to_owned(),
        })?;
        let action = match checkpoint.ready {
            crate::ReadyState::Started(action) => action,
            crate::ReadyState::Pending => {
                return Err(CoreError::Init {
                    detail: "first-run final action was not persisted".to_owned(),
                });
            }
        };
        let mode = match action {
            crate::ReadyAction::InstallAndPlay { .. } => InstallMode::FromNothing,
            crate::ReadyAction::Play
            | crate::ReadyAction::UpdateAndPlay(_)
            | crate::ReadyAction::CheckAndPlay => InstallMode::Update,
        };
        play(
            ctx,
            profile,
            PasswordSource::Stored,
            OtpSource::Totp,
            mode,
            true,
            tx,
            cancel,
        )
        .await?;
    }
    Ok(())
}

async fn advance_first_run(
    ctx: &FlowContext,
    action: crate::FirstRunAction,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<crate::FirstRunCheckpoint, CoreError> {
    use crate::first_run::FirstRunTransition as Transition;

    let checkpoint = ctx.store.load_first_run()?;
    let next = match action {
        crate::FirstRunAction::ConfirmLegibility(reading) => {
            crate::first_run::transition(&checkpoint, Transition::ConfirmLegibility(reading))?
        }
        crate::FirstRunAction::DecideImport(decision) => {
            crate::first_run::transition(&checkpoint, Transition::DecideImport(decision))?
        }
        crate::FirstRunAction::SaveAccount(input) => {
            let steam_client = installed_steam_client(input.kind);
            let choice = crate::AccountChoice {
                square_enix_id: input.square_enix_id.clone(),
                kind: input.kind,
                never_save_password: input.never_save_password,
                steam_client,
            };
            let account = account_from_first_run(&input);
            let next = crate::first_run::transition(
                &checkpoint,
                Transition::SaveAccount {
                    choice,
                    account_id: account.id,
                },
            )?;
            ctx.store.save_account(&account)?;
            next
        }
        crate::FirstRunAction::InspectGame { path } => {
            let candidate = inspect_first_run_game(path).await;
            let mut candidates = checkpoint.game_candidates.clone();
            candidates.retain(|known| known.path != candidate.path);
            candidates.push(candidate);
            crate::first_run::transition(&checkpoint, Transition::RecordGameCandidates(candidates))?
        }
        crate::FirstRunAction::SelectExistingGame { path } => {
            let candidate = checkpoint
                .game_candidates
                .iter()
                .find(|candidate| candidate.path == path)
                .ok_or_else(|| crate::FirstRunTransitionError::UnknownGameCandidate {
                    path: path.clone(),
                })?;
            let state = match candidate.state {
                crate::GameCandidateState::Current { .. } => crate::ExistingGameState::Current,
                crate::GameCandidateState::NeedsUpdate(reading) => {
                    crate::ExistingGameState::NeedsUpdate(reading)
                }
                crate::GameCandidateState::Installed { .. } => {
                    crate::ExistingGameState::UpdateUnknown
                }
                crate::GameCandidateState::NotAGame
                | crate::GameCandidateState::Unreadable { .. } => {
                    return Err(
                        crate::FirstRunTransitionError::UnusableGameCandidate { path }.into(),
                    );
                }
            };
            select_first_run_game(
                ctx,
                &checkpoint,
                crate::GameChoice::Existing { path, state },
            )?
        }
        crate::FirstRunAction::SelectInstallLocation { path } => select_first_run_game(
            ctx,
            &checkpoint,
            crate::GameChoice::Install {
                path,
                approximate_bytes: None,
                exact_download_bytes: None,
            },
        )?,
        crate::FirstRunAction::SelectCredential(credential) => {
            let next = crate::first_run::transition(
                &checkpoint,
                Transition::SelectCredential(credential),
            )?;
            let mut settings = ctx.store.load_settings()?;
            settings.secret_backend = match credential {
                crate::CredentialChoice::SaveIn(crate::CredentialBackend::EncryptedFile) => {
                    crate::SecretBackend::EncryptedFile
                }
                crate::CredentialChoice::SaveIn(
                    crate::CredentialBackend::SecretService
                    | crate::CredentialBackend::WindowsCredentialManager,
                ) => crate::SecretBackend::Platform,
                crate::CredentialChoice::DoNotSave => crate::SecretBackend::Nothing,
            };
            ctx.store.save_settings(&settings)?;
            next
        }
        crate::FirstRunAction::SelectRunner(runner) => {
            let selected_runner = runner.clone();
            crate::first_run::validate_runner_selection(&checkpoint, &selected_runner)?;
            let mut next = checkpoint.clone();
            materialize_first_run_identities(ctx, &mut next)?;
            let profile_id = next.profile_id.ok_or_else(|| CoreError::Init {
                detail: "first-run profile identity is missing".to_owned(),
            })?;
            let mut profile = ctx.store.load_profile(profile_id)?;
            profile.runner = match &selected_runner {
                crate::FirstRunRunnerSelection::Managed { name, version } => {
                    crate::RunnerSelection::Managed {
                        name: name.clone(),
                        version: version.clone(),
                    }
                }
            };
            ctx.store.save_profile(&profile)?;
            match create_prefix(ctx, &profile, tx, cancel).await {
                Ok(()) => crate::first_run::transition(
                    &next,
                    Transition::FinishRunnerAndPrefix(crate::RunnerAndPrefixChoice {
                        runner,
                        prefix: crate::PrefixOutcome::Ready,
                    }),
                )?,
                Err(error) if is_cancellation(&error) => return Err(error),
                Err(error) => {
                    next.prefix_failure = Some(crate::PrefixFailure {
                        runner,
                        code: error.code().to_owned(),
                    });
                    crate::first_run::refresh_position(&mut next);
                    next
                }
            }
        }
        crate::FirstRunAction::ContinueWithoutPrefix => {
            let failure = checkpoint
                .prefix_failure
                .clone()
                .ok_or(crate::FirstRunTransitionError::NoFailedPrefixAttempt)?;
            crate::first_run::transition(
                &checkpoint,
                Transition::FinishRunnerAndPrefix(crate::RunnerAndPrefixChoice {
                    runner: failure.runner,
                    prefix: crate::PrefixOutcome::ContinueWithoutPrefix { code: failure.code },
                }),
            )?
        }
        crate::FirstRunAction::StartReady => {
            let action = crate::ready_action(&checkpoint).ok_or_else(|| CoreError::Init {
                detail: "first-run ready action is unavailable".to_owned(),
            })?;
            crate::first_run::transition(&checkpoint, Transition::StartReady(action))?
        }
    };
    let mut next = next;
    materialize_first_run_identities(ctx, &mut next)?;
    ctx.store.save_first_run(&next)?;
    Ok(next)
}

async fn inspect_first_run_game(path: std::path::PathBuf) -> crate::GameCandidate {
    let failed_path = path.clone();
    tokio::task::spawn_blocking(move || {
        let state = match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {
                match sqex_proto::VersionReport::from_install(
                    &sqex_proto::InstallPaths::new(&path),
                    // Expansion entitlement is learned only after authentication. Base and boot
                    // versions are enough to recognize an installation without inventing it.
                    0,
                ) {
                    Ok(_) => crate::GameCandidateState::Installed {
                        installed_bytes: directory_bytes(&path),
                    },
                    Err(_) => crate::GameCandidateState::NotAGame,
                }
            }
            Ok(_) => crate::GameCandidateState::NotAGame,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::GameCandidateState::NotAGame
            }
            Err(_) => crate::GameCandidateState::Unreadable {
                code: "game-candidate-unreadable".to_owned(),
            },
        };
        crate::GameCandidate { path, state }
    })
    .await
    .unwrap_or(crate::GameCandidate {
        path: failed_path,
        state: crate::GameCandidateState::Unreadable {
            code: "game-candidate-task-failed".to_owned(),
        },
    })
}

fn directory_bytes(root: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file()
                && let Ok(metadata) = entry.metadata()
            {
                total = total.saturating_add(metadata.len());
            }
        }
    }
    total
}

fn installed_steam_client(kind: crate::FirstRunAccountKind) -> crate::SteamClientReading {
    if kind != crate::FirstRunAccountKind::Steam {
        return crate::SteamClientReading::NotRequired;
    }
    #[cfg(unix)]
    if !crate::steam_installs().is_empty() {
        return crate::SteamClientReading::Present;
    }
    crate::SteamClientReading::Missing
}

fn account_from_first_run(input: &crate::FirstRunAccountInput) -> crate::Account {
    account_from_first_run_choice(&crate::AccountChoice {
        square_enix_id: input.square_enix_id.clone(),
        kind: input.kind,
        never_save_password: input.never_save_password,
        steam_client: installed_steam_client(input.kind),
    })
}

fn account_from_first_run_choice(choice: &crate::AccountChoice) -> crate::Account {
    let kind = match choice.kind {
        crate::FirstRunAccountKind::Standard => crate::AccountKind::Standard,
        crate::FirstRunAccountKind::Steam => crate::AccountKind::Steam {
            app_id: crate::STEAM_APP_ID,
        },
        crate::FirstRunAccountKind::FreeTrial => crate::AccountKind::FreeTrial,
    };
    let mut account = crate::Account::new(&choice.square_enix_id, kind);
    account.never_store = choice.never_save_password;
    account
}

fn materialize_first_run_identities(
    ctx: &FlowContext,
    checkpoint: &mut crate::FirstRunCheckpoint,
) -> Result<(), CoreError> {
    if checkpoint.account_id.is_none()
        && let Some(choice) = checkpoint.account.as_ref()
    {
        let expected = account_from_first_run_choice(choice);
        let mut matches = ctx
            .store
            .list_accounts()?
            .into_iter()
            .filter(|account| {
                account.sqex_id == expected.sqex_id
                    && account.kind == expected.kind
                    && account.never_store == expected.never_store
            })
            .collect::<Vec<_>>();
        matches.sort_by_key(|account| account.id);
        let existing = matches.into_iter().next();
        let is_new = existing.is_none();
        let account = existing.unwrap_or(expected);
        if is_new {
            ctx.store.save_account(&account)?;
        }
        checkpoint.account_id = Some(account.id);
    }

    if checkpoint.profile_id.is_none()
        && let (Some(account_id), Some(choice), Some(account)) = (
            checkpoint.account_id,
            checkpoint.game.as_ref(),
            checkpoint.account.as_ref(),
        )
    {
        let game_path = match choice {
            crate::GameChoice::Existing { path, .. } | crate::GameChoice::Install { path, .. } => {
                path
            }
        };
        let mut matches = ctx
            .store
            .list_profiles()?
            .into_iter()
            .filter(|profile| profile.account == account_id && profile.game_path == *game_path)
            .collect::<Vec<_>>();
        matches.sort_by_key(|profile| profile.id);
        let existing = matches.into_iter().next();
        let is_new = existing.is_none();
        let profile = existing.unwrap_or_else(|| {
            crate::Profile::new(
                &account.square_enix_id,
                account_id,
                game_path.clone(),
                first_run_runner(checkpoint),
            )
        });
        if is_new {
            ctx.store.save_profile(&profile)?;
        }
        checkpoint.profile_id = Some(profile.id);
    }
    Ok(())
}

/// The runner a profile made during setup starts with: the catalog's recommended row when setup has
/// read the catalog already, and none otherwise. The runner step replaces it either way.
fn first_run_runner(checkpoint: &crate::FirstRunCheckpoint) -> crate::RunnerSelection {
    checkpoint
        .runners
        .iter()
        .find(|reading| reading.recommended && reading.available)
        .map_or(crate::RunnerSelection::Unchosen, |reading| {
            match &reading.selection {
                crate::FirstRunRunnerSelection::Managed { name, version } => {
                    crate::RunnerSelection::Managed {
                        name: name.clone(),
                        version: version.clone(),
                    }
                }
            }
        })
}

fn select_first_run_game(
    ctx: &FlowContext,
    checkpoint: &crate::FirstRunCheckpoint,
    choice: crate::GameChoice,
) -> Result<crate::FirstRunCheckpoint, CoreError> {
    // Run the reducer first so an invalid path or out-of-order action cannot create model rows.
    crate::first_run::transition(
        checkpoint,
        crate::first_run::FirstRunTransition::SelectGame {
            choice: choice.clone(),
            profile_id: uuid::Uuid::nil(),
        },
    )?;
    let mut checkpoint = checkpoint.clone();
    materialize_first_run_identities(ctx, &mut checkpoint)?;
    let account = checkpoint.account.as_ref().ok_or_else(|| CoreError::Init {
        detail: "first-run account is missing".to_owned(),
    })?;
    let account_id = checkpoint.account_id.ok_or_else(|| CoreError::Init {
        detail: "first-run account identity is missing".to_owned(),
    })?;
    let path = match &choice {
        crate::GameChoice::Existing { path, .. } | crate::GameChoice::Install { path, .. } => {
            path.clone()
        }
    };
    let mut matches = ctx
        .store
        .list_profiles()?
        .into_iter()
        .filter(|profile| profile.account == account_id && profile.game_path == path)
        .collect::<Vec<_>>();
    matches.sort_by_key(|profile| profile.id);
    let profile = matches.into_iter().next().unwrap_or_else(|| {
        crate::Profile::new(
            &account.square_enix_id,
            account_id,
            path,
            first_run_runner(&checkpoint),
        )
    });
    let next = crate::first_run::transition(
        &checkpoint,
        crate::first_run::FirstRunTransition::SelectGame {
            choice,
            profile_id: profile.id,
        },
    )?;
    ctx.store.save_profile(&profile)?;
    Ok(next)
}

fn import_xivlauncher(
    ctx: &FlowContext,
    command: ImportXivLauncher,
    tx: &UnboundedSender<Event>,
) -> Result<(), CoreError> {
    let data = match command {
        ImportXivLauncher::Scan(path) => ImportData::Scan(crate::xiv_import::scan(path)?),
        ImportXivLauncher::Apply(plan) => {
            ImportData::Applied(crate::xiv_import::apply(&ctx.store, &plan)?)
        }
    };
    let _ = tx.send(Event::Import(data));
    Ok(())
}

async fn support_bundle(
    ctx: &FlowContext,
    profile: Option<Uuid>,
    facts: Vec<(String, String)>,
    tx: &UnboundedSender<Event>,
) -> Result<(), CoreError> {
    let profiles = ctx.store.list_profiles()?;
    let settings = ctx.store.load_settings()?;
    let system = crate::composition::system_report_input(&ctx.store, &ctx.prefixes_dir, profile)?;
    let caller_facts = crate::ValidatedCallerFacts::new(facts);
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let archive = crate::assemble_support_archive(&crate::support::SupportBundleInput {
        profiles: &profiles,
        settings: &settings,
        system: &system,
        logs: &[],
        caller_facts: &caller_facts,
        home: home.as_deref(),
    })?;
    let bytes = crate::encode_support_bundle(&archive)?;
    let _ = tx.send(Event::SupportBundle(SupportBundleData::new(bytes)));
    Ok(())
}

/// Fetch display-only launcher data. Waiting on a closed gate is core-owned so every shell gets the
/// same cadence and cancellation behavior.
async fn frontier(
    ctx: &FlowContext,
    query: FrontierQuery,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let settings = ctx.store.load_settings()?;
    let language = frontier_language(&settings.language);
    let context = FrontierContext {
        client: ClientContext {
            computer_id: &ctx.computer_id,
            language,
            accept_language: "ja",
            referer_template: "https://launcher.finalfantasyxiv.com/v700/?rc_lang={lang}&time={time}",
        },
    };
    match query {
        FrontierQuery::News => {
            let rows = fetch_news(&*ctx.transport, &context, &host::launcher_time_now()).await?;
            let data = NewsData {
                news: rows
                    .news
                    .into_iter()
                    .map(|row| news_row(&ctx.frontier, row))
                    .collect(),
                topics: rows
                    .topics
                    .into_iter()
                    .map(|row| news_row(&ctx.frontier, row))
                    .collect(),
                pinned: rows
                    .pinned
                    .into_iter()
                    .map(|row| news_row(&ctx.frontier, row))
                    .collect(),
            };
            let _ = tx.send(Event::Frontier(FrontierData::News(data)));
        }
        FrontierQuery::Gate { wait } => loop {
            let status =
                check_gate_status(&*ctx.transport, &context, &host::launcher_time_now()).await?;
            let open = status.status;
            let _ = tx.send(Event::Frontier(FrontierData::Gate(GateData {
                open,
                messages: status.message,
                news: status.news,
            })));
            if open || !wait {
                break;
            }
            tokio::select! {
                () = cancel.cancelled() => break,
                () = tokio::time::sleep(Duration::from_secs(settings.frontier_poll_seconds.max(1))) => {}
            }
        },
        FrontierQuery::Banners => {
            let rows =
                sqex_proto::fetch_banners(&*ctx.transport, &context, &host::launcher_time_now())
                    .await?;
            let rows = ctx.frontier.cache_banners(rows.banner, cancel).await;
            let _ = tx.send(Event::Frontier(FrontierData::Banners(rows)));
        }
    }
    Ok(())
}

fn news_row(frontier: &crate::frontier::FrontierAssets, row: sqex_proto::Headline) -> NewsRow {
    NewsRow {
        id: frontier.register_link(&row.url).unwrap_or_default(),
        date: row.date,
        title: row.title,
        tag: row.tag,
    }
}

fn frontier_language(language: &str) -> &str {
    match language {
        "en" => "en-us",
        "ja" => "ja",
        "de" => "de",
        "fr" => "fr",
        other => other,
    }
}

fn observe_and_forward(
    event: Event,
    outward: &UnboundedSender<Event>,
    store: &Store,
    profile: Option<Uuid>,
    saw_error: &mut bool,
    saw_cancelled: &mut bool,
) {
    match &event {
        Event::Error(_) => *saw_error = true,
        Event::State(FlowState::Cancelled) => *saw_cancelled = true,
        _ => {}
    }
    if let Some(profile) = profile
        && let Err(error) = observe_status(store, profile, &event)
    {
        *saw_error = true;
        let _ = outward.send(Event::Error(error.into()));
    }
    let _ = outward.send(event);
}

fn observe_status(store: &Store, profile: Uuid, event: &Event) -> Result<(), StoreError> {
    use FlowState as State;

    let disposition = match event {
        Event::State(State::NeedsPassword) => Some(StoredDisposition::NeedsPassword),
        Event::State(State::NeedsOtp) => Some(StoredDisposition::NeedsOtp),
        Event::State(State::NeedsTerms) => Some(StoredDisposition::NeedsTerms),
        Event::State(State::NoService) => Some(StoredDisposition::NoService),
        Event::State(State::NeedsLogin) => Some(StoredDisposition::NeedsLogin),
        Event::State(State::NeedsBootPatch) => Some(StoredDisposition::NeedsBootPatch),
        Event::State(State::PatchesPending { .. }) => Some(StoredDisposition::PatchesPending),
        Event::State(State::VersionNotServiced) => Some(StoredDisposition::VersionNotServiced),
        Event::State(State::Cancelled) => Some(StoredDisposition::Cancelled),
        Event::State(State::Running | State::Detached | State::Exited) => {
            Some(StoredDisposition::Current)
        }
        Event::Error(error) => Some(StoredDisposition::Failed {
            code: crate::StableCode::code(error).to_owned(),
        }),
        Event::State(
            State::WaitingForOtpWindow { .. }
            | State::WaitingForPushedCode { .. }
            | State::PushedCodeReceived { .. }
            | State::BackingUp
            | State::PreparingPrefix
            | State::Patching
            | State::Repairing
            | State::CheckingPrefix
            | State::NoPrefix
            | State::FixingPrefix
            | State::RecreatingPrefix
            | State::WaitingForGame
            | State::Launching
            | State::SupervisingAddons,
        )
        | Event::Progress(_)
        | Event::Patch(_)
        | Event::Addon(_)
        | Event::Setup(_)
        | Event::Frontier(_)
        | Event::FirstRun(_)
        | Event::Import(_)
        | Event::SupportBundle(_)
        | Event::Prefix(_)
        | Event::Notice(_)
        | Event::LaunchProgramExited(_)
        | Event::Outcome(_) => None,
    };
    let Some(disposition) = disposition else {
        return Ok(());
    };
    let mut status = store.load_status(profile)?.unwrap_or_default();
    status.disposition = disposition;
    if matches!(status.disposition, StoredDisposition::Current) {
        status.pending = None;
    }
    store.save_status(profile, &status)
}

/// Whether `error` is the run stopping because it was asked to, rather than something going wrong.
///
/// Each subsystem spells cancellation in its own taxonomy, so the reading is per-variant rather than a
/// query on the token: a run can be cancelled and still fail for an unrelated reason first, and that
/// failure is the one worth reporting.
///
/// The one that spells it a single way is read here. The other two spell it several ways each and
/// answer for themselves, because restating their lists here is how one of them gets missed: the
/// runtime has four spellings (a stopped download, a `wineboot` the token interrupted, a setup program
/// killed mid-run, a wait for the game that gave up because it was asked to), and a first run spends
/// most of its time creating a prefix, so the one it would cost is the one a user is most likely to
/// stop. The addon layer has two, for the same shape of reason.
///
/// There is no arm for a bare [`CoreError::Fetch`]. Every download a command makes belongs to a
/// subsystem and arrives in that subsystem's taxonomy; the one place fetch's own error reaches this
/// type unwrapped is building the HTTP client while a [`FlowContext`] is assembled, which happens
/// before there is a command to stop.
fn is_cancellation(error: &CoreError) -> bool {
    match error {
        CoreError::Patch(error)
            if matches!(error.as_ref(), apogee_patcher::PatchError::Cancelled) =>
        {
            true
        }
        CoreError::Runtime(error) => error.is_cancellation(),
        CoreError::Addons(error) => error.is_cancellation(),
        _ => false,
    }
}

/// Authenticate and register once, narrating the resulting disposition. Does not patch or launch: a
/// pending boot patch, pending game patches, or an unserviced version surface as [`FlowState`]s the
/// shell reads; a current game caches its session. (Patching is [`Command::PatchAndPlay`]'s job.)
async fn login(
    ctx: &FlowContext,
    profile_id: Uuid,
    password: PasswordSource,
    otp: OtpSource,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let (profile, account) = resolve(ctx, profile_id)?;
    let Some(password) = resolve_password(ctx, &account, password, tx).await? else {
        return Ok(());
    };
    let Some(auth) = authenticate(ctx, &profile, &account, password, otp, tx, cancel).await? else {
        return Ok(());
    };
    let report = build_report(InstallMode::Update, &profile.game_path, auth.max_expansion)?;
    match register_session(&*ctx.transport, &auth, &report).await? {
        Registration::NeedsBootPatch => emit(tx, FlowState::NeedsBootPatch),
        Registration::VersionNotServiced => emit(tx, FlowState::VersionNotServiced),
        Registration::Registered {
            unique_id,
            pending_patches,
        } => {
            if pending_patches.is_empty() {
                let session = build_session(ctx, &auth, &report, unique_id.expose());
                keep_session(ctx, &profile, &session)?;
                record_current(ctx, profile.id)?;
            } else {
                record_pending(ctx, profile.id, &pending_patches, None)?;
                let (count, bytes) = summarize(&pending_patches);
                emit(tx, FlowState::PatchesPending { count, bytes });
            }
        }
    }
    Ok(())
}

/// Bring the install current (applying any pending patches), then optionally launch.
///
/// `mode` selects an ordinary update or an install-from-nothing; `launch` distinguishes the play
/// flows (`PatchAndPlay`, `Install`) from the patch-only flow (`Patch`). The session-cache fast path
/// applies only to an updating play: a still-valid cached session means the install is current, so a
/// launch skips authentication and patching entirely.
#[allow(clippy::too_many_arguments)]
async fn play(
    ctx: &FlowContext,
    profile_id: Uuid,
    password: PasswordSource,
    otp: OtpSource,
    mode: InstallMode,
    launch: bool,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let (profile, account) = resolve(ctx, profile_id)?;
    // Refused before anything is asked of the user: signing in and patching for a launch that cannot
    // start would spend a one-time code and a download on nothing.
    if launch {
        crate::launch::managed_runner(&profile)?;
    }
    drop_session_at_rest(ctx, &profile)?;
    if mode == InstallMode::Update
        && launch
        && let Some(session) = valid_cached_session(ctx, &profile)?
    {
        return launch_game(ctx, &profile, &account, &session, tx, cancel).await;
    }
    let Some(password) = resolve_password(ctx, &account, password, tx).await? else {
        return Ok(());
    };
    let Some(auth) = authenticate(ctx, &profile, &account, password, otp, tx, cancel).await? else {
        return Ok(());
    };
    let Some(session) = patch_to_current(ctx, &profile, &auth, mode, tx, cancel).await? else {
        return Ok(());
    };
    if launch {
        launch_game(ctx, &profile, &account, &session, tx, cancel).await?;
    }
    Ok(())
}

/// Resolve a shell's write-only password choice without exposing a read API on [`crate::Core`].
async fn resolve_password(
    ctx: &FlowContext,
    account: &Account,
    source: PasswordSource,
    tx: &UnboundedSender<Event>,
) -> Result<Option<Secret>, CoreError> {
    match source {
        PasswordSource::Provided(password) => Ok(Some(password)),
        PasswordSource::Stored => {
            let store = Arc::clone(&ctx.secrets);
            let account = account.id;
            let stored =
                tokio::task::spawn_blocking(move || store.get(account, SecretKind::Password))
                    .await
                    .map_err(|error| CoreError::Init {
                        detail: format!("credential read task failed: {error}"),
                    })??;
            match stored {
                Some(password) => Ok(Some(password)),
                None => {
                    emit(tx, FlowState::NeedsPassword);
                    Ok(None)
                }
            }
        }
    }
}

/// Bring the prefix's driver cache up to the installed driver, off the async path: reading the
/// driver's version and emptying a cache after a driver change are both blocking, and the second can
/// take seconds. No failure here stops the launch; the driver falls back to its default cache.
async fn prepare_driver_cache(
    prefix: std::path::PathBuf,
    driver_version: crate::launch::driver_cache::DriverVersionSource,
) -> Option<std::path::PathBuf> {
    let prepared = tokio::task::spawn_blocking(move || {
        crate::launch::driver_cache::prepare(&prefix, driver_version().as_deref())
    })
    .await;
    match prepared {
        Ok(root) => root,
        Err(error) => {
            tracing::warn!(%error, "driver cache task failed; launching without it");
            None
        }
    }
}

/// Verify the profile's install against its signed block indexes and re-fetch only the broken ranges.
/// A repo named in `local_indexes` reads that `.apzi` instead of resolving through the hosted
/// catalog; the rest resolve as always.
async fn repair(
    ctx: &FlowContext,
    profile_id: Uuid,
    local_indexes: Vec<(Repo, PathBuf)>,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let (profile, _account) = resolve(ctx, profile_id)?;
    let mut repos = installed_repos(&profile.game_path);
    if repos.is_empty() {
        return Err(CoreError::Repair {
            detail: "no installed repositories to verify".to_owned(),
        });
    }
    // Attach each override to the installed repo it names. An override for a repo that is not
    // installed is refused loud: silently dropping it would leave that repo resolving through the
    // catalog the caller was steering around, which is exactly the wrong thing when the catalog
    // host is the reason the override was passed.
    for (repo, path) in local_indexes {
        match repos.iter_mut().find(|plan| plan.repo == repo) {
            Some(plan) => plan.index_override = Some(path),
            None => {
                return Err(CoreError::Repair {
                    detail: format!(
                        "a local index was given for {repo:?}, but it is not installed"
                    ),
                });
            }
        }
    }
    emit(tx, FlowState::Repairing);
    let plan = RepairPlan {
        game_root: profile.game_path.clone(),
        repos,
    };
    let outcome = ctx.patch.repair(plan, cancel, tx).await?;
    tracing::debug!(
        repos = outcome.repos.len(),
        bytes = outcome.bytes_refetched,
        quarantined = outcome.quarantined.len(),
        "repair complete"
    );
    Ok(())
}

/// Launch from a still-valid cached session, or narrate that a login is needed first.
async fn launch_cached(
    ctx: &FlowContext,
    profile_id: Uuid,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let (profile, account) = resolve(ctx, profile_id)?;
    // A runner it cannot launch outranks a missing session: signing in would not make it startable.
    crate::launch::managed_runner(&profile)?;
    drop_session_at_rest(ctx, &profile)?;
    match valid_cached_session(ctx, &profile)? {
        Some(session) => launch_game(ctx, &profile, &account, &session, tx, cancel).await,
        None => {
            emit(tx, FlowState::NeedsLogin);
            Ok(())
        }
    }
}

/// The authenticate step (OTP gate → login-status gate → OAuth submit → terms/service gates). Returns
/// the completed login, or `None` when a disposition (needs-otp/terms/service/cancelled) was narrated
/// and the flow should stop.
#[allow(clippy::too_many_arguments)]
async fn authenticate(
    ctx: &FlowContext,
    profile: &Profile,
    account: &Account,
    password: Secret,
    otp: OtpSource,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<Option<Authenticated>, CoreError> {
    // Where this login's code comes from, decided once. The three places that used to ask separately
    // could disagree, and the precedence between a stored secret and the listener was an emergent
    // property of two guards rather than something written down.
    //
    // The secret is read here, before any request, because that read is the one that raises the
    // platform's unlock prompt and a prompt lasts as long as the user takes to notice it. The code
    // itself cannot be derived yet: which thirty-second window to sign for is decided by the login
    // server's clock, and that arrives with the top page below. So the read happens here and the
    // derivation happens there, with nothing in between that can sit on a human.
    let sourcing = if !account.use_otp {
        Sourcing::None
    } else {
        match &otp {
            OtpSource::Totp => match ctx.otp.prepare(account.id).await {
                Ok(prepared) => Sourcing::Generate(prepared),
                // Nothing stored to derive from. The answer is to type a code or to import a secret,
                // neither of which the login server has anything to do with, so it is not asked.
                Err(OtpError::NoSecret) => {
                    emit(tx, FlowState::NeedsOtp);
                    return Ok(None);
                }
                Err(err) => return Err(err.into()),
            },
            OtpSource::Listener => Sourcing::Push,
            // Borrowed out of what holds it rather than copied out, so the erased buffer stays the
            // only one this process holds.
            OtpSource::Manual(code) if !code.is_empty() => Sourcing::Typed(
                std::str::from_utf8(code.expose()).map_err(|_| CoreError::InvalidCredential)?,
            ),
            // An account that owes a code and has no way to produce one is answered before anything
            // is sent. The wildcard also covers a variant this crate has not been rebuilt against,
            // since the source enum is non-exhaustive from here.
            _ => {
                emit(tx, FlowState::NeedsOtp);
                return Ok(None);
            }
        }
    };
    let (prepared, typed, wants_push) = match sourcing {
        Sourcing::None => (None, None, false),
        Sourcing::Generate(prepared) => (Some(prepared), None, false),
        Sourcing::Push => (None, None, true),
        Sourcing::Typed(code) => (None, Some(code), false),
    };

    let password =
        std::str::from_utf8(password.expose()).map_err(|_| CoreError::InvalidCredential)?;

    let now = host::launcher_time_now();

    // Pre-flight: the login server must be open.
    if !check_login_status(&*ctx.transport, &frontier_context(ctx), &now)
        .await?
        .status
    {
        emit(tx, FlowState::NoService);
        return Ok(None);
    }

    // The listener's wait sits here, between the gate that can say the servers are closed and the
    // request that starts a login it would otherwise sit on top of.
    //
    // This inverts the rule the generated code follows, and the inversion is the point. A pushed code
    // needs no clock at all: it is derived on the phone, against the phone's clock, and arrives whole.
    // So the force that pulls the derivation *after* the top page does not act on it, while the force
    // that pushes an unbounded human wait *earlier* acts at full strength, and harder than on anything
    // else in this function. This is the longest wait in the launcher (fetch the phone, unlock it,
    // open the app, tap), and held after the page it would sit on a server-issued form nonce whose
    // lifetime is not ours to measure and on a keep-alive connection the server may reap.
    //
    // Not before the maintenance gate either. That gate is one small request and the only thing here
    // that can say the servers are down before credentials move; making someone walk to their phone
    // and only then hear that the login server is closed is the worst ordering available. And a login
    // stopped at that gate is not a login awaiting a code, so binding ahead of it would open a port on
    // the network for a login that is about to be abandoned.
    let pushed: Option<Code> = if wants_push {
        // Propagated rather than defaulted, which is the opposite of how every other settings read on
        // this path behaves, and deliberately: this is the only one that decides how far onto the
        // network something opens. Defaulting turns an unreadable file into a wildcard bind with no
        // pin, which is strictly wider than whatever the user configured, and the state a shell
        // renders carries only the port so nothing would look different.
        let settings = ctx.store.load_settings()?;
        let companions = crate::program::companions_configured(profile);
        match wait_for_push(&settings.otp_listener, companions, tx, cancel).await? {
            Some(code) => Some(code),
            None => return Ok(None),
        }
    } else {
        None
    };

    // OAuth.
    let oauth = oauth_context(ctx, oauth_region(profile.launch.region));
    let flow = begin_login(
        &*ctx.transport,
        &oauth,
        &now,
        login_kind(ctx, account).await?,
    )
    .await?;
    // Read first thing, so what the offset measures is the moment the page landed rather than the
    // moment the code got around to being derived.
    let arrived = SystemTime::now();

    // A generated code is owned for the rest of the call, so `Credentials::otp` can borrow it across
    // the submit await exactly as it borrows a typed one.
    let minted: Option<Code> = match prepared {
        Some(prepared) => {
            let skew = server_skew(&flow, arrived, tx);
            let minted = prepared.mint(skew)?;
            // The key has done its work, and what follows can sit on a wall-clock wait of most of two
            // minutes. Erased here rather than at the end of the arm, so nothing holds it across one.
            drop(prepared);
            match hold_for(minted, tx, cancel).await {
                // A run stopped while it held for the next window, which the hold has narrated.
                None => return Ok(None),
                code => code,
            }
        }
        None => None,
    };
    // Mutually exclusive by construction: one comes from the listener arm and the other from the
    // stored-secret arm, and the classification above picks exactly one. The ordering here is
    // documentation of that, not a policy anything can reach.
    let otp_code = match (&pushed, &minted) {
        (Some(code), _) | (_, Some(code)) => Some(code.expose()),
        _ => typed,
    };

    let submitted = flow
        .submit(Credentials {
            sqexid: &account.sqex_id,
            password,
            otp: otp_code,
        })
        .await;
    // Recorded whichever way the submit went. The login server has seen the code either way, and it
    // is the server's replay rule this guards against, not our own success.
    //
    // A pushed code is deliberately not recorded, and the omission looks like a bug without this
    // sentence. What the guard is read by is the mint, and an account whose codes arrive from a phone
    // never mints: recording would cost an entry per login that nothing would ever consult, and the
    // phone's own generator is what avoids the repeat.
    if let Some(code) = &minted {
        ctx.otp.submitted(account.id, code);
    }
    let auth = submitted?;
    if !auth.terms_accepted {
        emit(tx, FlowState::NeedsTerms);
        return Ok(None);
    }
    if !auth.playable {
        emit(tx, FlowState::NoService);
        return Ok(None);
    }
    Ok(Some(auth))
}

/// The correction this login's code is derived against, measured from the page that has just
/// answered.
///
/// [`ClockSkew::NONE`] whenever the reading is not there to be had: no `Date` header, a transport
/// that did not surface it, or a stamp in a form the protocol crate does not read. All three answer
/// the same way, which is the way this behaved before there was anything to correct against, so an
/// unreadable stamp costs the correction and never the login.
///
/// A drift worth mentioning is mentioned once, here, rather than where it is applied: the code that
/// goes on the wire is right either way, and what the user can act on is the clock.
///
/// The reading is taken at face value, with no bound on how far it may move the window. That is a
/// decision and not an oversight: the correction exists because this host's clock can be arbitrarily
/// wrong, so any bound narrow enough to catch a bad reading also refuses the days-out drift the whole
/// thing is for. It means whoever answers the top page chooses which window this login's code is
/// derived for, which is only reachable by terminating the TLS to the login server, and anyone there
/// is already reading the password out of the submit that follows. What it costs is that a code
/// intercepted there stops being a thing usable for thirty seconds and becomes one usable at a moment
/// that party picked.
fn server_skew(
    flow: &sqex_proto::LoginFlow<'_>,
    arrived: SystemTime,
    tx: &UnboundedSender<Event>,
) -> ClockSkew {
    // A stamp naming an instant before the epoch is a broken header rather than a clock: no code is
    // defined for it, so correcting against it would fail a login that was about to work. It is
    // discarded with the unreadable ones, which is the rule that keeps a bad stamp from costing more
    // than the correction.
    let Some(server) = flow
        .server_time()
        .filter(|at| *at >= SystemTime::UNIX_EPOCH)
    else {
        tracing::debug!("the login page carried no usable clock; using this host's");
        return ClockSkew::NONE;
    };
    let skew = ClockSkew::between(server, arrived);
    if skew.is_advisory() {
        tracing::warn!(
            seconds = skew.seconds(),
            "this host's clock disagrees with the login server's"
        );
        let _ = tx.send(Event::Notice(Notice::ClockSkew {
            seconds: skew.seconds(),
        }));
    }
    skew
}

/// Hold out whatever wait the mint asked for, then hand the code over. `None` is a run stopped while
/// it held, which this narrates.
///
/// The wait is the library's answer rather than its own sleep, because only this side holds the
/// runtime, the event channel and the token; it is bounded by the windows the mint steps over.
///
/// It is spent with the login page already fetched, which is the price of deriving against the
/// server's clock: the page cannot say what time it is until it has been asked for. The page is an
/// HTML form a person fills in by hand, so what it carries outlives a wait bounded by four
/// thirty-second windows by a wide margin, and the common wait is the three seconds a code needs to
/// survive the submit.
async fn hold_for(
    minted: Minted,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Option<Code> {
    let wait = minted.wait();
    if !wait.is_zero() {
        emit(
            tx,
            FlowState::WaitingForOtpWindow {
                seconds: wait.as_secs(),
            },
        );
        // The only wall-clock wait in a login, and the one moment a shell tells a user to sit still,
        // so it is the moment cancel gets pressed. A sleep that ignored the token would go on to log
        // in and cache a session for a run that was stopped.
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = cancel.cancelled() => {
                emit(tx, FlowState::Cancelled);
                return None;
            }
        }
    }
    Some(minted.into_code())
}

/// Where this login's one-time code comes from, decided once.
///
/// The arms are in precedence order, and that is where the arbitration lives: when an account has both
/// a stored secret and the listener configured, the secret wins. A shell already picks exactly one
/// source, so this is re-checking rather than choosing, but re-checking costs nothing and closes the
/// gap for a shell that gets it wrong.
enum Sourcing<'a> {
    /// The account owes no code.
    None,
    /// The stored secret, read and waiting for the login server's clock.
    Generate(Prepared),
    /// A companion will push one to the local listener.
    Push,
    /// A code the user typed, borrowed out of what holds it.
    Typed(&'a str),
}

/// Take the port, narrate the wait, and hand back the code a companion pushed.
///
/// `Ok(None)` when a disposition was already narrated and the flow should stop, matching
/// [`hold_for`]. The listener is consumed by its own wait, so the port is gone on every path out of
/// here including the error paths and including a cancel: there is no drop to remember and no early
/// return to audit.
///
/// `companions` is whether a companion is configured on the profile logging in. A companion runs
/// with the launcher's access on this machine, so it can reach a listener that admits any source,
/// or take its port first; with one configured, a listener that is not pinned to a source is not
/// opened, and the code is asked for instead.
async fn wait_for_push(
    settings: &ListenerSettings,
    companions: bool,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<Option<Code>, CoreError> {
    if companions && matches!(settings.sources, ListenerSources::Any) {
        let _ = tx.send(Event::Notice(Notice::PushedCodesNeedAPinnedSource));
        emit(tx, FlowState::NeedsOtp);
        return Ok(None);
    }
    let Some(cfg) = listener_config(settings) else {
        // A machine configured to admit nobody cannot receive a code, which is the same disposition
        // as an account with no way to produce one. Answered rather than bound: opening a port that
        // will refuse every connection is worse than not opening one.
        emit(tx, FlowState::NeedsOtp);
        return Ok(None);
    };
    let listener = match Listener::bind(cfg).await {
        Ok(listener) => listener,
        Err(err) => {
            // Whatever holds the port would receive a code pushed now. Said before the failure,
            // because the failure reads as "try again" and sending the code is the wrong retry.
            if let OtpError::ListenerBind { port } = &err {
                let _ = tx.send(Event::Notice(Notice::OtpPortHeld { port: *port }));
            }
            return Err(err.into());
        }
    };
    let port = listener.local_addr().port();
    let wait = Duration::from_secs(settings.wait_seconds);
    emit(
        tx,
        FlowState::WaitingForPushedCode {
            port,
            seconds: wait.as_secs(),
        },
    );

    // The longest wall-clock wait in a login, so it is the one most likely to be cancelled. There is
    // no token parameter on the wait itself: everything it starts, it owns, so losing this select
    // drops the future, which closes the socket and aborts every connection in flight.
    let received = tokio::select! {
        received = listener.wait_for_code(wait) => received,
        () = cancel.cancelled() => {
            emit(tx, FlowState::Cancelled);
            return Ok(None);
        }
    };

    match received {
        Ok(received) => {
            // The address and never the digits. This crate has the logger; the one that held the
            // bytes has none at all, which is what makes that rule structural rather than a habit.
            tracing::info!(
                from = %received.from(),
                "a one-time code arrived at the local listener"
            );
            if let Some(from) = received.limited() {
                let _ = tx.send(Event::Notice(Notice::OtpListenerFlood {
                    from,
                    refused: received.refused(),
                }));
            }
            emit(
                tx,
                FlowState::PushedCodeReceived {
                    from: received.from(),
                },
            );
            Ok(Some(received.into_code()))
        }
        // Nobody pushed one in time. The account still owes a code and the next action is the same as
        // every other way of owing one, so a shell that handles that handles this for free.
        Err(OtpError::Timeout) => {
            emit(tx, FlowState::NeedsOtp);
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}

/// Turn this machine's listener settings into a config, or nothing when it cannot receive a code.
///
/// `None` only for an allowlist that admits nobody, which a hand-edited file is the only way to reach:
/// an empty list, or one holding an address that means nothing without the interface it is on. Both
/// are fail-closed, and both say so without naming the addresses, which are the user's own network.
fn listener_config(settings: &ListenerSettings) -> Option<ListenerConfig> {
    let allow = match &settings.sources {
        ListenerSources::Any => SourceFilter::Any,
        ListenerSources::Only { addresses } => {
            let Some((first, rest)) = addresses.split_first() else {
                tracing::warn!("the one-time-code listener is pinned to no addresses at all");
                return None;
            };
            let Some(filter) = SourceFilter::only(*first, rest) else {
                tracing::warn!("the one-time-code listener is pinned to an unusable address");
                return None;
            };
            filter
        }
    };
    Some(ListenerConfig {
        bind: settings.bind,
        port: settings.port,
        allow,
    })
}

/// Which login variant an account logs in with, minting a Steam ticket when it needs one.
///
/// The free-trial flag and the ticket are independent on the wire, and for a Steam account the app id
/// decides both: a ticket is minted against the app the licence belongs to, and the trial app is the
/// one that also flags the login.
async fn login_kind(ctx: &FlowContext, account: &Account) -> Result<LoginKind, CoreError> {
    Ok(match account.kind {
        AccountKind::Standard => LoginKind::Standard { free_trial: false },
        AccountKind::FreeTrial => LoginKind::Standard { free_trial: true },
        AccountKind::Steam { app_id } => {
            let ticket = ctx.steam.auth_ticket(app_id).await?;
            LoginKind::Steam {
                ticket: ObfuscatedTicket::from_auth_ticket(
                    ticket.raw.expose(),
                    ServerTime(ticket.server_time),
                )?,
                free_trial: app_id == STEAM_FREE_TRIAL_APP_ID,
            }
        }
    })
}

/// Drive the register→patch loop until the install is current, applying pending boot and game patches
/// through the patch backend. Returns the launch-ready cached session, or `None` when a terminal
/// disposition (version not serviced) was narrated and the flow should stop.
///
/// The loop is the core-owned boot→re-register→game sequence: each registration answers current
/// (done), needs-a-boot-patch (apply boot, re-register), or pending-game-patches (apply per repo,
/// re-register). An install-from-nothing brings boot up before the first registration, since the
/// version report must hash boot EXEs an empty directory lacks.
async fn patch_to_current(
    ctx: &FlowContext,
    profile: &Profile,
    auth: &Authenticated,
    mode: InstallMode,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<Option<UidCacheEntry>, CoreError> {
    let mut patching_announced = false;

    // Boot is brought current before the first registration rather than in reaction to one. A
    // registration carrying an out-of-date boot is answered 410, which is terminal, so the
    // `NeedsBootPatch` arm below never sees an ordinary stale boot; it stays as the tamper case the
    // reference launcher documents (boot EXEs whose hashes no longer match after boot is current).
    ensure_boot_current(ctx, profile, mode, tx, cancel, &mut patching_announced).await?;

    for _round in 0..MAX_REGISTER_ROUNDS {
        // Cancellation is threaded through the patch backend (an in-flight install honors it) and the
        // launch supervisor, not by aborting a registration mid-flight, so no explicit check here.
        let report = build_report(mode, &profile.game_path, auth.max_expansion)?;
        match register_session(&*ctx.transport, auth, &report).await? {
            Registration::VersionNotServiced => {
                emit(tx, FlowState::VersionNotServiced);
                return Ok(None);
            }
            Registration::NeedsBootPatch => {
                if !ensure_boot_current(ctx, profile, mode, tx, cancel, &mut patching_announced)
                    .await?
                {
                    // Registration demands a boot patch, but the boot server offers none: a
                    // contradiction (tampered boot EXEs, or a stuck server). Stop rather than spin.
                    return Err(CoreError::PatchIncomplete {
                        detail: "registration requires a boot patch but none is offered".to_owned(),
                    });
                }
            }
            Registration::Registered {
                unique_id,
                pending_patches,
            } => {
                if pending_patches.is_empty() {
                    let session = build_session(ctx, auth, &report, unique_id.expose());
                    keep_session(ctx, profile, &session)?;
                    record_current(ctx, profile.id)?;
                    return Ok(Some(session));
                }
                record_pending(ctx, profile.id, &pending_patches, None)?;
                let (count, bytes) = summarize(&pending_patches);
                emit(tx, FlowState::PatchesPending { count, bytes });
                announce_patching(ctx, profile, tx, cancel, &mut patching_announced);
                install_game_patches(
                    ctx,
                    profile,
                    unique_id.expose(),
                    &pending_patches,
                    tx,
                    cancel,
                )
                .await?;
            }
        }
    }

    Err(CoreError::PatchIncomplete {
        detail: format!(
            "the install did not reach a current version after {MAX_REGISTER_ROUNDS} registration rounds"
        ),
    })
}

/// Bring the boot repository current: fetch its patchlist and, if any patches are pending, apply them
/// through the patch backend. Returns whether any boot patch was applied (`false` when boot is already
/// current). `mode` selects the strict boot version read or the base-sentinel install-from-nothing one.
///
/// Announces patching itself, once a patch is known to be pending, so that a boot check finding
/// nothing to do stays free of side effects.
async fn ensure_boot_current(
    ctx: &FlowContext,
    profile: &Profile,
    mode: InstallMode,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
    announced: &mut bool,
) -> Result<bool, CoreError> {
    let paths = InstallPaths::new(&profile.game_path);
    let boot_version = match mode {
        InstallMode::Update => paths.boot_version()?,
        InstallMode::FromNothing => paths.boot_version_or_sentinel()?,
    };
    let now = host::launcher_time_now();
    let patches = check_boot_version(&*ctx.transport, &boot_version, &now).await?;
    if patches.is_empty() {
        return Ok(false);
    }
    record_pending(ctx, profile.id, &patches, Some(Repo::Boot))?;
    let (count, bytes) = summarize(&patches);
    emit(tx, FlowState::PatchesPending { count, bytes });
    announce_patching(ctx, profile, tx, cancel, announced);
    let request = InstallRequest {
        repo: Repo::Boot,
        game_root: profile.game_path.clone(),
        patches,
        headers: SePatch::boot(),
    };
    ctx.patch.install(request, cancel, tx).await?;
    Ok(true)
}

/// Apply a game patchlist by splitting it into per-repo ordered sets (base game, then expansions) and
/// installing each through the patch backend. Each set carries the session's patch-download credential.
async fn install_game_patches(
    ctx: &FlowContext,
    profile: &Profile,
    unique_id: &str,
    pending: &[PatchListEntry],
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    for (repo, patches) in group_by_repo(pending) {
        let request = InstallRequest {
            repo,
            game_root: profile.game_path.clone(),
            patches,
            headers: SePatch::new(unique_id),
        };
        ctx.patch.install(request, cancel, tx).await?;
    }
    Ok(())
}

/// Emit [`FlowState::Patching`] the first time a flow reaches a patch operation, capturing the game's
/// settings first when that is asked for.
///
/// This is the one place every patch path passes through, which is what makes it the place to capture
/// from: a patch is the moment settings are most likely to be rewritten, and it happens once per flow
/// rather than once per repo.
///
/// A capture that fails never fails the patch. It is reported and the patch proceeds, because
/// refusing to update a game over a settings snapshot would be the worse trade, and a silent skip
/// would leave the user believing they had one.
fn announce_patching(
    ctx: &FlowContext,
    profile: &Profile,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
    announced: &mut bool,
) {
    if *announced {
        return;
    }
    *announced = true;

    let settings = ctx.store.load_settings().unwrap_or_default();
    // A prefix the game has never written into has nothing to capture. That is the ordinary state
    // before a first launch, not a failure, so it is neither announced nor reported: doing either
    // would tell the user a backup was attempted, and reporting it would fail an install that is
    // going perfectly well.
    let has_config =
        apogee_addons::backup::game_config_trees(&ctx.prefixes_dir.join(prefix_name(profile)))
            .is_ok();
    if settings.backup_before_patch && has_config {
        emit(tx, FlowState::BackingUp);
        match crate::backup::create(
            &ctx.prefixes_dir,
            &ctx.backups_dir,
            profile,
            settings.backups_kept,
            (ctx.clock)(),
            Some("before patching".to_owned()),
            cancel,
        ) {
            Ok((report, _)) => {
                tracing::debug!(archive = ?report.archive, "captured the game settings");
            }
            Err(error) => {
                let _ = tx.send(Event::Error(error));
            }
        }
    }
    emit(tx, FlowState::Patching);
}

/// Build the registration version report for `mode`: strict for an update (a missing repo is a fault),
/// base-sentinel for an install-from-nothing (a missing repo reports the base version so Square Enix
/// returns its full chain).
fn build_report(
    mode: InstallMode,
    game_path: &Path,
    max_expansion: u8,
) -> Result<VersionReport, CoreError> {
    let paths = InstallPaths::new(game_path);
    Ok(match mode {
        InstallMode::Update => VersionReport::from_install(&paths, max_expansion)?,
        InstallMode::FromNothing => VersionReport::from_install_or_base(&paths, max_expansion)?,
    })
}

/// Assemble the cache entry for a registered session, valid for one day from now.
fn build_session(
    ctx: &FlowContext,
    auth: &Authenticated,
    report: &VersionReport,
    unique_id: &str,
) -> UidCacheEntry {
    UidCacheEntry {
        unique_id: unique_id.to_owned(),
        region: auth.region,
        max_expansion: auth.max_expansion,
        game_version: report.game_version().to_owned(),
        expires_at: (ctx.clock)() + UID_CACHE_TTL_SECS,
    }
}

/// The count and total byte size of a pending patch set, for [`FlowState::PatchesPending`].
fn summarize(patches: &[PatchListEntry]) -> (u32, u64) {
    let bytes = patches.iter().map(|p| p.length).sum();
    let count = u32::try_from(patches.len()).unwrap_or(u32::MAX);
    (count, bytes)
}

fn record_current(ctx: &FlowContext, profile: Uuid) -> Result<(), CoreError> {
    ctx.store.save_status(
        profile,
        &StatusRecord {
            disposition: StoredDisposition::Current,
            pending: None,
        },
    )?;
    Ok(())
}

fn record_pending(
    ctx: &FlowContext,
    profile: Uuid,
    patches: &[PatchListEntry],
    fixed_repo: Option<Repo>,
) -> Result<(), CoreError> {
    let patches = patches
        .iter()
        .map(|patch| {
            let repo = fixed_repo.unwrap_or_else(|| {
                Url::parse(&patch.url)
                    .ok()
                    .and_then(|url| {
                        url.path_segments()
                            .map(|segments| classify_repo(segments.collect::<Vec<_>>()))
                    })
                    .unwrap_or(Repo::Game)
            });
            PendingPatch {
                repo: match repo {
                    Repo::Boot => PendingRepo::Boot,
                    Repo::Game => PendingRepo::Game,
                    Repo::Expansion(number) => PendingRepo::Expansion(number),
                },
                length: patch.length,
                version_id: patch.version_id.clone(),
                url: patch.url.clone(),
                block_size: patch.hashes.as_ref().map(|hashes| hashes.block_size),
                hashes: patch
                    .hashes
                    .as_ref()
                    .map(|hashes| hashes.hashes.clone())
                    .unwrap_or_default(),
            }
        })
        .collect();
    ctx.store.save_status(
        profile,
        &StatusRecord {
            disposition: StoredDisposition::PatchesPending,
            pending: Some(StoredPending {
                as_of: (ctx.clock)(),
                patches,
            }),
        },
    )?;
    Ok(())
}

/// Split a game patchlist into per-repo ordered sets, base game first then expansions ascending. SE
/// list order is preserved within each repo (the patcher applies each set in order).
fn group_by_repo(pending: &[PatchListEntry]) -> Vec<(Repo, Vec<PatchListEntry>)> {
    let mut groups: Vec<(Repo, Vec<PatchListEntry>)> = Vec::new();
    for entry in pending {
        let repo = repo_of(&entry.url);
        match groups.iter_mut().find(|(r, _)| *r == repo) {
            Some((_, set)) => set.push(entry.clone()),
            None => groups.push((repo, vec![entry.clone()])),
        }
    }
    groups.sort_by_key(|(repo, _)| repo_order(*repo));
    groups
}

/// Classify a game-patchlist entry's URL into its repo (the reference launcher's `GetRepo` rule; see
/// [`classify_repo`]). Parses the URL to match on path segments, falling back to a raw split when it
/// will not parse.
fn repo_of(url: &str) -> Repo {
    match Url::parse(url) {
        Ok(parsed) => classify_repo(parsed.path_segments().into_iter().flatten()),
        Err(_) => classify_repo(url.split('/')),
    }
}

/// A total order over repos for deterministic per-repo apply: boot, base game, then expansions.
fn repo_order(repo: Repo) -> u16 {
    match repo {
        Repo::Boot => 0,
        Repo::Game => 1,
        Repo::Expansion(n) => 2 + u16::from(n),
    }
}

/// The repos present in an install, each with its current `.ver`, for a repair plan. Boot and game are
/// checked first, then any expansion whose `.ver` is present and non-empty.
fn installed_repos(game_root: &Path) -> Vec<RepairRepoPlan> {
    let mut repos = Vec::new();
    for repo in [Repo::Boot, Repo::Game] {
        if let Some(version) = read_repo_ver(game_root, repo) {
            repos.push(RepairRepoPlan {
                repo,
                version,
                index_override: None,
            });
        }
    }
    for n in 1..=5u8 {
        let repo = Repo::Expansion(n);
        if let Some(version) = read_repo_ver(game_root, repo) {
            repos.push(RepairRepoPlan {
                repo,
                version,
                index_override: None,
            });
        }
    }
    repos
}

/// Read a repo's current `.ver` (canonical, trimmed) from the standard install layout, or `None` when
/// it is absent or empty. Decodes through `sqex_proto::decode_ver` (lossy UTF-8, one leading BOM
/// stripped) so the version matches the registration report and the signed index catalog's key
/// byte-for-byte; a plain `read_to_string` would keep a BOM (`trim` does not remove U+FEFF) or fail on
/// a non-UTF-8 byte, and either would then miss the catalog's exact-match lookup.
fn read_repo_ver(game_root: &Path, repo: Repo) -> Option<String> {
    let bytes = std::fs::read(repo_ver_path(game_root, repo)).ok()?;
    let text = sqex_proto::decode_ver(&bytes);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Prepare the prefix, compose the launch, spawn it through the launch backend, and supervise the game.
///
/// The prefix is prepared as its own step rather than inside the spawn, because what is launched is
/// decided in between: the prefix is brought up to the setup the signed catalog publishes, and whatever
/// the profile loads into the game composes itself onto the plan. Neither can happen without a prefix in
/// hand, and neither is allowed to fail the launch.
async fn launch_game(
    ctx: &FlowContext,
    profile: &Profile,
    account: &Account,
    session: &UidCacheEntry,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let settings = ctx.store.load_settings()?;
    if crate::program::companions_configured(profile)
        && settings.secret_backend == crate::model::SecretBackend::Platform
        && !account.never_store
    {
        let _ = tx.send(Event::Notice(Notice::CompanionCanReadKeyring));
    }
    let game_dir = profile.game_path.join("game");
    let prefix_dir = ctx.prefixes_dir.join(prefix_name(profile));

    emit(tx, FlowState::PreparingPrefix);
    let prepared = ctx
        .launch
        .prepare(&PrefixRequest::try_from(profile)?, &prefix_dir, cancel, tx)
        .await?;

    if let Some(home) = ctx.desktop_dir.clone() {
        // Off the launch's path: it reads the executable once, and a desktop that cannot be told
        // about the game is no reason to hold or fail the launch.
        let exe = game_dir.join("ffxiv_dx11.exe");
        let class = crate::launch::desktop::window_class(prepared.runner);
        tokio::task::spawn_blocking(move || {
            if let Err(error) = crate::launch::desktop::ensure(&home, &exe, class) {
                tracing::warn!(%error, "the game's taskbar icon was not installed");
            }
        });
    }
    window_rules(ctx, profile, prepared.runner);
    let steam = is_steam(account);
    let driver_cache = match prepared.prefix.as_ref() {
        Some(prefix) => prepare_driver_cache(prefix.path().to_path_buf(), ctx.driver_version).await,
        None => None,
    };
    let environment = compute_environment(
        &launch_env(
            profile,
            prepared.dxvk.clone(),
            steam,
            driver_cache.as_deref(),
        ),
        &prepared.caps,
    );
    let mut plan = LaunchPlan::new(
        game_dir.join("ffxiv_dx11.exe").to_string_lossy(),
        build_launch_args(
            session,
            language_id(&settings.language),
            steam,
            ctx.game_tick,
        )?,
        environment.vars,
    )
    .in_directory(&game_dir)
    .with_wrappers(environment.wrappers);
    if let Some(prefix) = &prepared.prefix {
        plan = plan.in_prefix(prefix);
    }
    // Comes back with the proof to watch for when something took the launch over, which is the
    // companion layer's answer rather than something read back off the plan: what a redirect leaves in
    // a plan is the shape one happened to take, and the companion that composed it is gone by the time
    // the proof lands. It also installs and gates the curated programs the profile turns on, before the
    // spawn: a program that misses a gate is narrated and left out, and the game starts regardless.
    let request = crate::addons::LaunchPrograms {
        dalamud: dalamud_config(profile, session, &settings),
        programs: crate::addons::LaunchPrograms::enabled(&profile.launch),
        starting: crate::addons::LaunchPrograms::starting(&profile.launch),
        game_version: session.game_version.clone(),
    };
    let prepared_addons = ctx
        .addons
        .prepare_launch(prepared.prefix, request, &mut plan, cancel, tx)
        .await;
    // Each application's own entry, from the copy its program row has just placed. After the
    // programs are installed rather than with the game's entry, which comes earlier: on a fresh
    // prefix the application is not there yet at that point.
    if let Some(prefix) = plan.prefix() {
        app_entries(ctx, profile, prefix);
    }
    // A program installed to be opened later joins the game's session then, so the session has to be
    // one a later program can join.
    let in_prefix_companion = prepared_addons.programs.any()
        || crate::addons::LaunchPrograms::opened_later(&profile.launch)
        || profile
            .external
            .iter()
            .any(|addon| addon.enabled() && addon.run_in() == apogee_addons::RunIn::Prefix);
    let shared_env = join_session(&mut plan, prepared.runner, in_prefix_companion);
    // Read before the plan is handed over: a launch something redirected spawns a loader, not the
    // game, and the loader leaves once the game is up.
    let redirected = plan.supervised().is_some();

    emit(tx, FlowState::Launching);
    let handle = ctx.launch.launch(plan, cancel, tx).await?;
    tracing::debug!(pid = handle.game_pid(), "game process running");
    emit(tx, FlowState::Running);

    // Before anything is aimed at the game: the client can end the copy that was started and bring
    // up a fresh one on its own, and a companion aimed at the first copy misses the game the player
    // is in. A launch with nothing to aim does not wait for the answer.
    let targets_game = prepared_addons.confirming.is_some()
        || prepared_addons.programs.any()
        || profile
            .external
            .iter()
            .any(apogee_addons::ExternalAddon::enabled);
    let start = if targets_game {
        settle_game(handle.as_ref(), cancel).await
    } else {
        apogee_runtime::GameStart::Steady
    };
    let replaced = matches!(start, apogee_runtime::GameStart::Restarted { .. });
    // Under umu a companion joins the game's container through a service hosted by the program the
    // container was started for. When that program is a loader, it leaves once the game is up, and
    // when the game replaced itself the first copy has left; either way the service has gone with
    // it, and umu would start the companion in a second container instead. The game's own process
    // is the way in that lasts as long as the game.
    let join_container =
        prepared.runner == Some(apogee_runtime::RunnerKind::ProtonUmu) && (redirected || replaced);
    // A stop asked for while the game's first moments were watched lands here with nothing aimed at
    // the game yet, and nothing should be: no helper, no companion, only the game stopped.
    if cancel.is_cancelled() {
        handle.kill().await?;
        emit(tx, FlowState::Exited);
        return Ok(());
    }

    // Started once the game is up, so a companion that looks for it finds it: the curated programs
    // that passed their gates first, then the user's own.
    let addons = ctx
        .addons
        .start(
            crate::addons::StartedGame {
                pid: handle.game_pid(),
                join_container,
                settled: start,
                tracker: handle.tracker(),
            },
            handle.prefix(),
            shared_env,
            prepared_addons.programs,
            profile.external.clone(),
            prepared_addons.confirming,
            cancel,
            tx,
        )
        .await;

    // Closing after launch detaches the launcher, but only when nothing is owed at exit: detaching
    // with companions still to stop would leave them running with nothing left that knows about them.
    if settings.close_after_launch {
        if !addons.has_work() {
            emit(tx, FlowState::Detached);
            return Ok(());
        }
        emit(tx, FlowState::SupervisingAddons);
    }

    // Bound rather than propagated, because the teardown has to run on the failing paths too. An
    // early return here is exactly how a launch leaves companions behind.
    let result = tokio::select! {
        result = handle.wait() => result,
        () = cancel.cancelled() => handle.kill().await,
    };
    let failures = if cancel.is_cancelled() {
        addons.abandon(cancel).await
    } else {
        addons.game_closed(cancel).await
    };
    for failure in failures {
        let _ = tx.send(Event::Error(failure));
    }
    // A program started into the game's container is stopped above through the process that asked the
    // container to start it, which ends that process and not always the program. Once the game has
    // exited, whatever is still running in the launch's own tree is ended with it, unless the user
    // asked for one of their tools to outlive the game.
    let keep_after_close = profile.external.iter().any(|addon| {
        addon.enabled()
            && matches!(
                addon.trigger(),
                apogee_addons::Trigger::WithGame {
                    keep_after_close: true
                }
            )
    });
    #[cfg(target_os = "linux")]
    if !keep_after_close
        && let Some(prefix) = handle.prefix()
        && !apogee_runtime::game_running(&profile.game_path).unwrap_or(true)
    {
        crate::launch::leftover::end_recorded(prefix.path()).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = keep_after_close;
    result?;
    emit(tx, FlowState::Exited);
    Ok(())
}

/// How the game's first moments went, for a launch about to aim companions at it.
///
/// Never a reason to fail the launch: a table that cannot be read, or a stop asked for while
/// watching, leaves the game as it was resolved, and the supervision that follows handles either.
async fn settle_game(
    handle: &dyn crate::launch::GameHandle,
    cancel: &CancellationToken,
) -> apogee_runtime::GameStart {
    match handle.settle(cancel).await {
        Ok(start) => {
            match start {
                apogee_runtime::GameStart::Restarted { from, to, .. } => {
                    tracing::info!(from, to, "the game replaced itself; following the new copy");
                }
                apogee_runtime::GameStart::Exited => {
                    tracing::info!(
                        "the game exited straight after starting, with nothing in its place"
                    );
                }
                _ => {}
            }
            start
        }
        // A stop asked for while watching is the launch being torn down, which the caller handles.
        Err(_) if cancel.is_cancelled() => apogee_runtime::GameStart::Steady,
        Err(error) => {
            tracing::warn!(%error, "the game's first moments could not be watched");
            apogee_runtime::GameStart::Steady
        }
    }
}

/// Keep each application's desktop entry in step with `profile`: installed from the copy in
/// `prefix` while the profile installs it, and in the application menu when the front end said how
/// to open it. Best effort and off the caller's path, since a desktop that cannot be told costs an
/// entry and nothing else.
///
/// Returns the writes, for a caller that must not end before they land; a launch, which outlives
/// them by far, drops them.
fn app_entries(
    ctx: &FlowContext,
    profile: &Profile,
    prefix: &apogee_runtime::Prefix,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut writes = Vec::new();
    let Some(home) = ctx.desktop_dir.clone() else {
        return writes;
    };
    for (program, app) in crate::program::DesktopApp::all() {
        if !program.is_on(&profile.launch) {
            continue;
        }
        let exe = prefix.drive_c().join(app.exe);
        if !exe.is_file() {
            continue;
        }
        let open = ctx
            .program_opener
            .as_ref()
            .map(|command| opener_line(command, program, profile.id));
        let home = home.clone();
        writes.push(tokio::task::spawn_blocking(move || {
            if let Err(error) =
                crate::launch::desktop::ensure_app(&home, &app, &exe, open.as_deref())
            {
                tracing::warn!(%error, program = app.name, "the desktop entry was not installed");
            }
        }));
    }
    writes
}

/// Bring KWin's window rules in line with the applications `profile` has on, on a KDE desktop: the
/// applications' overlays are the only windows that must sit above the game, and each application
/// gets a taskbar entry of its own. With none on, any rules an earlier run left are taken away.
///
/// Returns the write, for a caller that must not end before it lands; `None` off KDE.
fn window_rules(
    ctx: &FlowContext,
    profile: &Profile,
    runner: Option<apogee_runtime::RunnerKind>,
) -> Option<tokio::task::JoinHandle<()>> {
    let on_kde = std::env::var("XDG_CURRENT_DESKTOP")
        .is_ok_and(|desktop| desktop.split(':').any(|d| d.eq_ignore_ascii_case("KDE")));
    let home = ctx.desktop_config_dir.clone().filter(|_| on_kde)?;
    let class = crate::launch::desktop::window_class(runner);
    let apps = crate::program::DesktopApp::on(&profile.launch);
    let game_titles: Vec<&'static str> = crate::ProgramName::ALL
        .into_iter()
        .filter_map(crate::ProgramName::game_window_title)
        .collect();
    Some(tokio::task::spawn_blocking(
        move || match crate::launch::kwin::sync(&home, class, &apps, &game_titles) {
            Ok(true) => crate::launch::kwin::reload(),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "the window rules were not updated"),
        },
    ))
}

/// The opener command line for `program` on `profile`, its placeholders filled in.
pub(crate) fn opener_line(
    command: &[String],
    program: crate::ProgramName,
    profile: Uuid,
) -> Vec<String> {
    command
        .iter()
        .map(|arg| {
            arg.replace("{program}", program.key())
                .replace("{profile}", &profile.to_string())
        })
        .collect()
}

/// Install `program`, which the profile has on, into the profile's prefix now: the prefix is created
/// if there is none, brought up to the catalog's setup, and the program's own steps applied, with
/// no game around it. An application then gets its desktop entry, written before this returns so a
/// front end that exits straight afterwards does not cut it short.
async fn install_program(
    ctx: &FlowContext,
    profile_id: Uuid,
    program: crate::ProgramName,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let profile = ctx.store.load_profile(profile_id)?;
    if !program.is_on(&profile.launch) {
        return Err(CoreError::ProgramOff {
            profile: profile.id,
            program: program.key().to_owned(),
        });
    }
    // Dalamud is no curated program: it is fetched and injected by the launch that wants it.
    if program == crate::ProgramName::Dalamud {
        return Ok(());
    }
    let prefix_dir = ctx.prefixes_dir.join(prefix_name(&profile));
    // The program stays on and the next launch installs it.
    refuse_while_game_runs(&prefix_dir, &profile.game_path)?;
    emit(tx, FlowState::PreparingPrefix);
    let prepared = ctx
        .launch
        .prepare(&PrefixRequest::try_from(&profile)?, &prefix_dir, cancel, tx)
        .await?;
    let installed = prepared.prefix.clone();
    let runner = prepared.runner;
    let missing = ctx
        .addons
        .apply_setup(prepared.prefix, &[program.key().to_owned()], cancel, tx)
        .await;
    // A cancelled install is the run's outcome, not an error of its own.
    if cancel.is_cancelled() {
        return Ok(());
    }
    if missing.as_ref().is_none_or(|left| !left.is_empty()) {
        return Err(CoreError::ProgramNotInstalled {
            program: program.key().to_owned(),
            missing,
        });
    }
    if let Some(prefix) = &installed {
        for written in app_entries(ctx, &profile, prefix) {
            let _ = written.await;
        }
    }
    // So an application switched on while its game runs gets its taskbar entry now, not next launch.
    if let Some(written) = window_rules(ctx, &profile, runner) {
        let _ = written.await;
    }
    Ok(())
}

/// Open the installed `program` into the profile's game. With no game running it waits for one,
/// started by this launcher or any other way, and joins it; it never starts anything on the prefix
/// itself, since a second wine server there would split the program from the game.
async fn open_program(
    ctx: &FlowContext,
    profile_id: Uuid,
    program: crate::ProgramName,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let profile = ctx.store.load_profile(profile_id)?;
    if program.start(&profile.launch).is_none() {
        return Err(CoreError::ProgramNotOpenable {
            program: program.key().to_owned(),
        });
    }
    if !program.is_on(&profile.launch) {
        return Err(CoreError::ProgramOff {
            profile: profile.id,
            program: program.key().to_owned(),
        });
    }
    let prefix_dir = ctx.prefixes_dir.join(prefix_name(&profile));
    emit(tx, FlowState::CheckingPrefix);
    let prefix = ctx
        .launch
        .check_prefix(&PrefixRequest::try_from(&profile)?, &prefix_dir, cancel, tx)
        .await?
        .and_then(|examined| examined.prefix)
        .ok_or_else(|| CoreError::ProgramOff {
            profile: profile.id,
            program: program.key().to_owned(),
        })?;
    // Held until this open is done, so opens made while one waits for the game do not each start a
    // copy when it comes up; once one has started the program, the next finds it already running.
    let _opening = opening_lock(prefix.path(), program)?;
    let find = || running_game_pid(prefix.path(), &profile.game_path);
    let Some(game_pid) = wait_for_game(find, GAME_POLL, GAME_SETTLE, tx, cancel).await? else {
        // Stopped while waiting: the run's outcome says so.
        return Ok(());
    };
    let shared_env = ctx.launch.joining_env(&prefix, game_pid).await?;
    let game_version =
        std::fs::read_to_string(crate::patch::repo_ver_path(&profile.game_path, Repo::Game))
            .map(|text| text.trim().to_owned())
            .unwrap_or_default();
    app_entries(ctx, &profile, &prefix);
    emit(tx, FlowState::SupervisingAddons);
    match ctx
        .addons
        .open(
            game_pid,
            prefix,
            shared_env,
            program.key().to_owned(),
            game_version,
            cancel,
            tx,
        )
        .await
    {
        crate::addons::Opened::Started | crate::addons::Opened::AlreadyRunning => Ok(()),
        crate::addons::Opened::NotStarted => Err(CoreError::ProgramNotOpened {
            program: program.key().to_owned(),
        }),
    }
}

/// Take the lock on opening `program` into the game whose prefix is `prefix`, or
/// [`CoreError::ProgramAlreadyOpening`] when another open holds it. The lock is the open file's own
/// and goes with it, so an open that dies cannot leave it held.
fn opening_lock(
    prefix: &std::path::Path,
    program: crate::ProgramName,
) -> Result<std::fs::File, CoreError> {
    let path = prefix.join(format!("opening-{}.lock", program.key()));
    let failed = |source| -> CoreError {
        crate::StoreError::Io {
            path: path.clone(),
            source,
        }
        .into()
    };
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(failed)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(CoreError::ProgramAlreadyOpening {
            program: program.key().to_owned(),
        }),
        Err(std::fs::TryLockError::Error(error)) => Err(failed(error)),
    }
}

/// How often an open waiting for the game looks for it.
const GAME_POLL: std::time::Duration = std::time::Duration::from_secs(2);
/// How long a game that came up while an open waited is given before it is joined. A client can end
/// the copy it started and bring up a fresh one a second or two in, and joining the copy that is
/// about to go would join nothing.
const GAME_SETTLE: std::time::Duration = std::time::Duration::from_secs(5);

/// The pid of the game `find` reports, waiting for one to come up if none is running. Says
/// [`FlowState::WaitingForGame`] once, when it starts waiting. A game found only after waiting is
/// looked for again `settle` later, which follows a client that replaced itself; if it has gone by
/// then, the wait goes on. `None` is the run being stopped first.
async fn wait_for_game(
    mut find: impl FnMut() -> Result<Option<i32>, CoreError>,
    every: std::time::Duration,
    settle: std::time::Duration,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<Option<i32>, CoreError> {
    // Whether `wait` ran out rather than the run being stopped.
    let paused = async |wait| {
        tokio::select! {
            () = cancel.cancelled() => false,
            () = tokio::time::sleep(wait) => true,
        }
    };
    let mut waited = false;
    loop {
        match find()? {
            Some(pid) if !waited => return Ok(Some(pid)),
            Some(_) => {
                if !paused(settle).await {
                    return Ok(None);
                }
                if let Some(pid) = find()? {
                    return Ok(Some(pid));
                }
            }
            None => {
                if !waited {
                    emit(tx, FlowState::WaitingForGame);
                    waited = true;
                }
                if !paused(every).await {
                    return Ok(None);
                }
            }
        }
    }
}

/// The host pid of the profile's game, if it is running: the game in the session a launch recorded
/// in `prefix`, or else one running from `game_path`.
#[cfg(target_os = "linux")]
fn running_game_pid(
    prefix: &std::path::Path,
    game_path: &std::path::Path,
) -> Result<Option<i32>, CoreError> {
    if let Some(pid) = crate::launch::leftover::session_game(prefix) {
        return Ok(Some(pid));
    }
    Ok(apogee_runtime::running_game(game_path)?.and_then(|game| i32::try_from(game.pid).ok()))
}

#[cfg(not(target_os = "linux"))]
fn running_game_pid(
    _prefix: &std::path::Path,
    _game_path: &std::path::Path,
) -> Result<Option<i32>, CoreError> {
    Err(CoreError::Unavailable {
        command: "opening a program into a running game",
    })
}

/// Refuse with [`CoreError::GameRunning`] while the profile's game is running, before anything runs
/// wine in `prefix` or changes its files.
///
/// The running game's wine server owns the prefix. Wine started from out here would bring up a second
/// one beside it, outside the game's container, and the two would each keep their own view of the
/// registry and the files they hold. The game is looked for the same two ways
/// [`running_game_pid`] does: in the session a launch recorded in the prefix, and by its install.
fn refuse_while_game_runs(
    prefix: &std::path::Path,
    game_path: &std::path::Path,
) -> Result<(), CoreError> {
    let process = apogee_runtime::running_game(game_path)?;
    #[cfg(target_os = "linux")]
    let running = process.is_some() || crate::launch::leftover::session_game(prefix).is_some();
    #[cfg(not(target_os = "linux"))]
    let running = {
        let _ = prefix;
        process.is_some()
    };
    if running {
        return Err(CoreError::GameRunning { process });
    }
    Ok(())
}

/// Write `session` to the account's session cache, unless a companion is configured on `profile`.
///
/// A companion runs with the launcher's own access, and the cached session is a ticket that launches
/// the game as this account with no sign-in. While anything of the kind is configured there is no
/// ticket at rest for it to read: the launch uses the session it holds in memory, and the next one
/// signs in again.
fn keep_session(
    ctx: &FlowContext,
    profile: &Profile,
    session: &UidCacheEntry,
) -> Result<(), CoreError> {
    if crate::program::companions_configured(profile) {
        return Ok(());
    }
    Ok(ctx.store.save_uid_cache(profile.account, session)?)
}

/// Remove the account's cached session when a companion is configured on `profile`, before anything
/// else in the flow reads it. One left from before the companion was configured would otherwise be
/// launched from, and stay at rest for the whole session. A removal that fails stops the run rather
/// than leaving the ticket where the companion can read it.
fn drop_session_at_rest(ctx: &FlowContext, profile: &Profile) -> Result<(), CoreError> {
    if crate::program::companions_configured(profile) {
        ctx.store.clear_uid_cache(profile.account)?;
    }
    Ok(())
}

/// The still-valid cached session for `profile`, or `None`. Stale, expired, or corrupt entries are
/// cleared so a bare launch falls back to a full login cleanly.
fn valid_cached_session(
    ctx: &FlowContext,
    profile: &Profile,
) -> Result<Option<UidCacheEntry>, CoreError> {
    let session = match ctx.store.load_uid_cache(profile.account) {
        Ok(Some(session)) => session,
        Ok(None) => return Ok(None),
        // A corrupt entry is preserved by the store; clear it so a bare launch stops minting a fresh
        // sidecar every run, then fall back to a full login. A transient read error is left in place
        // (it may read next time).
        Err(StoreError::Corrupt { .. }) => {
            let _ = ctx.store.clear_uid_cache(profile.account);
            return Ok(None);
        }
        Err(_) => return Ok(None),
    };
    // The install's version must still match the cached token; an unreadable install means no fast
    // path this run (the entry is left in place).
    let Ok(report) = VersionReport::from_install(
        &InstallPaths::new(&profile.game_path),
        session.max_expansion,
    ) else {
        return Ok(None);
    };
    if session.is_valid((ctx.clock)(), report.game_version()) {
        Ok(Some(session))
    } else {
        let _ = ctx.store.clear_uid_cache(profile.account);
        Ok(None)
    }
}

/// Load the profile and its account, mapping a missing record to the typed not-found error.
fn resolve(ctx: &FlowContext, profile_id: Uuid) -> Result<(Profile, Account), CoreError> {
    let profile = ctx.store.load_profile(profile_id).map_err(|e| match e {
        StoreError::NotFound { .. } => CoreError::NoProfile(profile_id),
        other => other.into(),
    })?;
    let account_id = profile.account;
    let account = ctx.store.load_account(account_id).map_err(|e| match e {
        StoreError::NotFound { .. } => CoreError::NoAccount(account_id),
        other => other.into(),
    })?;
    Ok((profile, account))
}

/// Whether this account's game runs as a Steam launch: the extra argument and environment entry
/// below, and nothing else about the launch, hang off it.
fn is_steam(account: &Account) -> bool {
    matches!(account.kind, AccountKind::Steam { .. })
}

/// The ordered game arguments, encrypted under a fresh tick key.
///
/// # Errors
///
/// [`CoreError::NoTickSource`] on a host with no clock the game can re-derive the key from.
fn build_launch_args(
    session: &UidCacheEntry,
    language: u8,
    steam: bool,
    tick_source: host::TickSource,
) -> Result<String, CoreError> {
    let tick = tick_source()?;
    Ok(launch_arguments(session, language, steam).build_encrypted(&ArgKey::from_tick(tick)))
}

/// The ordered game arguments before encryption. `DEV.TestSID` is the registration unique id (not the
/// OAuth session id), and the fixed set and order match the reference launcher (byte-identity oracle),
/// including `IsSteam` trailing the fixed set on a Steam launch.
fn launch_arguments(session: &UidCacheEntry, language: u8, steam: bool) -> ArgumentBuilder {
    let args = ArgumentBuilder::new()
        .add("DEV.DataPathType", "1")
        .add(
            "DEV.MaxEntitledExpansionID",
            session.max_expansion.to_string(),
        )
        .add("DEV.TestSID", &session.unique_id)
        .add("DEV.UseSqPack", "1")
        .add("SYS.Region", session.region.to_string())
        .add("language", language.to_string())
        .add("resetConfig", "0")
        .add("ver", &session.game_version);
    if steam {
        args.add("IsSteam", "1")
    } else {
        args
    }
}

/// Work on a profile's prefix without launching anything.
///
/// Each action narrates its own disposition and, where it has one, ends with the report of what is
/// wrong. Nothing here decides on the user's behalf: a check changes nothing, a fix applies only the
/// resolutions that leave the prefix in place, and the destructive one happens only when it is the
/// action that was asked for.
async fn prefix(
    ctx: &FlowContext,
    profile_id: Uuid,
    action: PrefixAction,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let profile = ctx.store.load_profile(profile_id)?;
    let prefix_dir = ctx.prefixes_dir.join(prefix_name(&profile));
    let request = PrefixRequest::try_from(&profile)?;
    // The curated programs the profile turns on are part of the setup a prefix is checked against
    // and repaired to, so the action that resolves what a check reports installs them too.
    let programs = crate::addons::LaunchPrograms::enabled(&profile.launch);
    // Only a check leaves the prefix as it is; every other action runs wine in it.
    if !matches!(action, PrefixAction::Check) {
        refuse_while_game_runs(&prefix_dir, &profile.game_path)?;
    }

    match action {
        PrefixAction::Create => {
            create_prefix(ctx, &profile, tx, cancel).await?;
        }
        PrefixAction::Check => {
            emit(tx, FlowState::CheckingPrefix);
            match ctx
                .launch
                .check_prefix(&request, &prefix_dir, cancel, tx)
                .await?
            {
                Some(examined) => {
                    // Both halves are read, neither is applied. A prefix whose structure is intact but
                    // which has none of the setup the catalog publishes is a prefix with something
                    // wrong, and reporting only the runtime's half is how it reads as fine.
                    let missing = ctx
                        .addons
                        .missing_setup(examined.prefix, &programs, cancel, tx)
                        .await;
                    let _ = tx.send(Event::Prefix(PrefixReport {
                        health: examined.health,
                        missing_setup: missing,
                    }));
                }
                None => emit(tx, FlowState::NoPrefix),
            }
        }
        PrefixAction::Fix => {
            emit(tx, FlowState::FixingPrefix);
            if let Some(examined) = ctx
                .launch
                .fix_prefix(&request, &prefix_dir, cancel, tx)
                .await?
            {
                // The setup goes on after the targeted fixes, in that order because a verb is applied
                // by running a program inside the prefix and the fixes are what put the prefix back in
                // a state that can run one.
                //
                // Applied at all because this is the action that resolves what a check reports, and a
                // check reports both halves: leaving the setup out would name something as wrong in one
                // command and refuse to act on it in the one that exists to act.
                let installed = examined.prefix.clone();
                let missing = ctx
                    .addons
                    .apply_setup(examined.prefix, &programs, cancel, tx)
                    .await;
                if let Some(prefix) = &installed {
                    app_entries(ctx, &profile, prefix);
                }
                // What is left after the fix, which is what a user has to decide about. An empty
                // report is the fix having resolved everything.
                let _ = tx.send(Event::Prefix(PrefixReport {
                    health: examined.health,
                    missing_setup: missing,
                }));
            }
        }
        PrefixAction::Recreate { backup_config } => {
            if backup_config {
                emit(tx, FlowState::BackingUp);
                let settings = ctx.store.load_settings()?;
                crate::backup::create(
                    &ctx.prefixes_dir,
                    &ctx.backups_dir,
                    &profile,
                    settings.backups_kept,
                    (ctx.clock)(),
                    Some("before recreating the prefix".to_owned()),
                    cancel,
                )?;
            }
            emit(tx, FlowState::RecreatingPrefix);
            let fresh = ctx
                .launch
                .recreate_prefix(&request, &prefix_dir, cancel, tx)
                .await?;
            // A rebuilt prefix is a new one, so it needs the setup a new one gets. Without this, the
            // command that exists to put a prefix back in a known state leaves it in one no other
            // path produces.
            let installed = fresh.clone();
            ctx.addons.apply_setup(fresh, &programs, cancel, tx).await;
            if let Some(prefix) = &installed {
                app_entries(ctx, &profile, prefix);
            }
        }
    }
    Ok(())
}

async fn create_prefix(
    ctx: &FlowContext,
    profile: &Profile,
    tx: &UnboundedSender<Event>,
    cancel: &CancellationToken,
) -> Result<(), CoreError> {
    let prefix_dir = ctx.prefixes_dir.join(prefix_name(profile));
    let request = PrefixRequest::try_from(profile)?;
    emit(tx, FlowState::PreparingPrefix);
    let prepared = ctx
        .launch
        .prepare(&request, &prefix_dir, cancel, tx)
        .await?;
    let programs = crate::addons::LaunchPrograms::enabled(&profile.launch);
    let installed = prepared.prefix.clone();
    ctx.addons
        .apply_setup(prepared.prefix, &programs, cancel, tx)
        .await;
    if let Some(prefix) = &installed {
        app_entries(ctx, profile, prefix);
    }
    Ok(())
}

/// The launch environment a profile asks for, before the host resolves it.
///
/// The profile's own variables and wrapper commands go in as the free-form arms, which the matrix
/// merges last and innermost respectively, so a user's setting still outranks anything computed for
/// them. Note that the addon layer composes onto the plan *after* this, so what it contributes
/// outranks both: setup a launch cannot run without is not a preference.
///
/// `driver_cache` is the prefix's own GPU driver cache, when the launch has a prefix to keep one in.
/// The drivers are pointed there rather than at their per-user default, where every game on the
/// machine shares one capped cache and can evict this one's.
fn launch_env(
    profile: &Profile,
    dxvk: Option<apogee_runtime::DxvkEnv>,
    steam: bool,
    driver_cache: Option<&std::path::Path>,
) -> EnvConfig {
    let mut env: std::collections::BTreeMap<String, String> =
        profile.launch.extra_env.iter().cloned().collect();
    if let Some(root) = driver_cache {
        // Under the profile's own variables, so a user who points a cache elsewhere still wins.
        for (name, value) in crate::launch::driver_cache::env(root) {
            env.entry(name.to_owned()).or_insert(value);
        }
    }
    if steam {
        // The reference launcher sets this beside the `IsSteam` argument, both being what the game
        // sees when its own boot binary is started as a Steam launch. Inserted only where the profile
        // has not spoken, so the free-form arm keeps outranking what is computed for it.
        env.entry("IS_FFXIV_LAUNCH_FROM_STEAM".to_owned())
            .or_insert_with(|| "1".to_owned());
    }
    EnvConfig {
        sync: profile.launch.sync,
        hud: profile.launch.hud.clone(),
        gpu: profile.launch.gpu.clone(),
        gamescope: profile.launch.gamescope.clone(),
        gamemode: profile.launch.gamemode,
        env,
        wrappers: profile.launch.wrappers.clone(),
        dxvk,
    }
}

/// Make the game's wine session one a companion can join, and return what a companion inside the
/// prefix must share with the game to join it.
///
/// Under a umu runner each `umu-run` builds its own container, and a companion started in a second
/// container cannot see the game's wine server: it starts its own, and nothing it does reaches the
/// game. umu's own join is a variable on both launches, the game's announcing its container on the
/// session bus and the companion's entering it. It is set on the game only when an in-prefix
/// companion is enabled, because an announced container is something any session-bus client the
/// service admits can run a program in, and a launch with nothing to join offers that for nothing.
/// Inside the container the runner sets the synchronization variables itself, so nothing else is
/// shared.
///
/// Under plain wine there is no container: a companion given the same prefix is a client of the
/// game's server by construction, and what it must share is the synchronization the game was started
/// with, since a client whose settings differ from its server's is a known way to hang both.
fn join_session(
    plan: &mut LaunchPlan,
    runner: Option<apogee_runtime::RunnerKind>,
    in_prefix_companion: bool,
) -> std::collections::BTreeMap<String, String> {
    if runner == Some(apogee_runtime::RunnerKind::ProtonUmu) {
        if !in_prefix_companion {
            return std::collections::BTreeMap::new();
        }
        let join = ("UMU_CONTAINER_NSENTER".to_owned(), "1".to_owned());
        plan.env_mut().insert(join.0.clone(), join.1.clone());
        return std::collections::BTreeMap::from([join]);
    }
    plan.env()
        .iter()
        .filter(|(name, _)| matches!(name.as_str(), "WINEFSYNC" | "WINEESYNC"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// The prefix directory name for a profile: its named prefix, or the profile id when unnamed.
pub(crate) fn prefix_name(profile: &Profile) -> String {
    if profile.prefix.name.is_empty() {
        profile.id.to_string()
    } else {
        profile.prefix.name.clone()
    }
}

/// What this launch loads into the game, or `None` when the profile's toggle is off.
///
/// `None` is what keeps a launch from contacting the distribution at all, so it is the whole of the
/// opt-in: nothing downstream re-checks the setting.
fn dalamud_config(
    profile: &Profile,
    session: &UidCacheEntry,
    settings: &Settings,
) -> Option<apogee_addons::DalamudConfig> {
    profile
        .launch
        .dalamud
        .then(|| apogee_addons::DalamudConfig {
            language: apogee_addons::ClientLanguage::from_ordinal(language_id(&settings.language)),
            // The version the session was registered against, which is the install's own. A release
            // built for another one reads the client's memory at offsets that have moved.
            game_version: session.game_version.clone(),
            ..apogee_addons::DalamudConfig::default()
        })
}

/// The game's numeric language id (Japanese 0, English 1, German 2, French 3), defaulting English.
fn language_id(language: &str) -> u8 {
    match language {
        "ja" => 0,
        "de" => 2,
        "fr" => 3,
        _ => 1,
    }
}

/// The OAuth region code. Only the global region is wired today.
fn oauth_region(_region: Region) -> u16 {
    3
}

/// Builds the per-request client identity. `accept_language` is not derived from the client's
/// configured game language: XIVLauncher's own generator, `ApiHelpers.GenerateAcceptLanguage`
/// (`src/XIVLauncher.Common/Util/ApiHelpers.cs:14-41`), picks from a small pool of unrelated locale
/// strings using `new Random(asdf)`, and its one call site (`src/XIVLauncher/App.xaml.cs:133-135`)
/// never passes `asdf`, so every fresh install draws from the default seed, `0`. .NET keeps the
/// pre-.NET-6 seeded `Random(int)` algorithm stable for backward compatibility (only the
/// parameterless constructor's algorithm changed in .NET 6+), so that seed-0 draw is the same for
/// every install regardless of .NET version or OS locale: running `GenerateAcceptLanguage()`
/// unmodified returns the bare `"ja"` entry from its `codes` array, independent of language.
/// Confirmed two ways: running the method itself via a project reference to `XIVLauncher.Common`,
/// and independently reimplementing .NET's legacy subtractive `Random` algorithm from scratch and
/// reproducing the identical sequence for seeds 0-19.
fn client_context(ctx: &FlowContext) -> ClientContext<'_> {
    ClientContext {
        computer_id: &ctx.computer_id,
        language: "en-us",
        accept_language: "ja",
        referer_template: "https://launcher.finalfantasyxiv.com/v700/?rc_lang={lang}&time={time}",
    }
}

fn frontier_context(ctx: &FlowContext) -> FrontierContext<'_> {
    FrontierContext {
        client: client_context(ctx),
    }
}

fn oauth_context(ctx: &FlowContext, region: u16) -> OauthContext<'_> {
    OauthContext {
        client: client_context(ctx),
        lng: "en",
        region,
    }
}

fn emit(tx: &UnboundedSender<Event>, state: FlowState) {
    let _ = tx.send(Event::State(state));
}

#[cfg(test)]
mod tests;
