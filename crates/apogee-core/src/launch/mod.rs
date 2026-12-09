//! The launch seam: preparing a runner and spawning the supervised game.
//!
//! The flow drives launch through [`LaunchBackend`] rather than `apogee-runtime` directly, so a
//! headless test can substitute a fake and assert the launch states without a real prefix or
//! process. The real backend ([`runtime_backend::RuntimeLauncher`]) wraps `apogee-runtime`; the
//! opaque exit marker it returns is normalized to a code-less "the game exited" here (the game is a
//! non-child descendant of the runner, so no exit status can be reaped).
//!
//! Preparing and launching are two calls rather than one. What a launch runs is decided between them:
//! the prefix is brought up to date, and whatever loads into the game composes itself onto the plan.
//! Folding them back together would mean the flow could not see the prefix it is about to launch into.

use apogee_runtime::LaunchPlan;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use crate::command::Event;
use crate::error::CoreError;
use crate::model::{Profile, RunnerSelection};

pub(crate) mod desktop;
pub(crate) mod driver_cache;
pub(crate) mod kwin;
#[cfg(target_os = "linux")]
pub(crate) mod leftover;
pub(crate) mod runtime_backend;

/// What a profile asks its prefix to be: the runner that builds it, and the graphics options that are
/// the user's to choose rather than the catalog's to publish.
///
/// One value rather than a runner beside a loose flag, because all four prefix verbs need the whole of
/// it and a bare `bool` next to a runner can be passed in the wrong place without anything saying so.
/// It is not the profile itself: this seam has never needed an account, a game path, or a list of
/// companions, and handing it one would let it start reading them.
///
/// It names a managed runner and nothing else. A profile whose runner is unchosen or no longer
/// supported cannot be turned into one, so a backend never has to decide what to do with either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrefixRequest {
    /// The managed runner's name, as the catalog publishes it.
    pub(crate) runner_name: String,
    /// The managed runner's pinned version.
    pub(crate) runner_version: String,
    /// Install DXVK's `dxvk-nvapi` companion and override the prefix's nvapi DLLs onto it.
    pub(crate) nvapi: bool,
}

impl TryFrom<&Profile> for PrefixRequest {
    type Error = CoreError;

    /// # Errors
    /// [`CoreError::RunnerUnchosen`] or [`CoreError::RunnerUnsupported`] for a profile whose runner
    /// is not a managed one.
    fn try_from(profile: &Profile) -> Result<Self, CoreError> {
        let (runner_name, runner_version) = managed_runner(profile)?;
        Ok(Self {
            runner_name: runner_name.to_owned(),
            runner_version: runner_version.to_owned(),
            nvapi: profile.launch.nvapi,
        })
    }
}

/// The profile's managed runner, or the typed refusal for one that cannot launch.
pub(crate) fn managed_runner(profile: &Profile) -> Result<(&str, &str), CoreError> {
    match &profile.runner {
        RunnerSelection::Managed { name, version } => Ok((name, version)),
        RunnerSelection::Unchosen => Err(CoreError::RunnerUnchosen {
            profile: profile.id,
        }),
        RunnerSelection::Unsupported { runner } => Err(CoreError::RunnerUnsupported {
            profile: profile.id,
            runner: runner.clone(),
        }),
    }
}

/// A prepared-and-spawned game the flow supervises.
#[async_trait::async_trait]
pub(crate) trait GameHandle: Send + Sync {
    /// The resolved game process id.
    fn game_pid(&self) -> i32;
    /// A handle on where the game is now, for something that targets it again later, when the
    /// backend tracks one.
    fn tracker(&self) -> Option<apogee_runtime::GameTracker>;
    /// The prefix the game runs in, when the launch has one.
    fn prefix(&self) -> Option<apogee_runtime::Prefix>;
    /// Watch the game through its first moments and follow it if it replaces itself, after which
    /// [`Self::game_pid`] is the copy now running. Asked before anything targets the game.
    async fn settle(
        &self,
        cancel: &CancellationToken,
    ) -> Result<apogee_runtime::GameStart, CoreError>;
    /// Resolve when the game process exits (no exit status is available).
    async fn wait(&self) -> Result<(), CoreError>;
    /// Terminate the game process (targeted; not the whole prefix).
    async fn kill(&self) -> Result<(), CoreError>;
}

/// A prefix that is ready to launch into, and what the host can do through the runner that built it.
///
/// The capabilities come back from here rather than being read by the flow, because one of them is
/// only half a host fact: whether a launch can use ntsync depends on the kernel *and* on the runner
/// build, and only this seam has ever seen the runner. A flow that detected capabilities itself could
/// forget the second half, and forgetting it is silent in the worst direction (see
/// [`apogee_runtime::HostCaps::for_runner`]).
#[derive(Debug, Clone)]
pub(crate) struct Prepared {
    /// The initialized prefix. `None` means the backend has no real prefix to hand back, which only
    /// the test double does. A caller that needs one treats that as nothing to do rather than as a
    /// failure.
    pub(crate) prefix: Option<apogee_runtime::Prefix>,
    /// What the host supports as seen through the runner that was just prepared.
    pub(crate) caps: apogee_runtime::HostCaps,
    /// The graphics translation the prefix now has, ready for the launch environment to activate.
    /// `None` is a prefix with none, which sets no override rather than overriding to a DLL that is
    /// not there.
    pub(crate) dxvk: Option<apogee_runtime::DxvkEnv>,
    /// The verified catalog this preparation already fetched, when it needed one. Carried so a
    /// caller that also needs it does not download and re-verify the same signed file twice.
    pub(crate) catalog: Option<apogee_runtime::Catalog>,
    /// How the runner that built the prefix starts a program in it, which decides how a companion
    /// joins the game's wine session. `None` is a backend that prepared no runner at all.
    pub(crate) runner: Option<apogee_runtime::RunnerKind>,
}

/// A prefix that was looked at, and what the runtime made of it.
///
/// The prefix comes back with the diagnosis because the runtime's view is only half of one: what setup
/// a prefix is missing is the addon layer's answer, and asking it needs the same prefix handle this
/// seam already built. Handing back only the health would leave the flow able to report half the
/// question and unable to ask the other half.
#[derive(Debug, Clone)]
pub(crate) struct Examined {
    /// The prefix that was examined. `None` for a backend with no real prefix, as [`Prepared`].
    pub(crate) prefix: Option<apogee_runtime::Prefix>,
    /// The runtime's own diagnosis.
    pub(crate) health: apogee_runtime::PrefixHealth,
}

/// Prepares a runner/prefix and launches the supervised game.
#[async_trait::async_trait]
pub(crate) trait LaunchBackend: Send + Sync {
    /// Install the runner if needed and initialize the prefix, without launching anything.
    async fn prepare(
        &self,
        request: &PrefixRequest,
        prefix_dir: &std::path::Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Prepared, CoreError>;

    /// Report the prefix's drift against what it records, changing nothing.
    ///
    /// `None` is nothing to examine: a prefix that was never created, or a backend that has none at
    /// all (which only the test double is). It is not created here, and nothing is brought up to
    /// date: building or installing during a question about what is wrong would change the answer
    /// while it was being asked.
    async fn check_prefix(
        &self,
        request: &PrefixRequest,
        prefix_dir: &std::path::Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Option<Examined>, CoreError>;

    /// Apply a targeted fix for each problem that has one, and report what is left.
    async fn fix_prefix(
        &self,
        request: &PrefixRequest,
        prefix_dir: &std::path::Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Option<Examined>, CoreError>;

    /// Delete the prefix and build it again, handing back the fresh one.
    ///
    /// Handed back rather than dropped, because a rebuilt prefix has lost everything that was
    /// installed into it and putting that back is the caller's next step. `None` is a backend with no
    /// real prefix, as [`Self::prepare`].
    async fn recreate_prefix(
        &self,
        request: &PrefixRequest,
        prefix_dir: &std::path::Path,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Option<apogee_runtime::Prefix>, CoreError>;

    /// Spawn `plan` and supervise the game, relaying download/extract progress onto `events` as
    /// [`Event::Progress`]. Returns a handle to the running game.
    async fn launch(
        &self,
        plan: LaunchPlan,
        cancel: &CancellationToken,
        events: &UnboundedSender<Event>,
    ) -> Result<Box<dyn GameHandle>, CoreError>;

    /// How a program started now in `prefix` joins the session of the game running there as
    /// `game_pid` on the host, rather than start a second wine session beside it.
    async fn joining(&self, _prefix: &apogee_runtime::Prefix, _game_pid: i32) -> Joining {
        Joining::default()
    }
}

/// How a program started beside a running game joins that game's wine session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Joining {
    /// What the program's start has to carry.
    pub(crate) env: std::collections::BTreeMap<String, String>,
    /// Whether the program enters the game's container through the game's own process, rather than
    /// through the service the container's first program hosts.
    pub(crate) through_game: bool,
}

#[cfg(test)]
pub(crate) mod fake {
    //! An in-memory launch backend for the headless flow tests: it records the plan and returns a
    //! handle whose exit is test-controlled, so the `Launching`/`Running`/`Exited` sequence is
    //! assertable without a runner or a real process.

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use tokio::sync::Notify;

    use super::{
        CancellationToken, CoreError, Event, Examined, GameHandle, LaunchBackend, LaunchPlan,
        PrefixRequest, Prepared, UnboundedSender,
    };

    /// A diagnosis with no prefix behind it, for the reason `prepare` hands back none.
    fn examined(health: apogee_runtime::PrefixHealth) -> Examined {
        Examined {
            prefix: None,
            health,
        }
    }

    /// A fake backend. `exiting` returns handles that exit immediately (drives through to `Exited`);
    /// `running` returns handles that stay running until killed. `was_killed` reports whether any
    /// launched game's `kill()` ran (the Ctrl-C path).
    pub(crate) struct FakeLaunchBackend {
        recorded: Mutex<Vec<LaunchPlan>>,
        /// The prefix directories `prepare` was asked for, so a flow that has to prepare one before
        /// doing anything else can be checked on rather than taken on trust.
        prepared: Mutex<Vec<std::path::PathBuf>>,
        /// What every prefix verb was asked for, in call order. Recorded because what a profile asks
        /// its prefix to be is carried across this seam and nowhere else, so a field that stopped
        /// being read here would be one nothing could notice.
        requested: Mutex<Vec<PrefixRequest>>,
        auto_exit: bool,
        /// Whether `prepare` stops the way a runner does when the token fires mid-`wineboot`.
        cancel_prepare: bool,
        /// Whether `prepare` fails without cancellation, for retry-or-continue setup tests.
        fail_prepare: bool,
        killed: Arc<AtomicBool>,
        /// What `prepare` reports the host and runner resolve to.
        caps: apogee_runtime::HostCaps,
        /// What `prepare` reports the prefix's graphics translation to be.
        dxvk: Option<apogee_runtime::DxvkEnv>,
        /// What `prepare` reports the runner to be.
        runner: Option<apogee_runtime::RunnerKind>,
        /// What a check reports, and what a fix is asked to resolve.
        health: Option<apogee_runtime::PrefixHealth>,
        /// What a fix reports is left afterwards.
        residual: Option<apogee_runtime::PrefixHealth>,
        fixed: Arc<AtomicBool>,
        recreated: Arc<AtomicBool>,
        /// What a launched game's first moments come to.
        start: apogee_runtime::GameStart,
        /// Whether the run is stopped while those first moments are watched.
        cancel_on_settle: bool,
    }

    impl FakeLaunchBackend {
        /// A backend whose launched games exit immediately.
        pub(crate) fn exiting() -> Self {
            Self::with_auto_exit(true)
        }

        /// A backend whose launched games keep running until killed.
        pub(crate) fn running() -> Self {
            Self::with_auto_exit(false)
        }

        /// A backend whose `prepare` never finishes creating the prefix because the run was stopped.
        /// It hands back the error the real runner does, rather than a stand-in, because what is being
        /// checked is whether that error reads as a cancellation once it reaches the flow.
        pub(crate) fn cancelled_while_preparing() -> Self {
            Self {
                cancel_prepare: true,
                ..Self::with_auto_exit(true)
            }
        }

        pub(crate) fn failing_while_preparing() -> Self {
            Self {
                fail_prepare: true,
                ..Self::with_auto_exit(true)
            }
        }

        fn with_auto_exit(auto_exit: bool) -> Self {
            Self {
                recorded: Mutex::new(Vec::new()),
                prepared: Mutex::new(Vec::new()),
                requested: Mutex::new(Vec::new()),
                auto_exit,
                cancel_prepare: false,
                fail_prepare: false,
                killed: Arc::new(AtomicBool::new(false)),
                // A host that can do nothing in particular, so a test that does not care about the
                // environment gets the same answer on every machine.
                caps: apogee_runtime::HostCaps {
                    ntsync: false,
                    fsync: false,
                },
                dxvk: None,
                runner: Some(apogee_runtime::RunnerKind::Wine),
                health: None,
                residual: None,
                fixed: Arc::new(AtomicBool::new(false)),
                recreated: Arc::new(AtomicBool::new(false)),
                start: apogee_runtime::GameStart::Steady,
                cancel_on_settle: false,
            }
        }

        /// Stop the run while a launched game's first moments are watched, as a user who quits in
        /// those seconds does.
        pub(crate) fn stopped_while_settling(mut self) -> Self {
            self.cancel_on_settle = true;
            self
        }

        /// Let a launched game's first moments come to `start`, as a game that replaced itself (or
        /// went with nothing in its place) does.
        pub(crate) fn starting(mut self, start: apogee_runtime::GameStart) -> Self {
            self.start = start;
            self
        }

        /// Report `health` from a check, and `residual` from a fix.
        pub(crate) fn with_health(
            mut self,
            health: apogee_runtime::PrefixHealth,
            residual: apogee_runtime::PrefixHealth,
        ) -> Self {
            self.health = Some(health);
            self.residual = Some(residual);
            self
        }

        /// Whether a fix was applied.
        pub(crate) fn was_fixed(&self) -> bool {
            self.fixed.load(Ordering::SeqCst)
        }

        /// Whether the prefix was destroyed and built again.
        pub(crate) fn was_recreated(&self) -> bool {
            self.recreated.load(Ordering::SeqCst)
        }

        /// Report `caps` from `prepare`, standing in for a host and a runner that resolve to them.
        pub(crate) fn reporting(mut self, caps: apogee_runtime::HostCaps) -> Self {
            self.caps = caps;
            self
        }

        /// Report a prefix that has graphics translation installed, standing in for one a real
        /// preparation brought up to the published build.
        pub(crate) fn with_dxvk(mut self, dxvk: apogee_runtime::DxvkEnv) -> Self {
            self.dxvk = Some(dxvk);
            self
        }

        /// Report a runner of `kind` from `prepare`.
        pub(crate) fn on_runner(mut self, kind: apogee_runtime::RunnerKind) -> Self {
            self.runner = Some(kind);
            self
        }

        /// The prefix directories that were prepared, in order.
        pub(crate) fn prepared(&self) -> Vec<std::path::PathBuf> {
            self.prepared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// What each prefix verb was asked for, in call order.
        pub(crate) fn requested(&self) -> Vec<PrefixRequest> {
            self.requested
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// Record what a prefix verb was handed.
        fn record_request(&self, request: &PrefixRequest) {
            self.requested
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.clone());
        }

        /// The most recently launched plan, if any.
        pub(crate) fn last_plan(&self) -> Option<LaunchPlan> {
            self.recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last()
                .cloned()
        }

        /// How many launches were requested.
        pub(crate) fn launch_count(&self) -> usize {
            self.recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        }

        /// Whether a launched game was killed.
        pub(crate) fn was_killed(&self) -> bool {
            self.killed.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl LaunchBackend for FakeLaunchBackend {
        async fn prepare(
            &self,
            request: &PrefixRequest,
            prefix_dir: &std::path::Path,
            _cancel: &CancellationToken,
            _events: &UnboundedSender<Event>,
        ) -> Result<Prepared, CoreError> {
            self.record_request(request);
            self.prepared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(prefix_dir.to_path_buf());
            if self.cancel_prepare {
                return Err(apogee_runtime::RuntimeError::PrefixInit {
                    step: apogee_runtime::SetupStep::WinebootInit,
                    source: Box::new(apogee_runtime::StepCancelled),
                }
                .into());
            }
            if self.fail_prepare {
                return Err(CoreError::Launch {
                    detail: "scripted prefix preparation failure".to_owned(),
                });
            }
            // No prefix: a fake runner has no wine to initialize one with, and the flows that consume
            // one are written to treat its absence as nothing to do.
            Ok(Prepared {
                prefix: None,
                caps: self.caps,
                dxvk: self.dxvk.clone(),
                catalog: None,
                runner: self.runner,
            })
        }

        async fn check_prefix(
            &self,
            request: &PrefixRequest,
            _prefix_dir: &std::path::Path,
            _cancel: &CancellationToken,
            _events: &UnboundedSender<Event>,
        ) -> Result<Option<Examined>, CoreError> {
            self.record_request(request);
            Ok(self.health.clone().map(examined))
        }

        async fn fix_prefix(
            &self,
            request: &PrefixRequest,
            _prefix_dir: &std::path::Path,
            _cancel: &CancellationToken,
            _events: &UnboundedSender<Event>,
        ) -> Result<Option<Examined>, CoreError> {
            self.record_request(request);
            self.fixed.store(true, Ordering::SeqCst);
            // A fix resolves whatever the double was told to report, which is what lets a test tell
            // "the fix ran" from "the fix ran and something is still wrong".
            Ok(self.residual.clone().map(examined))
        }

        async fn recreate_prefix(
            &self,
            request: &PrefixRequest,
            _prefix_dir: &std::path::Path,
            _cancel: &CancellationToken,
            _events: &UnboundedSender<Event>,
        ) -> Result<Option<apogee_runtime::Prefix>, CoreError> {
            self.record_request(request);
            self.recreated.store(true, Ordering::SeqCst);
            // No prefix, for the reason `prepare` has none.
            Ok(None)
        }

        async fn launch(
            &self,
            plan: LaunchPlan,
            _cancel: &CancellationToken,
            _events: &UnboundedSender<Event>,
        ) -> Result<Box<dyn GameHandle>, CoreError> {
            self.recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(plan);
            let handle = FakeHandle {
                exited: Arc::new(Notify::new()),
                killed: self.killed.clone(),
                start: self.start,
                cancel_on_settle: self.cancel_on_settle,
                pid: std::sync::atomic::AtomicI32::new(fake_game_pid()),
            };
            if self.auto_exit {
                handle.exited.notify_one();
            }
            Ok(Box::new(handle))
        }
    }

    /// The pid a fake launch resolves. Its own: the addon layer refuses zero, which means "my whole
    /// process group", and a real pid keeps every consumer of it honest.
    pub(crate) fn fake_game_pid() -> i32 {
        std::process::id().cast_signed()
    }

    struct FakeHandle {
        exited: Arc<Notify>,
        killed: Arc<AtomicBool>,
        start: apogee_runtime::GameStart,
        cancel_on_settle: bool,
        pid: std::sync::atomic::AtomicI32,
    }

    #[async_trait::async_trait]
    impl GameHandle for FakeHandle {
        fn game_pid(&self) -> i32 {
            self.pid.load(Ordering::SeqCst)
        }

        fn tracker(&self) -> Option<apogee_runtime::GameTracker> {
            None
        }

        async fn settle(
            &self,
            cancel: &CancellationToken,
        ) -> Result<apogee_runtime::GameStart, CoreError> {
            if self.cancel_on_settle {
                cancel.cancel();
            }
            self.pid
                .store(self.start.target(self.game_pid()), Ordering::SeqCst);
            Ok(self.start)
        }

        fn prefix(&self) -> Option<apogee_runtime::Prefix> {
            None
        }

        async fn wait(&self) -> Result<(), CoreError> {
            self.exited.notified().await;
            Ok(())
        }

        async fn kill(&self) -> Result<(), CoreError> {
            self.killed.store(true, Ordering::SeqCst);
            self.exited.notify_one();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::Duration;

    use tokio::sync::mpsc;

    use super::fake::FakeLaunchBackend;
    use super::{CancellationToken, LaunchBackend, LaunchPlan, PrefixRequest};

    /// A request for a managed runner with nothing else asked for.
    fn request() -> PrefixRequest {
        PrefixRequest {
            runner_name: "wine-xiv".to_owned(),
            runner_version: "test".to_owned(),
            nvapi: false,
        }
    }

    fn plan() -> LaunchPlan {
        LaunchPlan::new(
            "/games/ffxiv/game/ffxiv_dx11.exe",
            "//**sqex0003redacted**//",
            BTreeMap::new(),
        )
    }

    #[tokio::test]
    async fn a_fake_backend_records_the_plan_and_exits() {
        let backend = FakeLaunchBackend::exiting();
        let (tx, _rx) = mpsc::unbounded_channel();
        let handle = backend
            .launch(plan(), &CancellationToken::new(), &tx)
            .await
            .unwrap();

        assert_eq!(backend.launch_count(), 1);
        assert_eq!(
            backend.last_plan().unwrap().program(),
            "/games/ffxiv/game/ffxiv_dx11.exe"
        );
        // An exiting handle resolves its wait immediately.
        handle.wait().await.unwrap();
    }

    /// The double has nothing to prepare, and the flows that ask it for a prefix have to be able to
    /// carry on without one.
    #[tokio::test]
    async fn a_fake_backend_prepares_no_prefix() {
        let backend = FakeLaunchBackend::exiting();
        let (tx, _rx) = mpsc::unbounded_channel();
        let prepared = backend
            .prepare(
                &request(),
                Path::new("/tmp/apogee-prefix"),
                &CancellationToken::new(),
                &tx,
            )
            .await
            .unwrap();
        assert!(prepared.prefix.is_none());
    }

    #[tokio::test]
    async fn a_running_fake_handle_waits_until_killed() {
        let backend = FakeLaunchBackend::running();
        let (tx, _rx) = mpsc::unbounded_channel();
        let handle = backend
            .launch(plan(), &CancellationToken::new(), &tx)
            .await
            .unwrap();

        // A running handle does not resolve on its own.
        tokio::select! {
            _ = handle.wait() => panic!("running handle resolved before kill"),
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        handle.kill().await.unwrap();
        handle.wait().await.unwrap();
    }
}
