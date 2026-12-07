//! The three programs a profile can run with the game, and the consent that turning one on takes.
//!
//! A profile holds one switch per program and nothing else: what each program *is* (its version, the
//! game versions and runners it was validated on, what it costs) is published in the signed component
//! catalog and read from there. This module is where the two meet, so a shell can render a program's
//! switch and its row without knowing which of the three is an injectable and which a companion.

use apogee_addons::manifest::InjectableKind;
use apogee_addons::{ComponentManifest, ExternalAddon, SupportTier};

use crate::model::{LaunchSettings, Profile, ProgramStart};

/// One of the programs a profile can switch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProgramName {
    /// Dalamud, loaded into the game by wrapping its launch.
    Dalamud,
    /// XivAlexander, started beside the game in its wine session.
    Xivalexander,
    /// ACT with the FFXIV parsing plugin, started beside the game in its wine session.
    Act,
}

impl ProgramName {
    /// Every program, in the order a report lists them.
    pub const ALL: [Self; 3] = [Self::Dalamud, Self::Xivalexander, Self::Act];

    /// The name the setting and the catalog row both go by.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Dalamud => "dalamud",
            Self::Xivalexander => "xivalexander",
            Self::Act => "act",
        }
    }

    /// The program a setting or row name names, or `None` for any other.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|name| name.key() == key)
    }

    /// Whether turning it on takes a [`ProgramConsent`].
    ///
    /// The two companions do: each is a third-party program started in the game's wine session with
    /// the same access to the game, the user's files and their stored sign-in as the launcher.
    /// Dalamud's switch predates the consent value and joins it when the shell can ask.
    #[must_use]
    pub const fn needs_consent(self) -> bool {
        !matches!(self, Self::Dalamud)
    }

    /// Whether `launch` has it on.
    #[must_use]
    pub const fn is_on(self, launch: &LaunchSettings) -> bool {
        match self {
            Self::Dalamud => launch.dalamud,
            Self::Xivalexander => launch.xivalexander,
            Self::Act => launch.act,
        }
    }

    /// Switch it on or off in `launch`.
    pub const fn set(self, launch: &mut LaunchSettings, on: bool) {
        match self {
            Self::Dalamud => launch.dalamud = on,
            Self::Xivalexander => launch.xivalexander = on,
            Self::Act => launch.act = on,
        }
    }

    /// When `launch` has it start, for a program whose start is the user's choice; `None` for one
    /// that only works loaded with the game. Dalamud is part of the game's own launch, and
    /// XivAlexander hooks the game as it starts, so neither can be opened into a running game.
    #[must_use]
    pub const fn start(self, launch: &LaunchSettings) -> Option<ProgramStart> {
        match self {
            Self::Act => Some(launch.act_start),
            Self::Dalamud | Self::Xivalexander => None,
        }
    }

    /// Set when it starts in `launch`. Returns `false`, changing nothing, for a program whose start
    /// is not a choice (see [`Self::start`]).
    pub const fn set_start(self, launch: &mut LaunchSettings, start: ProgramStart) -> bool {
        match self {
            Self::Act => {
                launch.act_start = start;
                true
            }
            Self::Dalamud | Self::Xivalexander => false,
        }
    }

    /// Whether a launch of `launch` starts it once the game is up.
    #[must_use]
    pub const fn starts_with_game(self, launch: &LaunchSettings) -> bool {
        self.is_on(launch) && !matches!(self.start(launch), Some(ProgramStart::WhenOpened))
    }

    /// How the desktop shows it, for a program that is an application of its own: one the user opens
    /// from the application menu and closes like any other, in a taskbar entry of its own. `None`
    /// for one that only runs inside the game. Exactly the programs whose start is a choice (see
    /// [`Self::start`]), since an application is what can be opened into a running game.
    #[must_use]
    pub(crate) const fn desktop_app(self) -> Option<DesktopApp> {
        match self {
            Self::Act => Some(DesktopApp {
                identity: "apogee-act",
                name: "Advanced Combat Tracker",
                comment: "Opens ACT beside the running game",
                exe: "Apogee/ACT/Advanced Combat Tracker.exe",
                window_title: "Advanced Combat Tracker",
            }),
            Self::Dalamud | Self::Xivalexander => None,
        }
    }

    /// The name the application menu shows it under, for a program that is an application.
    #[must_use]
    pub fn desktop_name(self) -> Option<&'static str> {
        self.desktop_app().map(|app| app.name)
    }

    /// The icon name its menu entry is installed under, for a program that is an application.
    #[must_use]
    pub fn desktop_icon(self) -> Option<&'static str> {
        self.desktop_app().map(|app| app.identity)
    }

    /// The title every window it opens starts with, for a program that runs inside the game's own
    /// process: its windows are the game's, so they stay with the game in the taskbar and are never
    /// raised above it. `None` for one that opens no windows, or one that is an application.
    #[must_use]
    pub(crate) const fn game_window_title(self) -> Option<&'static str> {
        match self {
            Self::Xivalexander => Some("XivAlexander"),
            Self::Dalamud | Self::Act => None,
        }
    }
}

/// What the Linux desktop knows a program by when it is an application of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DesktopApp {
    /// The basename its icon and desktop entry are installed under, which is also the desktop file
    /// its taskbar rule names and the group of that rule.
    pub(crate) identity: &'static str,
    /// Its name in the application menu.
    pub(crate) name: &'static str,
    /// Its entry's comment.
    pub(crate) comment: &'static str,
    /// Its executable, relative to the prefix's `C:`, which its icon is read from.
    pub(crate) exe: &'static str,
    /// The title its main window starts with. That window stays an ordinary one, out of the layer
    /// its overlays are raised into, and is what its taskbar entry gathers.
    pub(crate) window_title: &'static str,
}

impl DesktopApp {
    /// Every program that is an application, in the order a report lists them.
    pub(crate) fn all() -> impl Iterator<Item = (ProgramName, Self)> {
        ProgramName::ALL
            .into_iter()
            .filter_map(|program| program.desktop_app().map(|app| (program, app)))
    }

    /// Those `launch` has on.
    pub(crate) fn on(launch: &LaunchSettings) -> Vec<Self> {
        Self::all()
            .filter(|(program, _)| program.is_on(launch))
            .map(|(_, app)| app)
            .collect()
    }
}

/// How well the catalog says a program is supported here.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProgramTier {
    /// It works here as well as it works anywhere.
    FirstClass,
    /// It works with a cost, stated in `note`.
    BestEffort { note: String },
}

/// What the signed catalog says about one program.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgramRow {
    pub program: ProgramName,
    pub tier: ProgramTier,
    /// What the user should know before enabling it, beyond what the tier says.
    pub caveats: Vec<String>,
    /// The pinned version, for a program the catalog pins. Dalamud follows its own distribution.
    pub version: Option<String>,
    /// The game versions it was validated on. Empty for one the catalog does not gate by version.
    pub game_versions: Vec<String>,
    /// The runners it was validated on, as `(name, version)`. Empty for one not gated by runner.
    pub runners: Vec<(String, String)>,
}

/// One program's switch on a profile, with the catalog's row for it when one could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgramSetting {
    pub program: ProgramName,
    pub enabled: bool,
    /// When it starts, for a program whose start is the user's choice (see [`ProgramName::start`]).
    pub start: Option<ProgramStart>,
    /// `None` when the catalog was unreadable or carries no row for it.
    pub row: Option<ProgramRow>,
}

/// The user was shown what running a program beside the game grants it and said yes.
///
/// Holds nothing, and is neither `Clone`, `Copy`, `Default`, nor deserializable, with a private field,
/// so it cannot be conjured by a struct literal or produced by parsing a request. Taken by value, so
/// one grant authorizes one write. The constructor is confined to the layers that put the question to
/// a user (a typed command, a native confirmation) and is greppable, so that confinement is checkable.
#[derive(Debug)]
pub struct ProgramConsent(());

impl ProgramConsent {
    /// The user asked for this themselves, knowing what it grants.
    #[must_use]
    pub const fn granted() -> Self {
        Self(())
    }
}

/// Why a profile write needs a [`ProgramConsent`], or `None` when it grants nothing new.
///
/// What needs one is anything that newly lets code run beside the game: a companion program switched
/// on, a companion row of the user's own that is new, changed, or switched on, a launch wrapper that
/// is new, or an environment entry that is new or changed (a variable such as `LD_PRELOAD` or
/// `WINEDLLOVERRIDES` loads code into the game as surely as a companion does). Switching anything off,
/// removing a row, wrapper or variable, and rewriting any of them unchanged need none, so a shell
/// round-tripping a profile it did not touch is never refused.
pub(crate) fn consent_needed(stored: &Profile, next: &Profile) -> Option<String> {
    if let Some(program) = ProgramName::ALL.into_iter().find(|program| {
        program.needs_consent() && program.is_on(&next.launch) && !program.is_on(&stored.launch)
    }) {
        return Some(program.key().to_owned());
    }
    next.external
        .iter()
        .find(|row| row.enabled() && !stored.external.contains(row))
        .map(|row| row.program().to_string_lossy().into_owned())
        .or_else(|| {
            next.launch
                .wrappers
                .iter()
                .find(|wrapper| !stored.launch.wrappers.contains(wrapper))
                .cloned()
        })
        .or_else(|| {
            next.launch
                .extra_env
                .iter()
                .find(|entry| !stored.launch.extra_env.contains(entry))
                .map(|(name, _)| name.clone())
        })
}

/// Whether any companion is configured on `profile`: a curated program switched on, or a row of the
/// user's own that is enabled. A companion has the launcher's access to the session, which is what
/// several launch rules key on.
pub(crate) fn companions_configured(profile: &Profile) -> bool {
    ProgramName::ALL
        .into_iter()
        .any(|program| program.needs_consent() && program.is_on(&profile.launch))
        || profile.external.iter().any(ExternalAddon::enabled)
}

/// The catalog's row for `program`, projected for a report.
pub(crate) fn row(manifest: &ComponentManifest, program: ProgramName) -> Option<ProgramRow> {
    if program == ProgramName::Dalamud {
        let entry = manifest.injectable(InjectableKind::Dalamud)?;
        return Some(ProgramRow {
            program,
            tier: tier(&entry.tier),
            caveats: entry.caveats.clone(),
            version: None,
            game_versions: Vec::new(),
            runners: Vec::new(),
        });
    }
    let entry = manifest.program(program.key())?;
    Some(ProgramRow {
        program,
        tier: tier(&entry.tier),
        caveats: entry.caveats.clone(),
        version: Some(entry.version.clone()),
        game_versions: entry.game_versions.clone(),
        runners: entry
            .runners
            .iter()
            .map(|pin| (pin.name.clone(), pin.version.clone()))
            .collect(),
    })
}

fn tier(tier: &SupportTier) -> ProgramTier {
    match tier.note() {
        Some(note) => ProgramTier::BestEffort {
            note: note.to_owned(),
        },
        None => ProgramTier::FirstClass,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use apogee_addons::{RunIn, Trigger};
    use uuid::Uuid;

    use super::*;

    /// A program is an application exactly when its start is a choice, and an application's windows
    /// are never also the game's.
    #[test]
    fn the_applications_are_the_programs_that_can_be_opened() {
        let launch = LaunchSettings::default();
        for program in ProgramName::ALL {
            assert_eq!(
                program.desktop_app().is_some(),
                program.start(&launch).is_some(),
                "{}",
                program.key()
            );
            assert!(program.desktop_app().is_none() || program.game_window_title().is_none());
        }
        let identities: Vec<_> = DesktopApp::all().map(|(_, app)| app.identity).collect();
        let mut unique = identities.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(identities.len(), unique.len());
        assert!(identities.iter().all(|id| id.starts_with("apogee-")));
    }

    /// Only ACT's start is a choice; it defaults to the game's, and only a program that is on starts.
    #[test]
    fn only_act_can_be_left_to_open_later() {
        let mut launch = LaunchSettings::default();
        assert_eq!(
            ProgramName::Act.start(&launch),
            Some(ProgramStart::WhenOpened)
        );
        launch.act = true;
        assert!(!ProgramName::Act.starts_with_game(&launch));
        assert!(ProgramName::Act.set_start(&mut launch, ProgramStart::WithGame));
        assert!(ProgramName::Act.starts_with_game(&launch));
        for fixed in [ProgramName::Dalamud, ProgramName::Xivalexander] {
            assert_eq!(fixed.start(&launch), None);
            assert!(!fixed.set_start(&mut launch, ProgramStart::WhenOpened));
        }
    }

    /// A new profile opens ACT only when asked, but one stored before the choice existed, with no
    /// start recorded, keeps starting it with the game as it always did.
    #[test]
    fn act_opens_when_asked_unless_the_profile_predates_the_choice() {
        let new = LaunchSettings::default();
        assert_eq!(new.act_start, ProgramStart::WhenOpened);

        let mut stored = serde_json::to_value(&new).unwrap();
        stored.as_object_mut().unwrap().remove("act_start").unwrap();
        let old: LaunchSettings = serde_json::from_value(stored).unwrap();
        assert_eq!(old.act_start, ProgramStart::WithGame);
    }

    fn profile() -> Profile {
        Profile::new(
            "Main",
            Uuid::nil(),
            PathBuf::from("/game"),
            crate::RunnerSelection::Unchosen,
        )
    }

    fn tool(path: &str) -> ExternalAddon {
        ExternalAddon::new(
            path,
            Vec::new(),
            RunIn::Prefix,
            Trigger::WithGame {
                keep_after_close: false,
            },
        )
        .unwrap()
    }

    #[test]
    fn a_new_wrapper_or_environment_entry_needs_consent_and_removing_one_does_not() {
        let stored = profile();
        let mut wrapped = stored.clone();
        wrapped.launch.wrappers = vec!["sh".to_owned(), "-c".to_owned()];
        assert_eq!(consent_needed(&stored, &wrapped).as_deref(), Some("sh"));
        assert_eq!(consent_needed(&wrapped, &stored), None);
        assert_eq!(consent_needed(&wrapped, &wrapped), None);

        let mut preload = stored.clone();
        preload
            .launch
            .extra_env
            .push(("LD_PRELOAD".to_owned(), "/tmp/a.so".to_owned()));
        assert_eq!(
            consent_needed(&stored, &preload).as_deref(),
            Some("LD_PRELOAD")
        );
        // A changed value is new code as much as a new name is.
        let mut changed = preload.clone();
        changed.launch.extra_env[0].1 = "/tmp/b.so".to_owned();
        assert_eq!(
            consent_needed(&preload, &changed).as_deref(),
            Some("LD_PRELOAD")
        );
        assert_eq!(consent_needed(&preload, &stored), None);
    }

    #[test]
    fn turning_a_companion_on_needs_consent_and_turning_it_off_does_not() {
        let stored = profile();
        let mut on = stored.clone();
        on.launch.act = true;
        assert_eq!(consent_needed(&stored, &on).as_deref(), Some("act"));
        // Back off again, and a save of what is already stored: neither grants anything.
        assert_eq!(consent_needed(&on, &stored), None);
        assert_eq!(consent_needed(&on, &on), None);
    }

    /// Dalamud's toggle is not gated yet; gating it now would break the one switch a shell already
    /// writes, before the shell has any way to ask.
    #[test]
    fn dalamud_is_not_gated_yet() {
        let stored = profile();
        let mut on = stored.clone();
        on.launch.dalamud = true;
        assert_eq!(consent_needed(&stored, &on), None);
    }

    #[test]
    fn a_new_changed_or_reenabled_row_needs_consent_and_a_removed_or_disabled_one_does_not() {
        let mut stored = profile();
        stored.external.push(tool("/tools/a.exe"));

        let mut added = stored.clone();
        added.external.push(tool("/tools/b.exe"));
        assert!(consent_needed(&stored, &added).is_some());

        let mut changed = stored.clone();
        changed.external[0] = tool("/tools/elsewhere.exe");
        assert!(consent_needed(&stored, &changed).is_some());

        let mut disabled = stored.clone();
        disabled.external[0].set_enabled(false);
        assert_eq!(consent_needed(&stored, &disabled), None);
        assert!(
            consent_needed(&disabled, &stored).is_some(),
            "switching a row back on runs it again"
        );

        let mut removed = stored.clone();
        removed.external.clear();
        assert_eq!(consent_needed(&stored, &removed), None);
    }
}
