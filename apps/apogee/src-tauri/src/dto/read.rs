//! Read-only core projections exposed as direct shell methods.

use apogee_core::{
    BundlePart, CatalogViewEntry, NextAction, NextCommand, NextVerb, PendingReading, ProgramName,
    ProgramRow, ProgramSetting, ProgramTier, Provenance, ResolvedSetup, SetupValue, SyncStatus,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::path::PathDto;
use super::store::GpuSelectDto;

/// One of the programs a profile can run with the game.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "ProgramName.ts")]
pub(crate) enum ProgramNameDto {
    Dalamud,
    Xivalexander,
    Act,
    /// A program this shell was not built to name. Never accepted in a request.
    #[serde(skip_deserializing)]
    Unknown,
}

impl From<ProgramName> for ProgramNameDto {
    #[allow(clippy::wildcard_enum_match_arm)]
    fn from(program: ProgramName) -> Self {
        match program {
            ProgramName::Dalamud => Self::Dalamud,
            ProgramName::Xivalexander => Self::Xivalexander,
            ProgramName::Act => Self::Act,
            _ => Self::Unknown,
        }
    }
}

impl ProgramNameDto {
    /// The core's program, or `None` for one this shell cannot name.
    pub(crate) const fn into_core(self) -> Option<ProgramName> {
        match self {
            Self::Dalamud => Some(ProgramName::Dalamud),
            Self::Xivalexander => Some(ProgramName::Xivalexander),
            Self::Act => Some(ProgramName::Act),
            Self::Unknown => None,
        }
    }
}

/// A program's switch on a profile, with what the signed catalog says about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "ProgramSetting.ts")]
pub(crate) struct ProgramSettingDto {
    program: ProgramNameDto,
    enabled: bool,
    /// When it starts, for a program whose start is the user's choice.
    start: Option<crate::dto::store::ProgramStartDto>,
    row: Option<ProgramRowDto>,
}

impl From<&ProgramSetting> for ProgramSettingDto {
    fn from(setting: &ProgramSetting) -> Self {
        Self {
            program: ProgramNameDto::from(setting.program),
            enabled: setting.enabled,
            start: setting.start.map(crate::dto::store::ProgramStartDto::from),
            row: setting.row.as_ref().map(ProgramRowDto::from),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
struct ProgramRowDto {
    tier: ProgramTierDto,
    caveats: Vec<String>,
    version: Option<String>,
    game_versions: Vec<String>,
    runners: Vec<RunnerPinDto>,
}

impl From<&ProgramRow> for ProgramRowDto {
    fn from(row: &ProgramRow) -> Self {
        Self {
            tier: ProgramTierDto::from(&row.tier),
            caveats: row.caveats.clone(),
            version: row.version.clone(),
            game_versions: row.game_versions.clone(),
            runners: row
                .runners
                .iter()
                .map(|(name, version)| RunnerPinDto {
                    name: name.clone(),
                    version: version.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
struct RunnerPinDto {
    name: String,
    version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ProgramTierDto {
    FirstClass,
    BestEffort { note: String },
    Unknown,
}

impl From<&ProgramTier> for ProgramTierDto {
    #[allow(clippy::wildcard_enum_match_arm)]
    fn from(tier: &ProgramTier) -> Self {
        match tier {
            ProgramTier::FirstClass => Self::FirstClass,
            ProgramTier::BestEffort { note } => Self::BestEffort { note: note.clone() },
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "SteamInstall.ts")]
pub(crate) struct SteamInstallDto {
    path: PathDto,
    confined: bool,
    compat_tool_installed: bool,
}

#[cfg(unix)]
impl From<&apogee_core::SteamInstall> for SteamInstallDto {
    fn from(install: &apogee_core::SteamInstall) -> Self {
        Self::new(&install.path, install.confined)
    }
}

#[cfg(unix)]
impl SteamInstallDto {
    fn new(path: &std::path::Path, confined: bool) -> Self {
        Self {
            path: PathDto::from(path),
            confined,
            compat_tool_installed: apogee_core::installed_compat_tool(path).is_some(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "NextAction.ts")]
pub(crate) struct NextActionDto {
    verb: NextVerbDto,
    command: NextCommandDto,
    pending: Option<PendingReadingDto>,
    resumable: bool,
    blocked: Option<String>,
    patching_available: bool,
}

impl From<&NextAction> for NextActionDto {
    fn from(action: &NextAction) -> Self {
        Self {
            verb: NextVerbDto::from(action.verb),
            command: NextCommandDto::from(action.command),
            pending: action.pending.map(PendingReadingDto::from),
            resumable: action.resumable,
            blocked: action.blocked.clone(),
            patching_available: action.patching_available,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
enum NextVerbDto {
    Play,
    UpdateAndPlay,
    Install,
    Resume,
    Repair,
    SignIn,
    AcceptTerms,
    WaitForMaintenance,
    CloseGameFirst,
    ChooseRunner,
    Unknown,
}

impl From<NextVerb> for NextVerbDto {
    fn from(verb: NextVerb) -> Self {
        match verb {
            NextVerb::Play => Self::Play,
            NextVerb::UpdateAndPlay => Self::UpdateAndPlay,
            NextVerb::Install => Self::Install,
            NextVerb::Resume => Self::Resume,
            NextVerb::Repair => Self::Repair,
            NextVerb::SignIn => Self::SignIn,
            NextVerb::AcceptTerms => Self::AcceptTerms,
            NextVerb::WaitForMaintenance => Self::WaitForMaintenance,
            NextVerb::CloseGameFirst => Self::CloseGameFirst,
            NextVerb::ChooseRunner => Self::ChooseRunner,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
enum NextCommandDto {
    Launch,
    PatchAndPlay,
    Install,
    Repair,
    Login,
    WaitForGate,
    ChooseRunner,
    Unknown,
}

impl From<NextCommand> for NextCommandDto {
    fn from(command: NextCommand) -> Self {
        match command {
            NextCommand::Launch => Self::Launch,
            NextCommand::PatchAndPlay => Self::PatchAndPlay,
            NextCommand::Install => Self::Install,
            NextCommand::Repair => Self::Repair,
            NextCommand::Login => Self::Login,
            NextCommand::WaitForGate => Self::WaitForGate,
            NextCommand::ChooseRunner => Self::ChooseRunner,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
struct PendingReadingDto {
    count: u32,
    bytes: u64,
    as_of: u64,
}

impl From<PendingReading> for PendingReadingDto {
    fn from(reading: PendingReading) -> Self {
        Self {
            count: reading.count,
            bytes: reading.bytes,
            as_of: reading.as_of,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "CatalogEntry.ts")]
pub(crate) struct CatalogEntryDto {
    name: String,
    version: String,
    installed: bool,
    available: bool,
    size: Option<u64>,
    recommended: bool,
}

impl From<&CatalogViewEntry> for CatalogEntryDto {
    fn from(entry: &CatalogViewEntry) -> Self {
        Self {
            name: entry.name.clone(),
            version: entry.version.clone(),
            installed: entry.installed,
            available: entry.available,
            size: entry.size,
            recommended: entry.recommended,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "ResolvedSetup.ts")]
pub(crate) struct ResolvedSetupDto {
    value: SetupValueDto,
    source: ProvenanceDto,
}

impl From<&ResolvedSetup> for ResolvedSetupDto {
    fn from(setup: &ResolvedSetup) -> Self {
        Self {
            value: SetupValueDto::from(&setup.value),
            source: ProvenanceDto::from(setup.source),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum SetupValueDto {
    Runner {
        name: String,
        version: Option<String>,
    },
    Sync {
        status: SyncStatusDto,
    },
    Gpu {
        selection: GpuSelectDto,
        identity: Option<String>,
    },
    Dxvk {
        version: Option<String>,
        nvapi: bool,
    },
    Dalamud {
        enabled: bool,
    },
    Program {
        program: ProgramNameDto,
        enabled: bool,
    },
    Unknown,
}

impl From<&SetupValue> for SetupValueDto {
    fn from(value: &SetupValue) -> Self {
        match value {
            SetupValue::Runner { name, version } => Self::Runner {
                name: name.clone(),
                version: version.clone(),
            },
            SetupValue::Sync(status) => Self::Sync {
                status: SyncStatusDto::from(*status),
            },
            SetupValue::Gpu {
                selection,
                identity,
            } => Self::Gpu {
                selection: GpuSelectDto::from(selection),
                identity: identity.clone(),
            },
            SetupValue::Dxvk { version, nvapi } => Self::Dxvk {
                version: version.clone(),
                nvapi: *nvapi,
            },
            SetupValue::Dalamud { enabled } => Self::Dalamud { enabled: *enabled },
            SetupValue::Program { program, enabled } => Self::Program {
                program: ProgramNameDto::from(*program),
                enabled: *enabled,
            },
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
enum SyncStatusDto {
    Ntsync,
    Fsync,
    Esync,
    None,
}

impl From<SyncStatus> for SyncStatusDto {
    fn from(status: SyncStatus) -> Self {
        match status {
            SyncStatus::Ntsync => Self::Ntsync,
            SyncStatus::Fsync => Self::Fsync,
            SyncStatus::Esync => Self::Esync,
            SyncStatus::None => Self::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
enum ProvenanceDto {
    Profile,
    Host,
    Catalog,
    Prefix,
    Default,
    Unknown,
}

impl From<Provenance> for ProvenanceDto {
    fn from(source: Provenance) -> Self {
        match source {
            Provenance::Profile => Self::Profile,
            Provenance::Host => Self::Host,
            Provenance::Catalog => Self::Catalog,
            Provenance::Prefix => Self::Prefix,
            Provenance::Default => Self::Default,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "BundlePart.ts")]
pub(crate) enum BundlePartDto {
    SystemReport,
    RecentLogs,
    Profiles,
    Settings,
    ShellFacts,
    Unknown,
}

impl From<BundlePart> for BundlePartDto {
    fn from(part: BundlePart) -> Self {
        match part {
            BundlePart::SystemReport => Self::SystemReport,
            BundlePart::RecentLogs => Self::RecentLogs,
            BundlePart::Profiles => Self::Profiles,
            BundlePart::Settings => Self::Settings,
            BundlePart::ShellFacts => Self::ShellFacts,
            _ => Self::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steam_install_keeps_path_confinement_and_registration_status() {
        let install = SteamInstallDto {
            path: PathDto::from(std::path::Path::new("steam-root")),
            confined: true,
            compat_tool_installed: false,
        };

        assert_eq!(
            serde_json::to_string(&install).unwrap_or_default(),
            r#"{"path":{"display":"steam-root","value":{"kind":"utf8","value":"steam-root"}},"confined":true,"compatToolInstalled":false}"#
        );
    }

    #[cfg(unix)]
    #[test]
    fn steam_install_projection_reads_the_actual_registration() {
        let root = tempfile::TempDir::new().expect("temporary Steam root");
        assert!(!SteamInstallDto::new(root.path(), false).compat_tool_installed);

        apogee_core::CompatTool::new(root.path().join("apogee-cli"), Vec::new())
            .install(root.path())
            .expect("compatibility-tool registration");

        assert!(SteamInstallDto::new(root.path(), false).compat_tool_installed);
    }

    #[test]
    fn next_action_keeps_every_decision_field() {
        let action = NextAction {
            verb: NextVerb::Resume,
            command: NextCommand::PatchAndPlay,
            pending: Some(PendingReading {
                count: 7,
                bytes: 42,
                as_of: 11,
            }),
            resumable: true,
            blocked: Some("state-no-service".to_owned()),
            patching_available: false,
        };

        let json = serde_json::to_string(&NextActionDto::from(&action)).unwrap_or_default();
        assert_eq!(
            json,
            r#"{"verb":"resume","command":"patchAndPlay","pending":{"count":7,"bytes":42,"asOf":11},"resumable":true,"blocked":"state-no-service","patchingAvailable":false}"#
        );
    }

    #[test]
    fn resolved_setup_keeps_value_and_provenance() {
        let cases = [
            (
                ResolvedSetup {
                    value: SetupValue::Runner {
                        name: "wine".to_owned(),
                        version: Some("1".to_owned()),
                    },
                    source: Provenance::Catalog,
                },
                r#"{"value":{"kind":"runner","name":"wine","version":"1"},"source":"catalog"}"#,
            ),
            (
                ResolvedSetup {
                    value: SetupValue::Sync(SyncStatus::Ntsync),
                    source: Provenance::Host,
                },
                r#"{"value":{"kind":"sync","status":"ntsync"},"source":"host"}"#,
            ),
            (
                ResolvedSetup {
                    value: SetupValue::Gpu {
                        selection: apogee_core::GpuSelect::VulkanDevice("10de:2482".to_owned()),
                        identity: Some("Discrete GPU".to_owned()),
                    },
                    source: Provenance::Profile,
                },
                r#"{"value":{"kind":"gpu","selection":{"kind":"vulkanDevice","value":"10de:2482"},"identity":"Discrete GPU"},"source":"profile"}"#,
            ),
            (
                ResolvedSetup {
                    value: SetupValue::Dxvk {
                        version: None,
                        nvapi: false,
                    },
                    source: Provenance::Default,
                },
                r#"{"value":{"kind":"dxvk","version":null,"nvapi":false},"source":"default"}"#,
            ),
            (
                ResolvedSetup {
                    value: SetupValue::Dalamud { enabled: true },
                    source: Provenance::Prefix,
                },
                r#"{"value":{"kind":"dalamud","enabled":true},"source":"prefix"}"#,
            ),
            (
                ResolvedSetup {
                    value: SetupValue::Program {
                        program: apogee_core::ProgramName::Act,
                        enabled: false,
                    },
                    source: Provenance::Profile,
                },
                r#"{"value":{"kind":"program","program":"act","enabled":false},"source":"profile"}"#,
            ),
        ];

        for (setup, expected) in cases {
            let json = serde_json::to_string(&ResolvedSetupDto::from(&setup)).unwrap_or_default();
            assert_eq!(json, expected);
        }
    }

    #[test]
    fn support_preview_is_typed_in_core_order() {
        let parts = apogee_core::support_bundle_contents()
            .into_iter()
            .map(BundlePartDto::from)
            .collect::<Vec<_>>();
        let json = serde_json::to_string(&parts).unwrap_or_default();

        assert_eq!(
            json,
            r#"["systemReport","recentLogs","profiles","settings","shellFacts"]"#
        );
    }
}
