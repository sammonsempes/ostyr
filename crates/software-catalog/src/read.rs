//! One plan read: the catalogue, the assignment and the raw inventory outputs of one asset, each opened and read once.

use crate::api_model::{ActionView, AvailableGapView, GapView, PlanView};
use crate::available::parse_available;
use crate::catalogue::{parse_assignment, parse_catalogue, read_text};
use crate::files::{open_directory, open_inventory};
use crate::installed::parse_installed;
use crate::installed_rpm::parse_rpm_installed;
use crate::limits::Limits;
use crate::model::{Action, ActionKind, Available, Catalogue, Installed, Manager, Plan};
use crate::plan::plan_with;
use crate::read_error::ReadError;
use crate::source::manager_of;
use crate::types::Directory;
use core_config::parse::open_regular;
use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use vuln_match::inventory::{asset_of, INVENTORY_SUFFIX};


pub const SUFFIX_DPKG: &str = ".dpkg";


pub const SUFFIX_RPM: &str = ".rpm";


pub const SUFFIX_APT_AVAILABLE: &str = ".apt-available";


pub const SUFFIX_DNF_AVAILABLE: &str = ".dnf-available";


pub const CATALOGUE_LABEL: &str = "catalogue";


pub const ASSIGNMENT_LABEL: &str = "assignment";


pub const PATH_SEPARATORS: &[char] = &['/', '\\'];


#[derive(Debug, Clone)]
pub struct SoftwareFiles {
    pub catalogue_file: PathBuf,
    pub assignment_file: PathBuf,
    pub inventory_dir: PathBuf,
}


#[derive(Debug, Default)]
pub struct Inventory {
    pub installed: Installed,
    pub available: Vec<(Manager, Available)>,
}


/// The asset grammar of the inventory store, without a path separator: checked before any I/O.
pub fn checked_asset(asset: &str) -> Result<String, ReadError> {
    asset_of(OsStr::new(&format!("{asset}{INVENTORY_SUFFIX}")))
        .filter(|found| !found.contains(PATH_SEPARATORS))
        .ok_or(ReadError::BadAsset)
}


pub fn manager_text(manager: Manager) -> &'static str {
    match manager {
        Manager::Apt => "apt",
        Manager::Dnf => "dnf",
        Manager::Winget => "winget",
        Manager::Msi => "msi",
    }
}


pub fn kind_text(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Install => "install",
        ActionKind::Update => "update",
        ActionKind::Uninstall => "uninstall",
        ActionKind::NewerThanCatalogue => "newer_than_catalogue",
        ActionKind::Unknown => "unknown",
        ActionKind::NotInCatalogue => "not_in_catalogue",
        ActionKind::Unavailable => "unavailable",
        ActionKind::Held => "held",
        ActionKind::UninstallAmbiguous => "uninstall_ambiguous",
    }
}


pub fn read_document(path: &Path, label: &'static str, limits: &Limits) -> Result<String, ReadError> {
    let file = open_regular(path, label)?;
    Ok(read_text(file, limits)?)
}


pub fn merge_installed(first: Installed, second: Installed) -> Installed {
    Installed {
        read_managers: first.read_managers.union(&second.read_managers).copied().collect(),
        gaps: first.gaps.into_iter().chain(second.gaps).collect(),
        rows: first.rows.into_iter().chain(second.rows).collect(),
        not_installed: first.not_installed.saturating_add(second.not_installed),
        other_source: first.other_source.saturating_add(second.other_source),
        unreadable_versions: first.unreadable_versions.saturating_add(second.unreadable_versions),
    }
}


pub fn open_part(directory: &Directory, asset: &str, suffix: &str) -> Result<Option<File>, ReadError> {
    Ok(open_inventory(directory, &format!("{asset}{suffix}"))?)
}


/// The raw outputs of the managers found for the asset; none at all is `NoInventory`, an unreadable one is `InventoryGap`.
pub fn read_inventory(dir: &Path, asset: &str, limits: &Limits) -> Result<Inventory, ReadError> {
    let directory = open_directory(dir)?;
    let dpkg = open_part(&directory, asset, SUFFIX_DPKG)?;
    let rpm = open_part(&directory, asset, SUFFIX_RPM)?;
    let apt_names = open_part(&directory, asset, SUFFIX_APT_AVAILABLE)?;
    let dnf_names = open_part(&directory, asset, SUFFIX_DNF_AVAILABLE)?;
    let found = [&dpkg, &rpm, &apt_names, &dnf_names].iter().filter(|part| part.is_some()).count();
    let installed = [
        dpkg.map(|file| parse_installed(file, limits)).transpose()?,
        rpm.map(|file| parse_rpm_installed(file, limits)).transpose()?,
    ]
    .into_iter()
    .flatten()
    .fold(Installed::default(), merge_installed);
    let available = [
        apt_names
            .map(|file| parse_available(file, Manager::Apt, limits))
            .transpose()?
            .map(|names| (Manager::Apt, names)),
        dnf_names
            .map(|file| parse_available(file, Manager::Dnf, limits))
            .transpose()?
            .map(|names| (Manager::Dnf, names)),
    ]
    .into_iter()
    .flatten()
    .collect();
    (found > 0).then_some(Inventory { installed, available }).ok_or(ReadError::NoInventory)
}


pub fn all_available(parts: &[(Manager, Available)]) -> Available {
    parts.iter().fold(Available::default(), |mut merged, (_manager, part)| {
        merged.names.extend(part.names.iter().cloned());
        merged
    })
}


pub fn action_view(catalogue: &Catalogue, action: &Action) -> Option<ActionView> {
    catalogue.entries.iter().find(|entry| entry.name == action.name).map(|entry| ActionView {
        kind: kind_text(action.kind),
        name: action.name.clone(),
        manager: manager_text(manager_of(&entry.source)),
        package: action.package.clone(),
        installed_version: action.installed_version.clone(),
        target_version: action.target_version.clone(),
        reason: action.reason,
    })
}


pub fn view_of(asset: &str, catalogue: &Catalogue, inventory: &Inventory, plan: &Plan) -> PlanView {
    let (foreign, own): (Vec<&Action>, Vec<&Action>) = plan.actions.iter().partition(|action| action.kind == ActionKind::NotInCatalogue);
    PlanView {
        asset: asset.to_owned(),
        actions: own.into_iter().filter_map(|action| action_view(catalogue, action)).collect(),
        refused_uninstalls: plan.refused_uninstalls.clone(),
        inventory_gaps: plan
            .inventory_gaps
            .iter()
            .map(|gap| GapView {
                manager: manager_text(gap.manager),
                over_limit: gap.over_limit,
                malformed: gap.malformed,
                duplicate_ids: gap.duplicate_ids,
            })
            .collect(),
        available_gaps: inventory
            .available
            .iter()
            .filter(|(_manager, part)| part.malformed.saturating_add(part.over_limit) > 0)
            .map(|(manager, part)| AvailableGapView {
                manager: manager_text(*manager),
                over_limit: part.over_limit,
                malformed: part.malformed,
            })
            .collect(),
        not_in_catalogue: foreign.len(),
    }
}


/// The plan of one asset from files read now: one snapshot per call, the asset checked before any I/O.
pub fn read_plan(files: &SoftwareFiles, asset: &str, limits: &Limits) -> Result<PlanView, ReadError> {
    let name = checked_asset(asset)?;
    let catalogue_text = read_document(&files.catalogue_file, CATALOGUE_LABEL, limits)?;
    let assignment_text = read_document(&files.assignment_file, ASSIGNMENT_LABEL, limits)?;
    let catalogue = parse_catalogue(&catalogue_text, limits)?;
    let assignment = parse_assignment(&assignment_text, limits)?;
    let inventory = read_inventory(&files.inventory_dir, &name, limits)?;
    let plan = plan_with(
        &catalogue,
        &assignment,
        &inventory.installed,
        &all_available(&inventory.available),
        limits,
    )?;
    Ok(view_of(&name, &catalogue, &inventory, &plan))
}
