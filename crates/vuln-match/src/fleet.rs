//! The pairs of ecosystem and package name a fleet runs, and the OSV records they select.

use crate::model::{FleetNames, OsvRecord, Package};
use crate::types::NameIndex;
use crate::version::{ecosystem_base, family_of};


/// True when the name holds that ecosystem.
fn holds(index: &NameIndex, name: &str, ecosystem: &str) -> bool {
    index.get(name).is_some_and(|ecosystems| ecosystems.contains(ecosystem))
}


/// True when the fleet runs exactly this ecosystem and name.
pub fn holds_pair(names: &FleetNames, ecosystem: &str, name: &str) -> bool {
    holds(&names.exact, name, ecosystem)
}


/// Adds a pair; false, and nothing added, when the set already holds `max` pairs and this one is new.
pub fn add_name(names: &mut FleetNames, ecosystem: &str, name: &str, max: usize) -> bool {
    if holds_pair(names, ecosystem, name) {
        true
    } else if names.pairs >= max {
        false
    } else {
        names.exact.entry(name.to_owned()).or_default().insert(ecosystem.to_owned());
        names
            .bare
            .entry(name.to_owned())
            .or_default()
            .insert(ecosystem_base(ecosystem).to_owned());
        names.pairs += 1;
        true
    }
}


/// Adds the packages of a family the matcher knows; false when one did not fit under `max`, at which point the set holds `max` pairs.
pub fn add_packages(names: &mut FleetNames, packages: &[Package], max: usize) -> bool {
    packages
        .iter()
        .filter(|package| family_of(&package.ecosystem).is_ok())
        .all(|package| add_name(names, &package.ecosystem, &package.name, max))
}


/// The matcher's rule (`applies_to`): the name is the same and the entry's ecosystem is the pair's own or the bare family of the pair's.
pub fn fleet_selected(names: &FleetNames, ecosystem: &str, name: &str) -> bool {
    holds(&names.exact, name, ecosystem) || (!ecosystem.contains(':') && holds(&names.bare, name, ecosystem))
}


/// True when a package of this ecosystem is inside the selection: an empty selection takes everything, else the exact name or the bare family of a selected name.
pub fn pair_selected(selection: &[String], ecosystem: &str) -> bool {
    selection.is_empty()
        || selection.iter().any(|selected| selected == ecosystem)
        || (!ecosystem.contains(':') && selection.iter().any(|selected| ecosystem_base(selected) == ecosystem))
}


/// The pairs of the fleet that a selection takes.
pub fn pairs_of_selection(fleet: &FleetNames, selection: &[String]) -> FleetNames {
    let mut names = FleetNames::default();
    fleet
        .exact
        .iter()
        .flat_map(|(name, ecosystems)| {
            ecosystems
                .iter()
                .filter(|ecosystem| pair_selected(selection, ecosystem))
                .map(move |ecosystem| (name, ecosystem))
        })
        .for_each(|(name, ecosystem)| {
            add_name(&mut names, ecosystem, name, usize::MAX);
        });
    names
}


/// The record with only the affected entries the fleet runs; `None` when none is left.
pub fn restrict_to_fleet(record: OsvRecord, names: &FleetNames) -> Option<OsvRecord> {
    let affected: Vec<_> = record
        .affected
        .into_iter()
        .filter(|entry| fleet_selected(names, &entry.package.ecosystem, &entry.package.name))
        .collect();
    (!affected.is_empty()).then_some(OsvRecord { affected, ..record })
}


/// True when every pair of `wanted` is in `held`.
pub fn is_covered(wanted: &FleetNames, held: &FleetNames) -> bool {
    wanted
        .exact
        .iter()
        .all(|(name, ecosystems)| held.exact.get(name).is_some_and(|known| ecosystems.is_subset(known)))
}


/// True when a package of a known family is outside the set the records were built with.
pub fn has_uncovered_package(held: &FleetNames, packages: &[Package]) -> bool {
    packages
        .iter()
        .any(|package| family_of(&package.ecosystem).is_ok() && !holds_pair(held, &package.ecosystem, &package.name))
}
