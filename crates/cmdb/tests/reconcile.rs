#[path = "common/types.rs"]
mod types;


use cmdb::error::CmdbError;
use cmdb::model::{Asset, AssetKind, Attribute, Event, IdentityKey, Lifecycle, Observation, Resolution};
use cmdb::reconcile::{find_asset, new_asset, reconcile, MAX_OBSERVATION_ATTRIBUTES};
use cmdb::types::TruthMap;
use std::collections::BTreeMap;
use types::TestResult;


const AFTER_CREATION: usize = 2;


const MAC_AA: &str = "02-00-00-00-00-AA";


const MAC_BB: &str = "02-00-00-00-00-BB";


const MAC_BB_ID: &str = "mac:02-00-00-00-00-BB";


const MAC_M: &str = "02-00-00-00-00-0A";


fn observation(source: &str, keys: &[(IdentityKey, &str)], attributes: &[(&str, &str)]) -> Observation {
    Observation {
        source: source.to_string(),
        kind: AssetKind::Server,
        keys: keys.iter().map(|(key, value)| (*key, value.to_string())).collect(),
        attributes: attributes.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
    }
}


fn asset(id: &str, keys: &[(IdentityKey, &str)], lifecycle: Lifecycle) -> Asset {
    Asset {
        id: id.to_string(),
        kind: AssetKind::Server,
        lifecycle,
        keys: keys.iter().map(|(key, value)| (*key, value.to_string())).collect(),
        attributes: BTreeMap::new(),
    }
}


fn truth(pairs: &[(&str, &str)]) -> TruthMap {
    pairs.iter().map(|(name, source)| (name.to_string(), source.to_string())).collect()
}


fn attribute(value: &str, source: &str) -> Attribute {
    Attribute {
        value: value.to_string(),
        source: source.to_string(),
    }
}


fn with_owner(owner: &str, source: &str) -> Asset {
    let mut existing = asset("a", &[(IdentityKey::Name, "web1")], Lifecycle::InService);
    existing.attributes.insert("owner".to_string(), attribute(owner, source));
    existing
}


#[test]
fn strongest_key_wins_over_weaker_match() -> TestResult {
    let inventory = vec![
        asset("by-name", &[(IdentityKey::Name, "web1")], Lifecycle::InService),
        asset("by-serial", &[(IdentityKey::SerialNumber, "SN1")], Lifecycle::InService),
    ];
    let seen = observation("osquery", &[(IdentityKey::Name, "web1"), (IdentityKey::SerialNumber, "SN1")], &[]);
    let found = find_asset(&inventory, &seen).map(|found| found.id.clone());
    assert_eq!(found, Some("by-serial".to_string()));
    Ok(())
}


#[test]
fn weaker_key_matches_when_stronger_is_unknown() -> TestResult {
    let inventory = vec![asset("a", &[(IdentityKey::Name, "web1")], Lifecycle::InService)];
    let seen = observation("dhcp", &[(IdentityKey::Mac, MAC_AA), (IdentityKey::Name, "web1")], &[]);
    let outcome = reconcile(&inventory, &seen, &TruthMap::new())?;
    assert_eq!(outcome.inventory.len(), 1);
    let merged = outcome.inventory.first().ok_or("empty")?;
    assert_eq!(merged.keys.get(&IdentityKey::Mac), Some(&MAC_AA.to_string()));
    assert_eq!(merged.keys.get(&IdentityKey::Name), Some(&"web1".to_string()));
    assert!(outcome.events.is_empty());
    Ok(())
}


#[test]
fn unknown_observation_creates_asset_without_touching_input() -> TestResult {
    let inventory = vec![asset("a", &[(IdentityKey::Name, "web1")], Lifecycle::InService)];
    let before = inventory.clone();
    let seen = observation("osquery", &[(IdentityKey::Mac, MAC_BB), (IdentityKey::Name, "db1")], &[("os", "linux")]);
    let outcome = reconcile(&inventory, &seen, &TruthMap::new())?;
    assert_eq!(inventory, before);
    assert_eq!(outcome.inventory.len(), AFTER_CREATION);
    let created = outcome.inventory.get(1).ok_or("missing")?;
    assert_eq!(created.id, MAC_BB_ID);
    assert_eq!(created.lifecycle, Lifecycle::InService);
    assert_eq!(created.attributes.get("os"), Some(&attribute("linux", "osquery")));
    assert_eq!(
        outcome.events,
        vec![Event::Created {
            asset: MAC_BB_ID.to_string()
        }]
    );
    Ok(())
}


#[test]
fn a_derived_id_owned_by_another_asset_is_refused_and_never_overwrites_it() -> TestResult {
    let inventory = vec![asset("serial_number:SN9", &[(IdentityKey::Name, "other")], Lifecycle::InService)];
    let seen = observation("osquery", &[(IdentityKey::SerialNumber, "SN9")], &[("os", "linux")]);
    let refused = reconcile(&inventory, &seen, &TruthMap::new()).err().ok_or("accepted")?;
    assert_eq!(
        refused,
        CmdbError::IdCollision {
            id: "serial_number:SN9".to_string()
        }
    );
    assert!(refused.to_string().contains("serial_number:SN9"));
    Ok(())
}


#[test]
fn observation_without_key_is_refused() -> TestResult {
    let seen = observation("dhcp", &[], &[]);
    assert_eq!(
        new_asset(&seen).err(),
        Some(CmdbError::NoIdentity {
            source_name: "dhcp".to_string()
        })
    );
    let refused = reconcile(&[], &seen, &TruthMap::new()).err().ok_or("accepted")?;
    assert!(refused.to_string().contains("dhcp"));
    Ok(())
}


#[test]
fn source_of_truth_overrides_and_conflict_is_logged() -> TestResult {
    let seen = observation("git", &[(IdentityKey::Name, "web1")], &[("owner", "bob")]);
    let outcome = reconcile(&[with_owner("alice", "rmm")], &seen, &truth(&[("owner", "git")]))?;
    let merged = outcome.inventory.first().ok_or("empty")?;
    assert_eq!(merged.attributes.get("owner"), Some(&attribute("bob", "git")));
    assert_eq!(outcome.conflicts.len(), 1);
    let conflict = outcome.conflicts.first().ok_or("none")?;
    assert_eq!(conflict.asset, "a");
    assert_eq!(conflict.attribute, "owner");
    assert_eq!(conflict.current, attribute("alice", "rmm"));
    assert_eq!(conflict.observed, attribute("bob", "git"));
    assert_eq!(conflict.resolution, Resolution::TookObserved);
    Ok(())
}


#[test]
fn non_authoritative_source_keeps_current_value() -> TestResult {
    let seen = observation("rmm", &[(IdentityKey::Name, "web1")], &[("owner", "bob")]);
    let outcome = reconcile(&[with_owner("alice", "git")], &seen, &truth(&[("owner", "git")]))?;
    let merged = outcome.inventory.first().ok_or("empty")?;
    assert_eq!(merged.attributes.get("owner"), Some(&attribute("alice", "git")));
    assert_eq!(
        outcome.conflicts.first().map(|conflict| conflict.resolution),
        Some(Resolution::KeptCurrent)
    );
    Ok(())
}


#[test]
fn undeclared_attribute_keeps_current_and_is_undecided() -> TestResult {
    let existing = with_owner("alice", "git");
    let seen = observation("rmm", &[(IdentityKey::Name, "web1")], &[("owner", "bob")]);
    let outcome = reconcile(std::slice::from_ref(&existing), &seen, &TruthMap::new())?;
    assert_eq!(outcome.inventory, vec![existing.clone()]);
    assert_eq!(outcome.conflicts.first().map(|conflict| conflict.resolution), Some(Resolution::Undecided));
    let elsewhere = reconcile(&[existing], &seen, &truth(&[("owner", "cloud")]))?;
    assert_eq!(
        elsewhere.conflicts.first().map(|conflict| conflict.resolution),
        Some(Resolution::Undecided)
    );
    Ok(())
}


#[test]
fn same_value_and_same_source_do_not_conflict() -> TestResult {
    let existing = with_owner("alice", "git");
    let same = observation("rmm", &[(IdentityKey::Name, "web1")], &[("owner", "alice")]);
    let unchanged = reconcile(std::slice::from_ref(&existing), &same, &TruthMap::new())?;
    assert!(unchanged.conflicts.is_empty());
    assert_eq!(unchanged.inventory, vec![existing.clone()]);
    let update = observation("git", &[(IdentityKey::Name, "web1")], &[("owner", "carol")]);
    let updated = reconcile(&[existing], &update, &TruthMap::new())?;
    assert!(updated.conflicts.is_empty());
    let merged = updated.inventory.first().ok_or("empty")?;
    assert_eq!(merged.attributes.get("owner"), Some(&attribute("carol", "git")));
    Ok(())
}


#[test]
fn retired_or_destroyed_asset_reappears() -> TestResult {
    [Lifecycle::Retired, Lifecycle::Destroyed]
        .into_iter()
        .try_for_each(|lifecycle| -> TestResult {
            let inventory = vec![asset("a", &[(IdentityKey::Mac, MAC_AA)], lifecycle)];
            let seen = observation("dhcp", &[(IdentityKey::Mac, MAC_AA)], &[]);
            let outcome = reconcile(&inventory, &seen, &TruthMap::new())?;
            let expected = Event::Reappeared {
                asset: "a".to_string(),
                lifecycle,
            };
            assert_eq!(outcome.events, vec![expected]);
            assert_eq!(outcome.inventory.first().map(|found| found.lifecycle), Some(lifecycle));
            Ok(())
        })
}


#[test]
fn live_asset_does_not_reappear() -> TestResult {
    let inventory = vec![asset("a", &[(IdentityKey::Mac, MAC_AA)], Lifecycle::InMaintenance)];
    let seen = observation("dhcp", &[(IdentityKey::Mac, MAC_AA)], &[]);
    assert!(reconcile(&inventory, &seen, &TruthMap::new())?.events.is_empty());
    Ok(())
}


#[test]
fn lifecycle_is_ordered() -> TestResult {
    assert!(Lifecycle::Ordered < Lifecycle::InService);
    assert!(Lifecycle::InService < Lifecycle::InMaintenance);
    assert!(Lifecycle::InMaintenance < Lifecycle::Retired);
    assert!(Lifecycle::Retired < Lifecycle::Destroyed);
    Ok(())
}


#[test]
fn a_key_owned_by_another_asset_is_a_conflict_and_other_data_applies() -> TestResult {
    let inventory = vec![
        asset("a", &[(IdentityKey::SerialNumber, "S1")], Lifecycle::InService),
        asset("b", &[(IdentityKey::Mac, MAC_M)], Lifecycle::InService),
    ];
    let seen = observation(
        "agent",
        &[(IdentityKey::SerialNumber, "S1"), (IdentityKey::Mac, MAC_M), (IdentityKey::Name, "web1")],
        &[("rack", "r1")],
    );
    let outcome = reconcile(&inventory, &seen, &TruthMap::new())?;
    let conflict = outcome.conflicts.first().ok_or("no conflict")?;
    assert_eq!(
        (conflict.asset.as_str(), conflict.attribute.as_str(), conflict.current.value.as_str()),
        ("a", "key:mac", "b")
    );
    assert_eq!(outcome.conflicts.len(), 1);
    let merged = outcome.inventory.iter().find(|item| item.id == "a").ok_or("no a")?;
    assert!(!merged.keys.contains_key(&IdentityKey::Mac));
    assert!(merged.keys.contains_key(&IdentityKey::Name));
    assert!(merged.attributes.contains_key("rack"));
    Ok(())
}


#[test]
fn reserved_names_are_refused_by_reconcile_itself() -> TestResult {
    let inventory = Vec::new();
    let forged_source = observation("CMDB ", &[(IdentityKey::SerialNumber, "S1")], &[("rack", "r1")]);
    assert!(matches!(
        reconcile(&inventory, &forged_source, &TruthMap::new()),
        Err(CmdbError::ReservedName { field: "source" })
    ));
    let forged_attribute = observation("agent", &[(IdentityKey::SerialNumber, "S1")], &[(" Key:mac", "b")]);
    assert!(matches!(
        reconcile(&inventory, &forged_attribute, &TruthMap::new()),
        Err(CmdbError::ReservedName { field: "attributes" })
    ));
    ["declared", "Declared", " declared", "DECLARED "]
        .iter()
        .try_for_each(|name| -> TestResult {
            let forged = observation(name, &[(IdentityKey::SerialNumber, "S1")], &[("owner", "mallory")]);
            assert!(matches!(
                reconcile(&inventory, &forged, &TruthMap::new()),
                Err(CmdbError::ReservedName { field: "source" })
            ));
            Ok(())
        })?;
    let cyrillic = observation("d\u{435}clared", &[(IdentityKey::SerialNumber, "S1")], &[("owner", "x")]);
    assert!(reconcile(&inventory, &cyrillic, &TruthMap::new()).is_ok());
    let honest = observation("agent", &[(IdentityKey::SerialNumber, "S1")], &[("keyboard", "us")]);
    assert!(reconcile(&inventory, &honest, &TruthMap::new()).is_ok());
    Ok(())
}


const ID_CAP: usize = 512;


const VALUE_CAP: usize = 4_096;


const NAME_CAP: usize = 256;


const ONE_MEGABYTE: usize = 1_048_576;


fn refusal(observation: &Observation) -> Option<CmdbError> {
    reconcile(&[], observation, &TruthMap::new()).err()
}


#[test]
fn derived_id_and_key_value_are_bounded() -> TestResult {
    let prefix = format!("{}:", IdentityKey::SerialNumber);
    let at_cap = "s".repeat(ID_CAP - prefix.len());
    assert!(refusal(&observation("agent", &[(IdentityKey::SerialNumber, &at_cap)], &[])).is_none());
    let over = "s".repeat(ID_CAP - prefix.len() + 1);
    assert_eq!(
        refusal(&observation("agent", &[(IdentityKey::SerialNumber, &over)], &[])),
        Some(CmdbError::FieldTooLong {
            field: "asset id",
            limit: ID_CAP
        })
    );
    let huge = "s".repeat(VALUE_CAP + 1);
    assert_eq!(
        refusal(&observation("agent", &[(IdentityKey::SerialNumber, &huge)], &[])),
        Some(CmdbError::FieldTooLong {
            field: "keys",
            limit: VALUE_CAP
        })
    );
    Ok(())
}


#[test]
fn attribute_name_value_and_source_are_bounded() -> TestResult {
    let keys = [(IdentityKey::SerialNumber, "S1")];
    let name_ok = "n".repeat(NAME_CAP);
    let value_ok = "v".repeat(VALUE_CAP);
    assert!(refusal(&observation("agent", &keys, &[(&name_ok, &value_ok)])).is_none());
    let name_over = "n".repeat(NAME_CAP + 1);
    assert_eq!(
        refusal(&observation("agent", &keys, &[(&name_over, "x")])),
        Some(CmdbError::FieldTooLong {
            field: "attribute name",
            limit: NAME_CAP
        })
    );
    let value_over = "v".repeat(ONE_MEGABYTE);
    assert_eq!(
        refusal(&observation("agent", &keys, &[("serial", &value_over)])),
        Some(CmdbError::FieldTooLong {
            field: "attribute value",
            limit: VALUE_CAP
        })
    );
    let source_over = "a".repeat(VALUE_CAP + 1);
    assert_eq!(
        refusal(&observation(&source_over, &keys, &[])),
        Some(CmdbError::FieldTooLong {
            field: "source",
            limit: VALUE_CAP
        })
    );
    Ok(())
}


#[test]
fn control_characters_are_refused_naming_the_field_only() -> TestResult {
    let keys = [(IdentityKey::SerialNumber, "S1")];
    let ansi = "\u{1b}[31mred";
    let cases = [
        (observation("agent", &[(IdentityKey::SerialNumber, ansi)], &[]), "keys"),
        (observation("agent", &keys, &[("ra\0ck", "x")]), "attribute name"),
        (observation("agent", &keys, &[("rack", "a\0b")]), "attribute value"),
        (observation("ag\u{7}ent", &keys, &[]), "source"),
    ];
    cases
        .iter()
        .for_each(|(case, field)| assert_eq!(refusal(case), Some(CmdbError::ControlCharacter { field })));
    let message = CmdbError::ControlCharacter { field: "keys" }.to_string();
    assert!(!message.contains('\u{1b}'));
    Ok(())
}


const INVISIBLE: [char; 9] = [
    '\u{202e}', '\u{2066}', '\u{2069}', '\u{200b}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{feff}', '\u{2060}',
];


#[test]
fn invisible_characters_are_refused_in_every_text_field() -> TestResult {
    INVISIBLE.iter().try_for_each(|invisible| -> TestResult {
        let text = format!("a{invisible}b");
        let serial = [(IdentityKey::SerialNumber, "S1")];
        let cases = [
            (observation("agent", &[(IdentityKey::SerialNumber, &text)], &[]), "keys"),
            (observation("agent", &serial, &[(&text, "x")]), "attribute name"),
            (observation("agent", &serial, &[("rack", &text)]), "attribute value"),
            (observation(&text, &serial, &[]), "source"),
        ];
        cases
            .iter()
            .for_each(|(case, field)| assert_eq!(refusal(case), Some(CmdbError::ControlCharacter { field }), "{invisible:?}"));
        Ok(())
    })
}


#[test]
fn a_non_first_key_and_the_source_are_bounded_exactly() -> TestResult {
    let mac_at = "m".repeat(VALUE_CAP);
    let keys_at = [(IdentityKey::SerialNumber, "S1"), (IdentityKey::Name, mac_at.as_str())];
    assert!(refusal(&observation(&"a".repeat(VALUE_CAP), &keys_at, &[])).is_none());
    let mac_over = "m".repeat(VALUE_CAP + 1);
    let keys_over = [(IdentityKey::SerialNumber, "S1"), (IdentityKey::Name, mac_over.as_str())];
    assert_eq!(
        refusal(&observation("agent", &keys_over, &[])),
        Some(CmdbError::FieldTooLong {
            field: "keys",
            limit: VALUE_CAP
        })
    );
    Ok(())
}


#[test]
fn the_attribute_count_is_capped() -> TestResult {
    let names: Vec<String> = (0..=MAX_OBSERVATION_ATTRIBUTES).map(|i| format!("attr{i}")).collect();
    let pairs: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "v")).collect();
    let at_cap = pairs.get(..MAX_OBSERVATION_ATTRIBUTES).ok_or("short")?;
    let keys = [(IdentityKey::SerialNumber, "S1")];
    assert!(refusal(&observation("agent", &keys, at_cap)).is_none());
    assert_eq!(
        refusal(&observation("agent", &keys, &pairs)),
        Some(CmdbError::TooManyAttributes {
            limit: MAX_OBSERVATION_ATTRIBUTES
        })
    );
    Ok(())
}


#[test]
fn whitespace_twins_are_refused_in_every_identity_text() -> TestResult {
    let forms = [
        "victim ",
        " victim",
        "vic  tim",
        "victim\u{a0}",
        "vic\u{3000}tim",
        "vic\u{2007}tim",
        "vic\u{c}tim",
        "vic\u{b}tim",
        "vic\ttim",
    ];
    forms.iter().try_for_each(|form| -> TestResult {
        [IdentityKey::SerialNumber, IdentityKey::Mac, IdentityKey::CloudId, IdentityKey::Name]
            .iter()
            .try_for_each(|key| -> TestResult {
                let refused = reconcile(&[], &observation("agent", &[(*key, form)], &[]), &TruthMap::new());
                assert!(refused.is_err(), "{form:?} accepted");
                Ok(())
            })?;
        let source = reconcile(&[], &observation(form, &[(IdentityKey::SerialNumber, "SN1")], &[]), &TruthMap::new());
        assert!(source.is_err(), "source {form:?} accepted");
        Ok(())
    })?;
    let refused = reconcile(&[], &observation("agent ", &[(IdentityKey::SerialNumber, "SN1")], &[]), &TruthMap::new());
    assert_eq!(refused.err(), Some(CmdbError::AmbiguousText { field: "source" }));
    let doubled = reconcile(&[], &observation("agent", &[(IdentityKey::Name, "a  b")], &[]), &TruthMap::new());
    assert_eq!(doubled.err(), Some(CmdbError::AmbiguousText { field: "keys" }));
    Ok(())
}


#[test]
fn single_inner_space_and_free_text_are_accepted() -> TestResult {
    let accepted = reconcile(
        &[],
        &observation("agent", &[(IdentityKey::Name, "vic tim")], &[("owner", "alice  ")]),
        &TruthMap::new(),
    )?;
    assert_eq!(accepted.inventory.first().map(|found| found.id.as_str()), Some("name:vic tim"));
    reconcile(&[], &observation("agent", &[(IdentityKey::Name, "victim")], &[]), &TruthMap::new())?;
    Ok(())
}
