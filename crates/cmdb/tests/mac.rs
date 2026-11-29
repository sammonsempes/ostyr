#[path = "common/types.rs"]
mod types;


use cmdb::config::{declared_assets, load_cmdb, to_asset, CmdbConfig, DeclaredAsset};
use cmdb::error::{CmdbConfigError, CmdbError};
use cmdb::import::{import_reader, ImportFormat, ImportMapping};
use cmdb::model::{AssetKind, IdentityKey, Lifecycle, Observation};
use cmdb::observe::is_api_source;
use cmdb::reconcile::{canonical_mac, canonical_observation, reconcile, MAC_SHAPE_FIELD, MAC_UNICAST_FIELD};
use cmdb::types::TruthMap;
use dhcp_kea::row::normalise_mac;
use types::TestResult;


const ECS: &str = "02-1A-2B-3C-4D-5E";


const LONG_VALUE: usize = 4_097;


const FOURTH_LINE: u64 = 4;


const FIFTH_LINE: u64 = 5;


const TWO_ASSETS: usize = 2;


const CORPUS: [&str; 23] = [
    "02-1a-2b-3c-4d-5e",
    "02:1a:2b:3c:4d:5e",
    "02:1A:2B:3C:4D:5E",
    "02-1A:2B-3C:4D-5E",
    "02-1A-2B-3C-4D-5E",
    "001a2b3c4d5e",
    "001a.2b3c.4d5e",
    "02-1A-2B-3C-4D",
    "02-1A-2B-3C-4D-5E-6F",
    "02-1A-2B-3C-4D-5G",
    "02-1A-2B-3C-4D-5",
    " 02-1A-2B-3C-4D-5E",
    "02-1A-2B-3C-4D-5E ",
    "02 1A 2B 3C 4D 5E",
    "02_1A_2B_3C_4D_5E",
    "02-1A-2B-3C-4D-5\u{ff25}",
    "\u{ff10}2-1A-2B-3C-4D-5E",
    "00-00-00-00-00-00",
    "FF-FF-FF-FF-FF-FF",
    "01-00-5E-00-00-01",
    "-",
    "::::::::::::::::::",
    "0\u{e9}-1A-2B-3C-4D-5E",
];


fn keyed(source: &str, mac: &str) -> Observation {
    Observation {
        source: source.to_owned(),
        kind: AssetKind::Server,
        keys: [(IdentityKey::Mac, mac.to_owned())].into_iter().collect(),
        attributes: Default::default(),
    }
}


#[test]
fn every_writer_form_has_one_canonical_text() -> TestResult {
    ["02-1a-2b-3c-4d-5e", "02:1a:2b:3c:4d:5e", "02:1A:2B:3C:4D:5E", "02-1A:2B-3C:4D-5E", ECS]
        .iter()
        .try_for_each(|form| -> TestResult {
            assert_eq!(canonical_mac(form)?, ECS);
            Ok(())
        })
}


#[test]
fn canonical_mac_reads_exactly_what_the_dhcp_normaliser_reads_for_unicast_addresses() -> TestResult {
    CORPUS.iter().try_for_each(|text| -> TestResult {
        match (canonical_mac(text), normalise_mac(text)) {
            (Ok(ours), Some(kea)) => {
                assert_eq!(ours, kea, "{text:?}");
                Ok(())
            }
            (Ok(ours), None) => Err(format!("{ours} accepted but dhcp-kea refuses {text:?}").into()),
            (Err(error), Some(_)) => {
                assert_eq!(error, CmdbError::MacForm { field: MAC_UNICAST_FIELD }, "{text:?}");
                Ok(())
            }
            (Err(error), None) => {
                assert_eq!(error, CmdbError::MacForm { field: MAC_SHAPE_FIELD }, "{text:?}");
                Ok(())
            }
        }
    })
}


#[test]
fn zero_and_group_addresses_are_told_apart_from_a_bad_shape() -> TestResult {
    let long = "A".repeat(LONG_VALUE);
    let cases = [
        ("00-00-00-00-00-00", MAC_UNICAST_FIELD),
        ("FF-FF-FF-FF-FF-FF", MAC_UNICAST_FIELD),
        ("01-00-5E-00-00-01", MAC_UNICAST_FIELD),
        ("03:00:00:00:00:00", MAC_UNICAST_FIELD),
        ("0B-00-00-00-00-00", MAC_UNICAST_FIELD),
        ("0d-00-00-00-00-00", MAC_UNICAST_FIELD),
        ("aabb.ccdd.eeff", MAC_SHAPE_FIELD),
        ("aabbccddeeff", MAC_SHAPE_FIELD),
        ("02-1A-2B-3C-4D", MAC_SHAPE_FIELD),
        ("02-1A-2B-3C-4D-5E-6F", MAC_SHAPE_FIELD),
        ("02-1A-2B-3C-4D-5\u{ff25}", MAC_SHAPE_FIELD),
        (long.as_str(), MAC_SHAPE_FIELD),
    ];
    cases.iter().try_for_each(|(text, field)| -> TestResult {
        let error = canonical_mac(text).err().ok_or("accepted")?;
        assert_eq!(error, CmdbError::MacForm { field }, "{text:?}");
        assert!(!format!("{error:?} {error}").contains(text));
        Ok(())
    })?;
    [
        "02-00-00-00-00-00",
        "06-00-00-00-00-00",
        "0A-00-00-00-00-00",
        "0E-00-00-00-00-00",
        "FE-00-00-00-00-00",
    ]
    .iter()
    .try_for_each(|text| canonical_mac(text).map(|_| ()))?;
    Ok(())
}


#[test]
fn the_same_device_in_each_writers_form_is_one_asset_with_one_mac_row() -> TestResult {
    let forms = ["02:1a:2b:3c:4d:5e", ECS, "02-1A:2B-3C:4D-5E"];
    let truth = TruthMap::new();
    let end = forms.iter().try_fold(Vec::new(), |inventory, form| -> Result<_, CmdbError> {
        Ok(reconcile(&inventory, &keyed("dhcp", form), &truth)?.inventory)
    })?;
    assert_eq!(end.len(), 1);
    let asset = end.first().ok_or("no asset")?;
    assert_eq!(asset.id, format!("mac:{ECS}"));
    assert_eq!(asset.keys.get(&IdentityKey::Mac).map(String::as_str), Some(ECS));
    Ok(())
}


#[test]
fn a_refused_mac_never_reaches_the_inventory() -> TestResult {
    let refused = reconcile(&[], &keyed("dhcp", "02-1A-2B-3C-4D"), &TruthMap::new());
    assert_eq!(refused.err(), Some(CmdbError::MacForm { field: MAC_SHAPE_FIELD }));
    Ok(())
}


#[test]
fn canonicalisation_is_idempotent_and_leaves_other_keys_alone() -> TestResult {
    let mut seen = keyed("dhcp", "02:1a:2b:3c:4d:5e");
    seen.keys.insert(IdentityKey::SerialNumber, "sn:1".to_owned());
    let once = canonical_observation(&seen)?;
    assert_eq!(canonical_observation(&once)?, once);
    assert_eq!(once.keys.get(&IdentityKey::SerialNumber).map(String::as_str), Some("sn:1"));
    assert_eq!(once.keys.get(&IdentityKey::Mac).map(String::as_str), Some(ECS));
    assert_eq!(seen.keys.get(&IdentityKey::Mac).map(String::as_str), Some("02:1a:2b:3c:4d:5e"));
    let none = Observation {
        keys: [(IdentityKey::Name, "web".to_owned())].into_iter().collect(),
        ..seen
    };
    assert_eq!(canonical_observation(&none)?, none);
    Ok(())
}


fn declared(id: &str, mac: &str) -> DeclaredAsset {
    DeclaredAsset {
        id: id.to_owned(),
        kind: AssetKind::Server,
        lifecycle: Lifecycle::InService,
        keys: [(IdentityKey::Mac, mac.to_owned())].into_iter().collect(),
        owner: None,
        criticality: None,
        business_service: None,
        environment: None,
        location: None,
    }
}


const DECLARED_FILE: &str = "assets:
  - id: a
    kind: server
    lifecycle: in_service
    keys:
      mac: \"02:1a:2b:3c:4d:5e\"
  - id: b
    kind: server
    lifecycle: in_service
    keys:
      mac: \"ff-ff-ff-ff-ff-ff\"
";


#[test]
fn declared_assets_are_canonical_and_a_bad_mac_names_the_index() -> TestResult {
    let asset = to_asset(&declared("a", "02:1a:2b:3c:4d:5e"))?;
    assert_eq!(asset.keys.get(&IdentityKey::Mac).map(String::as_str), Some(ECS));
    assert_eq!(
        to_asset(&declared("a", "02-1A")).err(),
        Some(CmdbError::MacForm { field: MAC_SHAPE_FIELD })
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cmdb.yaml");
    std::fs::write(&path, DECLARED_FILE)?;
    let error = load_cmdb(&path).err().ok_or("accepted")?;
    assert!(matches!(error, CmdbConfigError::Declared { index: 1, .. }), "{error}");
    assert!(!error.to_string().contains("ff-ff"));
    let config = CmdbConfig {
        sources_of_truth: Default::default(),
        assets: vec![declared("a", ECS), declared("b", "02-1A")],
        relationships: Vec::new(),
    };
    let refused = declared_assets(&config).err().ok_or("accepted")?;
    assert!(matches!(refused, CmdbConfigError::Declared { index: 1, .. }), "{refused}");
    let good = CmdbConfig {
        assets: vec![declared("a", "02:1a:2b:3c:4d:5e")],
        ..config
    };
    assert_eq!(declared_assets(&good)?.len(), 1);
    Ok(())
}


fn mapping(source: &str) -> ImportMapping {
    ImportMapping {
        format: ImportFormat::Csv,
        source: source.to_owned(),
        kind: AssetKind::Server,
        keys: [(IdentityKey::Mac, "mac".to_owned())].into_iter().collect(),
        attributes: [("owner".to_owned(), "owner".to_owned())].into_iter().collect(),
        max_bytes: None,
        max_rows: None,
    }
}


#[test]
fn an_import_merges_every_form_and_refuses_a_bad_row_alone() -> TestResult {
    let text = "mac,owner\n02:1a:2b:3c:4d:5e,ann\n02-1A-2B-3C-4D-5E,ann\n02-1A-2B-3C-4D,bob\n01-00-5E-00-00-01,bob\n02-1a-2b-3c-4d-5f,cy\n02:1A:2B:3C:4D:5E,ann\n";
    let report = import_reader(text.as_bytes(), &mapping("sheet"), &[], &TruthMap::new())?;
    assert_eq!(report.inventory.len(), TWO_ASSETS);
    assert_eq!(report.created.len(), TWO_ASSETS);
    assert_eq!(
        report.rejected.iter().map(|row| row.line).collect::<Vec<_>>(),
        vec![FOURTH_LINE, FIFTH_LINE]
    );
    let again = import_reader(
        "mac,owner\n02:1a:2b:3c:4d:5e,ann\n".as_bytes(),
        &mapping("sheet"),
        &report.inventory,
        &TruthMap::new(),
    )?;
    assert_eq!(again.unchanged, vec![format!("mac:{ECS}")]);
    assert!(again.created.is_empty() && again.updated.is_empty());
    Ok(())
}


#[test]
fn the_route_source_is_reserved_in_an_import_mapping() -> TestResult {
    ["api", "API", "Api"].iter().try_for_each(|name| -> TestResult {
        assert!(is_api_source(name));
        assert!(import_reader("mac,owner\n".as_bytes(), &mapping(name), &[], &TruthMap::new()).is_err());
        Ok(())
    })?;
    assert!(!is_api_source("apis") && !is_api_source("agent"));
    assert!(import_reader("mac,owner\n".as_bytes(), &mapping("sheet"), &[], &TruthMap::new()).is_ok());
    Ok(())
}
