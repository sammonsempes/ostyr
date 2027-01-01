use crate::common::types::TestResult;
use cmdb::model::{AssetKind, IdentityKey, Observation};
use cmdb::reconcile::{check_observation, reconcile};
use cmdb::types::TruthMap;
use metrics_ingest::agent_asset::{
    admit_write, agent_observation, descriptive_of, last_seen_text, rate_standing, refused_text, release_slot, shorten_slot, take_slot, Admission,
    AgentAssetRefusal, Descriptive, FieldRefusal, RateState, CMDB_WRITE_INTERVAL_SECONDS, HOST_NAME, IDENTITY_REFUSED, LAST_SEEN,
    MAX_QUEUED_PER_TENANT, MAX_TRACKED_AGENTS, OS_NAME, OS_PLATFORM, OS_TYPE, OS_VERSION,
};
use metrics_ingest::host::MAX_HOST_EVENT_BYTES;
use std::error::Error;


const GOOD: &str = r#"{"@timestamp":"2001-01-01T00:00:00Z","host":{"name":"web-1.lab","os":{"type":"linux","platform":"ubuntu","name":"Ubuntu 24.04 LTS","version":"24.04"}}}"#;


const STORED: i128 = 1_700_000_000_000_000_000;


const STORED_TEXT: &str = "2023-11-14T22:13:20Z";


const AGENT: &str = "agent-7";


const WINDOWS: &str = r#"{"@timestamp":"2001-01-01T00:00:00Z","host":{"name":"pc-1","os":{"type":"windows"}}}"#;


const UNTYPED: &str = r#"{"host":{"name":"pc-1"}}"#;


const LONG: usize = 65;


const ATTRIBUTES: usize = 8;


const FIELDS: usize = 5;


const PAD: usize = 40;


const FAR_PAST: i128 = 100;


const MAX_AGENT: usize = 256;


const START: u64 = 1_000;


const TENANTS: usize = 200;


const REFUSED: usize = 10_000;


const HALF: usize = MAX_TRACKED_AGENTS / 2;


const THREE: usize = 3;


const REPEATS: u64 = 20;


const OLD: u64 = 100;


const SOON: u64 = 10;


const FRESH: u64 = 5_000;


const NEXT: u64 = 2;


const LONE_SHARE: usize = MAX_TRACKED_AGENTS / 2;


const SECOND_SHARE: usize = MAX_TRACKED_AGENTS / THREE;


const RENEWED_SHARE: usize = MAX_TRACKED_AGENTS / 4;


const LATE_SHARE: usize = MAX_TRACKED_AGENTS / (TENANTS + 2);


const MIDDLE: u64 = 1_800;


fn refusal_of(event: &str, field: &str) -> Option<FieldRefusal> {
    descriptive_of(event.as_bytes()).refused.get(field).copied()
}


fn with_name(name: &str) -> String {
    format!(r#"{{"host":{{"name":{name}}}}}"#)
}


fn with_os(field: &str, value: &str) -> String {
    format!(r#"{{"host":{{"os":{{"{field}":{value}}}}}}}"#)
}


#[test]
fn a_windows_agent_event_keeps_its_os_type() -> TestResult {
    let event = r#"{"@timestamp":"2001-01-01T00:00:00Z","host":{"name":"pc-1","os":{"type":"windows"}}}"#;
    let found = descriptive_of(event.as_bytes());
    assert!(!found.refused.contains_key(OS_TYPE));
    assert_eq!(found.values.get(OS_TYPE).map(String::as_str), Some("windows"));
    Ok(())
}


#[test]
fn a_good_event_gives_five_values_and_no_refusal() -> TestResult {
    let found = descriptive_of(GOOD.as_bytes());
    assert!(found.refused.is_empty());
    assert_eq!(found.values.get(HOST_NAME).map(String::as_str), Some("web-1.lab"));
    assert_eq!(found.values.get(OS_TYPE).map(String::as_str), Some("linux"));
    assert_eq!(found.values.get(OS_PLATFORM).map(String::as_str), Some("ubuntu"));
    assert_eq!(found.values.get(OS_NAME).map(String::as_str), Some("Ubuntu 24.04 LTS"));
    assert_eq!(found.values.get(OS_VERSION).map(String::as_str), Some("24.04"));
    assert_eq!(refused_text(&found), "none");
    Ok(())
}


#[test]
fn the_observation_is_keyed_by_the_agent_and_passes_the_cmdb_check() -> TestResult {
    let observation = agent_observation(AGENT, &descriptive_of(GOOD.as_bytes()), STORED)?;
    check_observation(&observation)?;
    assert_eq!(observation.source, "agent");
    assert_eq!(observation.kind, AssetKind::Server);
    assert_eq!(observation.keys.len(), 1);
    assert_eq!(observation.keys.get(&IdentityKey::Name).map(String::as_str), Some("agent:agent-7"));
    assert_eq!(observation.attributes.get("agent.id").map(String::as_str), Some(AGENT));
    assert_eq!(observation.attributes.get(LAST_SEEN).map(String::as_str), Some(STORED_TEXT));
    assert_eq!(observation.attributes.get(IDENTITY_REFUSED).map(String::as_str), Some("none"));
    assert_eq!(observation.attributes.get(HOST_NAME).map(String::as_str), Some("web-1.lab"));
    assert!(!observation.attributes.contains_key("owner"));
    assert_eq!(observation.attributes.len(), ATTRIBUTES);
    Ok(())
}


fn observed(event: &str) -> Result<Observation, AgentAssetRefusal> {
    agent_observation(AGENT, &descriptive_of(event.as_bytes()), STORED)
}


#[test]
fn a_windows_type_alone_makes_a_workstation() -> TestResult {
    assert_eq!(observed(WINDOWS)?.kind, AssetKind::Workstation);
    let bad_name = observed(r#"{"host":{"name":"<script>","os":{"type":"windows"}}}"#)?;
    assert_eq!(bad_name.kind, AssetKind::Workstation);
    assert!(!bad_name.attributes.contains_key(HOST_NAME));
    assert_eq!(observed(GOOD)?.kind, AssetKind::Server);
    assert_eq!(observed(UNTYPED)?.kind, AssetKind::Server);
    assert_eq!(observed("not json")?.kind, AssetKind::Server);
    let refused = [
        (r#""Windows""#, "grammar"),
        (r#""windows ""#, "grammar"),
        (r#""darwin""#, "grammar"),
        (r#"["windows"]"#, "not_text"),
        ("null", "absent"),
    ];
    refused.iter().try_for_each(|(value, reason)| -> TestResult {
        let event = with_os("type", value);
        assert_eq!(
            refusal_of(&event, OS_TYPE).map(|found| found.to_string()).as_deref(),
            Some(*reason),
            "{value}"
        );
        assert_eq!(observed(&event)?.kind, AssetKind::Server, "{value}");
        Ok(())
    })
}


#[test]
fn the_first_observation_decides_the_kind_for_ever() -> TestResult {
    let orders = [(UNTYPED, WINDOWS, AssetKind::Server), (WINDOWS, GOOD, AssetKind::Workstation)];
    orders.iter().try_for_each(|(first, then, kept)| -> TestResult {
        let made = reconcile(&[], &observed(first)?, &TruthMap::new())?;
        let again = reconcile(&made.inventory, &observed(then)?, &TruthMap::new())?;
        assert_eq!(again.inventory.len(), 1);
        assert_eq!(again.inventory.first().map(|asset| asset.kind), Some(*kept));
        Ok(())
    })
}


#[test]
fn a_hostile_name_never_picks_the_asset() -> TestResult {
    let claim = descriptive_of(br#"{"host":{"name":"agent-a"},"agent":{"id":"agent-a"}}"#);
    let theirs = agent_observation("agent-b", &claim, STORED)?;
    let mine = agent_observation("agent-a", &descriptive_of(GOOD.as_bytes()), STORED)?;
    assert_eq!(theirs.keys.get(&IdentityKey::Name).map(String::as_str), Some("agent:agent-b"));
    assert_eq!(mine.keys.get(&IdentityKey::Name).map(String::as_str), Some("agent:agent-a"));
    assert_eq!(theirs.attributes.get("agent.id").map(String::as_str), Some("agent-b"));
    Ok(())
}


#[test]
fn payload_identity_and_time_never_reach_key_tenant_or_last_seen() -> TestResult {
    let event = r#"{"@timestamp":"1999-01-01T00:00:00Z","tenant":"evil","agent":{"id":"EVIL"},"host":{"id":"EVIL-HOST","name":"ok"}}"#;
    let observation = agent_observation(AGENT, &descriptive_of(event.as_bytes()), STORED)?;
    let text = format!("{observation:?}");
    assert!(!text.contains("EVIL"));
    assert!(!text.contains("evil"));
    assert!(!text.contains("1999"));
    assert_eq!(observation.attributes.get(LAST_SEEN).map(String::as_str), Some(STORED_TEXT));
    Ok(())
}


#[test]
fn every_grammar_refuses_at_its_edges_and_names_the_field() -> TestResult {
    let long = "a".repeat(LONG);
    let ok64 = "a".repeat(LONG - 1);
    let hostile_names = [
        with_name(r#""-lead""#),
        with_name(r#"".lead""#),
        with_name(r#""<script>""#),
        with_name(r#""a\u001bb""#),
        with_name(r#""a\u0000b""#),
        with_name(r#""aㅤb""#),
        with_name(r#""a b""#),
        with_name(r#""a b""#),
        with_name(r#""""#),
        with_name(&format!("\"{long}\"")),
    ];
    hostile_names
        .iter()
        .for_each(|event| assert_eq!(refusal_of(event, HOST_NAME), Some(FieldRefusal::Grammar), "{event}"));
    assert_eq!(refusal_of(&with_name(&format!("\"{ok64}\"")), HOST_NAME), None);
    assert_eq!(refusal_of(&with_name("5"), HOST_NAME), Some(FieldRefusal::NotText));
    assert_eq!(refusal_of(&with_name("null"), HOST_NAME), Some(FieldRefusal::Absent));
    assert_eq!(refusal_of("{}", HOST_NAME), Some(FieldRefusal::Absent));
    assert_eq!(refusal_of(r#"{"host":null}"#, OS_TYPE), Some(FieldRefusal::Absent));
    let bad_os = [
        (OS_TYPE, "type", r#""Linux""#),
        (OS_TYPE, "type", r#""Windows""#),
        (OS_TYPE, "type", r#""windows ""#),
        (OS_TYPE, "type", r#""win""#),
        (OS_TYPE, "type", r#""darwin""#),
        (OS_TYPE, "type", r#""""#),
        (OS_TYPE, "type", r#""linux ""#),
        (OS_PLATFORM, "platform", r#""Ubuntu""#),
        (OS_PLATFORM, "platform", r#""""#),
        (OS_PLATFORM, "platform", r#""a b""#),
        (OS_VERSION, "version", r#""1 2""#),
        (OS_VERSION, "version", r#""<1>""#),
        (OS_VERSION, "version", r#""""#),
        (OS_NAME, "name", r#"" lead""#),
        (OS_NAME, "name", r#""trail ""#),
        (OS_NAME, "name", r#""two  spaces""#),
        (OS_NAME, "name", r#""a\u001bb""#),
        (OS_NAME, "name", r#""aㅤb""#),
        (OS_NAME, "name", r#""a b""#),
        (OS_NAME, "name", r#""""#),
        (OS_NAME, "name", r#""café""#),
    ];
    bad_os
        .iter()
        .for_each(|(field, key, value)| assert_eq!(refusal_of(&with_os(key, value), field), Some(FieldRefusal::Grammar), "{key} {value}"));
    let good_os = [
        (OS_PLATFORM, "platform", r#""rhel.9_x-y""#),
        (OS_VERSION, "version", r#""9.4~rc-1_x""#),
        (OS_NAME, "name", r#""Debian GNU/Linux 12 (bookworm)""#),
        (OS_TYPE, "type", r#""linux""#),
        (OS_TYPE, "type", r#""windows""#),
    ];
    good_os
        .iter()
        .for_each(|(field, key, value)| assert_eq!(refusal_of(&with_os(key, value), field), None, "{key} {value}"));
    let long_value = format!("\"{long}\"");
    [("platform", OS_PLATFORM), ("version", OS_VERSION), ("name", OS_NAME)]
        .iter()
        .for_each(|(key, field)| assert_eq!(refusal_of(&with_os(key, &long_value), field), Some(FieldRefusal::Grammar), "{key}"));
    Ok(())
}


#[test]
fn flat_forms_and_hostname_are_never_read() -> TestResult {
    let flat = descriptive_of(br#"{"host.name":"flat","host.os.type":"linux"}"#);
    assert!(flat.values.is_empty());
    assert_eq!(flat.refused.len(), FIELDS);
    let hostname = descriptive_of(br#"{"host":{"hostname":"only-hostname"}}"#);
    assert!(hostname.values.is_empty());
    assert_eq!(
        refused_text(&hostname),
        "host.name,host.os.name,host.os.platform,host.os.type,host.os.version"
    );
    Ok(())
}


#[test]
fn a_broken_event_refuses_all_five_under_event() -> TestResult {
    let duplicate = r#"{"host":{"name":"a"},"host":{"name":"b"}}"#;
    let duplicate_inner = r#"{"host":{"name":"a","name":"b"}}"#;
    let not_object = r#"{"host":"text"}"#;
    let oversized = format!(r#"{{"x":"{}"}}"#, "a".repeat(MAX_HOST_EVENT_BYTES));
    [duplicate, duplicate_inner, not_object, "not json", oversized.as_str()]
        .iter()
        .for_each(|event| {
            let found = descriptive_of(event.as_bytes());
            assert!(found.values.is_empty(), "{event:.40}");
            assert_eq!(found.refused.len(), FIELDS);
            assert!(found.refused.values().all(|refusal| *refusal == FieldRefusal::Event));
        });
    let at_cap = format!(r#"{{"host":{{"name":"a"}},"pad":"{}"}}"#, "a".repeat(MAX_HOST_EVENT_BYTES - PAD));
    assert!(at_cap.len() <= MAX_HOST_EVENT_BYTES);
    assert!(descriptive_of(at_cap.as_bytes()).values.contains_key(HOST_NAME));
    Ok(())
}


#[test]
fn a_refused_field_is_left_out_named_and_never_valued() -> TestResult {
    let marker = "MARKER<script>";
    let event = format!(r#"{{"host":{{"name":"{marker}","os":{{"type":"linux","platform":"ubuntu"}}}}}}"#);
    let found = descriptive_of(event.as_bytes());
    let observation = agent_observation(AGENT, &found, STORED)?;
    assert!(!observation.attributes.contains_key(HOST_NAME));
    assert_eq!(
        observation.attributes.get(IDENTITY_REFUSED).map(String::as_str),
        Some("host.name,host.os.name,host.os.version")
    );
    assert!(!format!("{found:?}{observation:?}").contains("MARKER"));
    assert_eq!(FieldRefusal::Grammar.to_string(), "grammar");
    assert_eq!(FieldRefusal::Event.to_string(), "event");
    assert_eq!(FieldRefusal::Absent.to_string(), "absent");
    assert_eq!(FieldRefusal::NotText.to_string(), "not_text");
    Ok(())
}


#[test]
fn last_seen_is_the_stored_time_and_refused_when_unwritable() -> TestResult {
    assert_eq!(last_seen_text(STORED)?, STORED_TEXT);
    assert_eq!(last_seen_text(0)?, "1970-01-01T00:00:00Z");
    let out_of_range = last_seen_text(i128::MAX).err().ok_or("range")?;
    assert!(matches!(out_of_range, AgentAssetRefusal::LastSeenRange(_)));
    let negative = last_seen_text(-STORED * FAR_PAST).err().ok_or("format")?;
    assert!(matches!(negative, AgentAssetRefusal::LastSeenFormat(_)));
    assert!(agent_observation(AGENT, &Descriptive::default(), i128::MAX).is_err());
    assert!(out_of_range.to_string().contains("last_seen"));
    assert!(negative.to_string().contains("last_seen"));
    Ok(())
}


#[test]
fn the_asset_id_is_bounded_and_the_cmdb_check_still_applies() -> TestResult {
    let at_limit = "a".repeat(MAX_AGENT);
    assert!(agent_observation(&at_limit, &Descriptive::default(), STORED).is_ok());
    let over = "a".repeat(MAX_AGENT + 1);
    let refusal = agent_observation(&over, &Descriptive::default(), STORED).err().ok_or("long")?;
    assert!(matches!(refusal, AgentAssetRefusal::KeyTooLong));
    let ambiguous = agent_observation("a\u{3164}b", &Descriptive::default(), STORED)
        .err()
        .ok_or("ambiguous")?;
    assert!(matches!(ambiguous, AgentAssetRefusal::Observation(_)));
    assert!(ambiguous.source().is_some());
    assert_eq!(refusal.to_string(), "asset id over 267 bytes");
    Ok(())
}


#[test]
fn one_attempt_per_agent_per_interval_on_a_paused_clock() -> TestResult {
    let mut state = RateState::default();
    assert_eq!(admit_write(&mut state, "a", AGENT, START, 0), Admission::Admit);
    (0..REPEATS).for_each(|offset| assert_eq!(admit_write(&mut state, "a", AGENT, START + offset, 0), Admission::TooSoon));
    assert_eq!(
        admit_write(&mut state, "a", AGENT, START + CMDB_WRITE_INTERVAL_SECONDS - 1, 0),
        Admission::TooSoon
    );
    assert_eq!(admit_write(&mut state, "a", AGENT, START - 1, 0), Admission::TooSoon);
    assert_eq!(
        admit_write(&mut state, "a", AGENT, START + CMDB_WRITE_INTERVAL_SECONDS, 0),
        Admission::Admit
    );
    assert_eq!(admit_write(&mut state, "b", AGENT, START, 0), Admission::Admit);
    assert_eq!(admit_write(&mut state, "a", "other", START, 0), Admission::Admit);
    Ok(())
}


#[test]
fn a_tenant_at_its_queue_cap_is_refused_and_not_recorded() -> TestResult {
    let mut state = RateState::default();
    assert_eq!(admit_write(&mut state, "a", AGENT, 1, MAX_QUEUED_PER_TENANT - 1), Admission::Admit);
    assert_eq!(admit_write(&mut state, "a", "x", 1, MAX_QUEUED_PER_TENANT), Admission::TenantQueueFull);
    assert_eq!(admit_write(&mut state, "b", "x", 1, 1), Admission::Admit);
    assert_eq!(admit_write(&mut state, "a", "x", NEXT, 0), Admission::Admit);
    Ok(())
}


#[test]
fn a_full_table_drops_expired_entries_or_refuses() -> TestResult {
    let mut state = RateState::default();
    (0..MAX_TRACKED_AGENTS).for_each(|index| {
        take_slot(&mut state, ("a".to_owned(), index.to_string()), OLD);
    });
    assert_eq!(admit_write(&mut state, "a", "new", OLD + SOON, 0), Admission::RateShareFull);
    assert_eq!(admit_write(&mut state, "b", "new", OLD + SOON, 0), Admission::RateTableFull);
    assert_eq!(state.last.len(), MAX_TRACKED_AGENTS);
    assert_eq!(admit_write(&mut state, "a", "0", OLD + SOON, 0), Admission::TooSoon);
    assert_eq!(
        admit_write(&mut state, "a", "new", OLD + CMDB_WRITE_INTERVAL_SECONDS, 0),
        Admission::Admit
    );
    assert_eq!(state.last.len(), 1);
    let mut mixed = RateState::default();
    (0..MAX_TRACKED_AGENTS).for_each(|index| {
        take_slot(&mut mixed, ("a".to_owned(), index.to_string()), if index == 0 { FRESH } else { OLD });
    });
    assert_eq!(
        admit_write(&mut mixed, "a", "new", OLD + CMDB_WRITE_INTERVAL_SECONDS, 0),
        Admission::Admit
    );
    assert_eq!(mixed.last.len(), NEXT as usize);
    Ok(())
}


#[test]
fn a_refused_queue_gives_the_slot_back() -> TestResult {
    let mut state = RateState::default();
    assert_eq!(admit_write(&mut state, "a", AGENT, 1, 0), Admission::Admit);
    assert!(release_slot(&mut state, "a", AGENT));
    assert!(!release_slot(&mut state, "a", AGENT));
    assert_eq!(admit_write(&mut state, "a", AGENT, NEXT, 0), Admission::Admit);
    Ok(())
}


#[test]
fn an_event_of_exactly_the_cap_is_read_and_one_byte_more_is_refused() -> TestResult {
    let bare = r#"{"host":{"name":"a"},"pad":""}"#;
    let exact = format!(r#"{{"host":{{"name":"a"}},"pad":"{}"}}"#, "a".repeat(MAX_HOST_EVENT_BYTES - bare.len()));
    assert_eq!(exact.len(), MAX_HOST_EVENT_BYTES);
    assert!(descriptive_of(exact.as_bytes()).values.contains_key(HOST_NAME));
    let over = format!(
        r#"{{"host":{{"name":"a"}},"pad":"{}"}}"#,
        "a".repeat(MAX_HOST_EVENT_BYTES + 1 - bare.len())
    );
    assert_eq!(over.len(), MAX_HOST_EVENT_BYTES + 1);
    assert_eq!(refusal_of(&over, HOST_NAME), Some(FieldRefusal::Event));
    Ok(())
}


fn fill(state: &mut RateState, tenant: &str, count: usize, taken: u64) {
    (0..count).for_each(|index| take_slot(state, (tenant.to_owned(), format!("{tenant}-{index}")), taken));
}


#[test]
fn tenant_at_share_refused_other_tenant_admitted() -> TestResult {
    let mut state = RateState::default();
    fill(&mut state, "b", 1, START);
    fill(&mut state, "a", HALF, START);
    assert_eq!(admit_write(&mut state, "a", "more", START, 0), Admission::RateShareFull);
    assert_eq!(admit_write(&mut state, "c", AGENT, START, 0), Admission::Admit);
    assert_eq!(state.per_tenant.get("c"), Some(&1));
    assert_eq!(rate_standing(&state, "d").tenants, THREE);
    let mut packed = RateState::default();
    fill(&mut packed, "a", MAX_TRACKED_AGENTS, START);
    assert_eq!(admit_write(&mut packed, "b", AGENT, START, 0), Admission::RateTableFull);
    assert_eq!(admit_write(&mut packed, "a", "more", START, 0), Admission::RateShareFull);
    assert!(packed.per_tenant.len() <= MAX_TRACKED_AGENTS);
    Ok(())
}


#[test]
fn many_tenants_shrink_the_share_and_the_victim_is_named_by_its_count() -> TestResult {
    let mut state = RateState::default();
    (0..TENANTS).for_each(|index| fill(&mut state, &format!("t{index}"), 1, START));
    let standing = rate_standing(&state, "late");
    assert_eq!(standing.tenants, TENANTS);
    assert_eq!(standing.share, MAX_TRACKED_AGENTS / (TENANTS + 1));
    fill(&mut state, "late", standing.share, START);
    assert_eq!(admit_write(&mut state, "late", "over", START, 0), Admission::RateShareFull);
    let after = rate_standing(&state, "late");
    assert_eq!((after.count, after.tenants), (standing.share, TENANTS + 1));
    Ok(())
}


#[test]
fn expired_entries_free_tenant_share() -> TestResult {
    let mut state = RateState::default();
    fill(&mut state, "a", HALF, OLD);
    fill(&mut state, "b", 1, OLD + SOON);
    assert_eq!(admit_write(&mut state, "a", "more", OLD + SOON, 0), Admission::RateShareFull);
    assert_eq!(
        admit_write(&mut state, "a", "more", OLD + CMDB_WRITE_INTERVAL_SECONDS, 0),
        Admission::Admit
    );
    assert_eq!(state.per_tenant.get("a"), Some(&1));
    assert_eq!(state.per_tenant.get("b"), Some(&1));
    assert!(release_slot(&mut state, "b", "b-0"));
    assert!(!state.per_tenant.contains_key("b"));
    Ok(())
}


#[test]
fn retain_runs_once_until_next_expiry() -> TestResult {
    let mut state = RateState::default();
    fill(&mut state, "a", 1, OLD);
    fill(&mut state, "b", MAX_TRACKED_AGENTS - 1, FRESH);
    assert_eq!(
        admit_write(&mut state, "c", "first", OLD + CMDB_WRITE_INTERVAL_SECONDS, 0),
        Admission::Admit
    );
    assert_eq!(state.retain_runs, 1);
    (0..REFUSED).for_each(|index| {
        assert_eq!(
            admit_write(&mut state, "c", &format!("x{index}"), OLD + CMDB_WRITE_INTERVAL_SECONDS, 0),
            Admission::RateTableFull
        );
    });
    assert_eq!(state.retain_runs, 1);
    assert_eq!(state.next_expiry, OLD + CMDB_WRITE_INTERVAL_SECONDS + CMDB_WRITE_INTERVAL_SECONDS);
    assert!(!state.per_tenant.contains_key("a"));
    Ok(())
}


fn admitted(state: &mut RateState, tenant: &str, attempts: usize, now: u64) -> usize {
    (0..attempts)
        .filter(|index| admit_write(state, tenant, &format!("{tenant}-{index}"), now, 0) == Admission::Admit)
        .count()
}


#[test]
fn a_lone_tenant_stops_at_half_and_a_second_is_then_admitted_to_a_third() -> TestResult {
    let mut state = RateState::default();
    assert_eq!(admitted(&mut state, "a", MAX_TRACKED_AGENTS, START), LONE_SHARE);
    assert_eq!(admit_write(&mut state, "a", "more", START, 0), Admission::RateShareFull);
    assert_eq!(admitted(&mut state, "b", MAX_TRACKED_AGENTS, START), SECOND_SHARE);
    assert_eq!(admit_write(&mut state, "b", "more", START, 0), Admission::RateShareFull);
    Ok(())
}


#[test]
fn expired_slot_renewal_rechecks_share() -> TestResult {
    let mut state = RateState::default();
    assert_eq!(admitted(&mut state, "a", MAX_TRACKED_AGENTS, START), LONE_SHARE);
    assert_eq!(admitted(&mut state, "b", MAX_TRACKED_AGENTS, START + MIDDLE), SECOND_SHARE);
    let third = admitted(&mut state, "c", MAX_TRACKED_AGENTS, START + MIDDLE);
    assert_eq!(third, MAX_TRACKED_AGENTS - LONE_SHARE - SECOND_SHARE);
    assert_eq!(admit_write(&mut state, "d", AGENT, START + MIDDLE, 0), Admission::RateTableFull);
    assert_eq!(rate_standing(&state, "d").count, 0);
    let renewed = START + CMDB_WRITE_INTERVAL_SECONDS;
    assert_eq!(admitted(&mut state, "a", LONE_SHARE, renewed), RENEWED_SHARE);
    assert_eq!(admit_write(&mut state, "d", AGENT, renewed, 0), Admission::Admit);
    Ok(())
}


#[test]
fn a_tenant_after_many_holds_its_reduced_share() -> TestResult {
    let mut state = RateState::default();
    (0..TENANTS).for_each(|index| fill(&mut state, &format!("t{index}"), 1, START));
    assert_eq!(admitted(&mut state, "late", MAX_TRACKED_AGENTS, START), LATE_SHARE);
    assert_eq!(admit_write(&mut state, "late", "over", START, 0), Admission::RateShareFull);
    Ok(())
}


const SHORTEN_TAKEN: u64 = 10_000;


const SHORTEN_BACKOFF: u64 = 30;


#[test]
fn shorten_requires_matching_taken_secs_and_never_removes() -> TestResult {
    let slot = ("a".to_owned(), "x".to_owned());
    let mut state = RateState::default();
    take_slot(&mut state, slot.clone(), SHORTEN_TAKEN);
    assert!(!shorten_slot(&mut state, ("a", "x"), SHORTEN_TAKEN - 1, SHORTEN_BACKOFF));
    assert!(!shorten_slot(&mut state, ("a", "absent"), SHORTEN_TAKEN, SHORTEN_BACKOFF));
    assert_eq!(state.last.get(&slot), Some(&SHORTEN_TAKEN));
    assert!(shorten_slot(&mut state, ("a", "x"), SHORTEN_TAKEN, SHORTEN_BACKOFF));
    assert_eq!(
        state.last.get(&slot),
        Some(&(SHORTEN_TAKEN + SHORTEN_BACKOFF - CMDB_WRITE_INTERVAL_SECONDS))
    );
    assert_eq!(state.next_expiry, SHORTEN_TAKEN + SHORTEN_BACKOFF);
    assert_eq!(state.per_tenant.get("a"), Some(&1));
    Ok(())
}
