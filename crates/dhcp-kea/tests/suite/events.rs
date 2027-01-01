use crate::bus::{
    delivery, delivery_of, event, list, put, remove, set, AGENT, END_SECONDS, NANOS_PER_SECOND, OTHER_AGENT, START_SECONDS, STORED_NANOS, TENANT,
};
use crate::types::TestResult;
use core_export::collector_line::MAX_COLLECTOR_LINE_BYTES;
use dhcp_kea::events::{check_delivery, key_of_event, state_of, Refusal, MAX_CLOCK_SKEW_SECONDS, MAX_EVENT_PAYLOAD_BYTES};
use dhcp_kea::header::parse_header;
use dhcp_kea::row::convert_row;
use serde_json::{json, Value};


const HEADER_V4: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const HEADER_V6: &str = "address,duid,valid_lifetime,expire,subnet_id,pref_len,lease_type,iaid,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context";


const ADDRESS: &str = "10.0.0.7";


const MAC: &str = "aa:bb:cc:dd:ee:ff";


const MILLION: usize = 1_000_000;


const MANY_LABELS: usize = 130;


const LONG_TEXT: usize = 1_000;


const ELEVEN_DIGITS: &str = "lease-state-12345678901";


const LAST_STATE: u32 = 4_294_967_295;


const STATE_RECLAIMED: u32 = 2;


const STATE_FIVE: u32 = 5;


const SECOND: i64 = 2;


const BAD_BYTE: u8 = 0xff;


const SKEW: i64 = MAX_CLOCK_SKEW_SECONDS as i64;


fn rejected(event: &Value) -> Result<Option<Refusal>, Box<dyn std::error::Error>> {
    Ok(check_delivery(TENANT, &list()?, &delivery(1, AGENT, event))
        .err()
        .map(|found| found.refusal))
}


fn times(start: i64, end: i64) -> Result<Value, Box<dyn std::error::Error>> {
    let format = time::format_description::well_known::Rfc3339;
    let mut base = event(ADDRESS, MAC);
    let show = |seconds: i64| -> Result<Value, Box<dyn std::error::Error>> {
        Ok(Value::String(time::OffsetDateTime::from_unix_timestamp(seconds)?.format(&format)?))
    };
    set(&mut base, "/event/start", show(start)?)?;
    set(&mut base, "/event/end", show(end)?)?;
    Ok(base)
}


#[test]
fn a_good_event_is_accepted_with_the_agent_of_its_message_id() -> TestResult {
    let (agent, lease) = check_delivery(TENANT, &list()?, &delivery(1, AGENT, &event(ADDRESS, MAC))).map_err(|found| format!("{found:?}"))?;
    assert_eq!(agent, AGENT);
    assert_eq!(
        lease.key,
        (START_SECONDS, END_SECONDS, ADDRESS.to_owned(), "AA-BB-CC-DD-EE-FF".to_owned(), 0)
    );
    assert_eq!(lease.event.host.and_then(|host| host.hostname).as_deref(), Some("pc01"));
    assert_eq!(lease.event.labels.get("subnet_id").map(String::as_str), Some("1"));
    assert_eq!(lease.cltt, START_SECONDS);
    Ok(())
}


#[test]
fn the_event_equals_the_one_the_file_mode_builds_and_its_key_is_derived_from_it() -> TestResult {
    let v4 = parse_header(HEADER_V4)?;
    let v6 = parse_header(HEADER_V6)?;
    let rows = [
        (&v4, "10.0.0.7,aa:bb:cc:dd:ee:ff,01,3600,1796983200,1,0,0,pc01.example.,0,"),
        (&v4, "10.0.0.7,aa:bb:cc:dd:ee:ff,01,0,1796983200,1,0,0,,0,"),
        (&v4, "10.0.0.7,,,600,1796983200,1,0,0,,1,"),
        (&v4, "10.0.0.7,aa:bb:cc:dd:ee:ff,01,3600,1796983200,1,0,0,,2,"),
        (&v4, "10.0.0.7,aa:bb:cc:dd:ee:ff,01,3600,1796983200,1,0,0,,5,"),
        (&v4, "10.0.0.7,aa:bb:cc:dd:ee:ff,01,3600,1796983200,7,0,0,bad host!,0,"),
        (&v6, "fd00::7,00:01:02,3600,1796983200,1,0,0,0,0,0,,,0,"),
    ];
    rows.iter().try_for_each(|(columns, row)| {
        let converted = convert_row(columns, row)?;
        assert_eq!(key_of_event(&converted.event), Some(converted.key.clone()), "{row}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let converted = convert_row(&v4, rows.first().ok_or("row")?.1)?;
    let from_bus = check_delivery(TENANT, &list()?, &delivery(1, AGENT, &event(ADDRESS, MAC)))
        .map_err(|found| format!("{found:?}"))?
        .1;
    assert_eq!(from_bus.key, converted.key);
    assert_eq!(from_bus.event.event, converted.event.event);
    assert_eq!(from_bus.event.source, converted.event.source);
    assert_eq!(from_bus.event.labels, converted.event.labels);
    assert_eq!(key_of_event(&from_bus.event), Some(from_bus.key));
    assert_eq!(key_of_event(&converted.event).map(|key| key.4), Some(0));
    Ok(())
}


#[test]
fn an_action_names_one_state() -> TestResult {
    assert_eq!(state_of("lease-assigned"), Some(0));
    assert_eq!(state_of("lease-released"), Some(0));
    assert_eq!(state_of("lease-declined"), Some(1));
    assert_eq!(state_of("lease-expired-reclaimed"), Some(STATE_RECLAIMED));
    assert_eq!(state_of("lease-state-5"), Some(STATE_FIVE));
    assert_eq!(state_of("lease-state-4294967295"), Some(LAST_STATE));
    assert_eq!(state_of("lease-state-4294967296"), None);
    assert_eq!(state_of(ELEVEN_DIGITS), None);
    assert_eq!(state_of("lease-state-"), None);
    assert_eq!(state_of("lease-state-1x"), None);
    assert_eq!(state_of("lease-state--1"), None);
    assert_eq!(state_of("lease-bogus"), None);
    Ok(())
}


#[test]
fn a_bad_action_or_a_missing_field_refuses_the_event_alone() -> TestResult {
    let mut cases = Vec::new();
    for action in [ELEVEN_DIGITS, "lease-state-", "lease-bogus", "", "lease assigned"] {
        let mut changed = event(ADDRESS, MAC);
        set(&mut changed, "/event/action", json!(action))?;
        cases.push((changed, Refusal::Action));
    }
    for (parent, key, expected) in [
        ("/event", "action", Refusal::Missing),
        ("/event", "start", Refusal::Missing),
        ("/event", "end", Refusal::Missing),
        ("", "source", Refusal::Missing),
        ("", "host", Refusal::Missing),
        ("/labels", "subnet_id", Refusal::Labels),
    ] {
        let mut changed = event(ADDRESS, MAC);
        remove(&mut changed, parent, key)?;
        cases.push((changed, expected));
    }
    cases.iter().try_for_each(|(changed, expected)| {
        assert_eq!(rejected(changed)?, Some(*expected), "{changed}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn the_labels_are_exactly_the_three_the_collector_writes() -> TestResult {
    let mut extra = event(ADDRESS, MAC);
    put(&mut extra, "/labels", "extra", json!("x"))?;
    assert_eq!(rejected(&extra)?, Some(Refusal::Labels));
    for text in ["01", "4294967296", "-1", "1 ", "a", ""] {
        let mut changed = event(ADDRESS, MAC);
        set(&mut changed, "/labels/subnet_id", json!(text))?;
        assert_eq!(rejected(&changed)?, Some(Refusal::Labels), "{text:?}");
    }
    let mut full = event(ADDRESS, MAC);
    put(&mut full, "/labels", "duid", json!("a".repeat(LONG_TEXT)))?;
    put(&mut full, "/labels", "kea_hostname_raw", json!("bad\u{1b}[31m host"))?;
    let (_agent, lease) = check_delivery(TENANT, &list()?, &delivery(1, AGENT, &full)).map_err(|found| format!("{found:?}"))?;
    let duid = lease.event.labels.get("duid").ok_or("duid")?;
    assert!(duid.ends_with("chars]"), "{duid}");
    assert!(duid.chars().count() < LONG_TEXT);
    assert!(!lease.event.labels.get("kea_hostname_raw").ok_or("raw")?.contains('\u{1b}'));
    Ok(())
}


#[test]
fn a_hostile_address_mac_or_hostname_is_refused() -> TestResult {
    let mut cases = Vec::new();
    for address in ["not an ip", "::ffff:10.0.0.7", "10.0.0.07", ""] {
        let mut changed = event(ADDRESS, MAC);
        set(&mut changed, "/source/ip", json!(address))?;
        cases.push((changed, Refusal::BadAddress));
    }
    for mac in ["aa:bb:cc", "zz:bb:cc:dd:ee:ff", &"a".repeat(LONG_TEXT)] {
        let mut changed = event(ADDRESS, mac);
        set(&mut changed, "/source/mac", json!(mac))?;
        cases.push((changed, Refusal::BadMac));
    }
    for hostname in ["bad host!", "-x", "a..b", &"a".repeat(LONG_TEXT)] {
        let mut changed = event(ADDRESS, MAC);
        set(&mut changed, "/host/hostname", json!(hostname))?;
        cases.push((changed, Refusal::BadHostname));
    }
    cases.iter().try_for_each(|(changed, expected)| {
        assert_eq!(rejected(changed)?, Some(*expected), "{changed}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let mut no_mac = event(ADDRESS, MAC);
    remove(&mut no_mac, "/source", "mac")?;
    remove(&mut no_mac, "/host", "hostname")?;
    assert_eq!(rejected(&no_mac)?, None);
    Ok(())
}


#[test]
fn times_are_ordered_and_a_start_after_the_stored_time_is_refused() -> TestResult {
    let stored = i64::try_from(STORED_NANOS / NANOS_PER_SECOND)?;
    assert_eq!(rejected(&times(stored + SKEW, stored + SKEW + 1)?)?, None);
    assert_eq!(rejected(&times(stored + SKEW + 1, stored + SKEW + SECOND)?)?, Some(Refusal::FutureStart));
    assert_eq!(rejected(&times(START_SECONDS + 1, START_SECONDS)?)?, Some(Refusal::BadTime));
    assert_eq!(rejected(&times(-1, START_SECONDS)?)?, Some(Refusal::BadTime));
    let mut unreadable = event(ADDRESS, MAC);
    set(&mut unreadable, "/event/start", json!("yesterday"))?;
    assert_eq!(rejected(&unreadable)?, Some(Refusal::Line));
    let mut no_stored = delivery(1, AGENT, &event(ADDRESS, MAC));
    no_stored.stored_nanos = None;
    assert_eq!(
        check_delivery(TENANT, &list()?, &no_stored).err().map(|found| found.refusal),
        Some(Refusal::NoStoredTime)
    );
    Ok(())
}


#[test]
fn the_producer_the_tenant_and_the_agent_are_checked() -> TestResult {
    let allowed = list()?;
    let named = |event: &Value, agent: &str| check_delivery(TENANT, &allowed, &delivery(1, agent, event)).err();
    let mut foreign = event(ADDRESS, MAC);
    set(&mut foreign, "/labels/ostyr_producer", json!("agent/other"))?;
    assert_eq!(named(&foreign, AGENT).map(|found| found.refusal), Some(Refusal::OtherProducer));
    let mut none = event(ADDRESS, MAC);
    remove(&mut none, "/labels", "ostyr_producer")?;
    assert_eq!(rejected(&none)?, Some(Refusal::OtherProducer));
    let mut not_labels = event(ADDRESS, MAC);
    set(&mut not_labels, "/labels", json!("x"))?;
    assert_eq!(rejected(&not_labels)?, Some(Refusal::OtherProducer));
    let mut other_tenant = event(ADDRESS, MAC);
    set(&mut other_tenant, "/tenant", json!("globex"))?;
    assert_eq!(rejected(&other_tenant)?, Some(Refusal::TenantField));
    let mut numeric = event(ADDRESS, MAC);
    set(&mut numeric, "/tenant", json!(1))?;
    assert_eq!(rejected(&numeric)?, Some(Refusal::TenantField));
    let mut absent = event(ADDRESS, MAC);
    remove(&mut absent, "", "tenant")?;
    assert_eq!(rejected(&absent)?, Some(Refusal::TenantField));
    let mut forged = event(ADDRESS, MAC);
    set(&mut forged, "/tenant", json!("globex"))?;
    assert_eq!(named(&forged, "site9").map(|found| found.refusal), Some(Refusal::Unlisted));
    assert_eq!(named(&forged, AGENT).map(|found| found.refusal), Some(Refusal::TenantField));
    let unlisted = named(&event(ADDRESS, MAC), "site9").ok_or("unlisted")?;
    assert_eq!((unlisted.refusal, unlisted.agent.as_deref()), (Refusal::Unlisted, Some("site9")));
    let outside = named(&event("192.168.1.1", MAC), AGENT).ok_or("outside")?;
    assert_eq!((outside.refusal, outside.agent.as_deref()), (Refusal::OutsidePrefix, Some(AGENT)));
    assert_eq!(named(&event("192.168.1.1", MAC), OTHER_AGENT).map(|found| found.refusal), None);
    Ok(())
}


#[test]
fn the_subject_and_the_message_id_name_the_tenant_and_the_agent() -> TestResult {
    let allowed = list()?;
    let good = event(ADDRESS, MAC);
    let verdict = |mutate: fn(&mut siem_ingest::model::Delivery)| {
        let mut changed = delivery(1, AGENT, &good);
        mutate(&mut changed);
        check_delivery(TENANT, &allowed, &changed).err().map(|found| (found.refusal, found.agent))
    };
    assert_eq!(
        verdict(|found| found.subject = "events.globex".to_owned()).map(|found| found.0),
        Some(Refusal::Subject)
    );
    assert_eq!(
        verdict(|found| found.subject = "events.acme.x".to_owned()).map(|found| found.0),
        Some(Refusal::Subject)
    );
    assert_eq!(
        verdict(|found| found.subject = "other.acme".to_owned()).map(|found| found.0),
        Some(Refusal::Subject)
    );
    assert_eq!(
        verdict(|found| found.message_ids = vec!["globex:site1:1:0".to_owned()]),
        Some((Refusal::Identity, None))
    );
    assert_eq!(verdict(|found| found.message_ids = Vec::new()), Some((Refusal::Identity, None)));
    assert_eq!(
        verdict(|found| found.message_ids = vec!["acme:site1:1:0".to_owned(), "acme:site1:1:1".to_owned()]),
        Some((Refusal::Identity, None))
    );
    assert_eq!(
        verdict(|found| found.message_ids = vec!["acme:si.te:1:0".to_owned()]),
        Some((Refusal::Identity, None))
    );
    assert_eq!(
        verdict(|found| found.message_ids = vec!["acme:.local:1:0".to_owned()]),
        Some((Refusal::Identity, None))
    );
    assert_eq!(
        verdict(|found| found.message_ids = vec!["acme:-x:1:0".to_owned()]),
        Some((Refusal::Subject, None))
    );
    Ok(())
}


#[test]
fn the_payload_is_bounded_before_it_is_read() -> TestResult {
    let bytes = |length: usize| delivery_of(1, AGENT, vec![BAD_BYTE; length]);
    let reasons = |delivery| check_delivery(TENANT, &list().ok()?, &delivery).err().map(|found| found.refusal);
    assert_eq!(reasons(bytes(MAX_EVENT_PAYLOAD_BYTES + 1)), Some(Refusal::PayloadSize));
    assert_eq!(reasons(bytes(MAX_EVENT_PAYLOAD_BYTES)), Some(Refusal::NotUtf8));
    let mut labels = String::from("{\"labels\":{");
    labels.push_str(&(0..MILLION).map(|number| format!("\"l{number}\":\"v\"")).collect::<Vec<_>>().join(","));
    labels.push_str("}}");
    assert_eq!(reasons(delivery_of(1, AGENT, labels.into_bytes())), Some(Refusal::PayloadSize));
    let many: Vec<String> = (0..MANY_LABELS).map(|number| format!("\"l{number}\":\"v\"")).collect();
    assert_eq!(
        reasons(delivery_of(1, AGENT, format!("{{\"labels\":{{{}}}}}", many.join(",")).into_bytes())),
        Some(Refusal::Shape)
    );
    assert_eq!(reasons(delivery_of(1, AGENT, b"{\"a\":1,\"a\":2}".to_vec())), Some(Refusal::Shape));
    assert_eq!(
        reasons(delivery_of(1, AGENT, b"{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}".to_vec())),
        Some(Refusal::Shape)
    );
    assert_eq!(reasons(delivery_of(1, AGENT, b"[1]".to_vec())), Some(Refusal::NotObject));
    assert_eq!(reasons(delivery_of(1, AGENT, b"{".to_vec())), Some(Refusal::NotObject));
    assert_eq!(
        reasons(delivery_of(
            1,
            AGENT,
            b"{\"tenant\":\"acme\",\"labels\":{\"ostyr_producer\":\"site-collector/kea\"}}".to_vec()
        )),
        Some(Refusal::Line)
    );
    Ok(())
}


#[test]
fn the_largest_valid_remainder_with_its_envelope_is_accepted_and_one_more_byte_is_not() -> TestResult {
    let remainder = |padding: usize| -> Result<Value, Box<dyn std::error::Error>> {
        let mut changed = event(ADDRESS, MAC);
        put(&mut changed, "/labels", "duid", json!("a".repeat(padding)))?;
        Ok(changed)
    };
    let stripped = |value: &Value| -> Result<usize, Box<dyn std::error::Error>> {
        let mut bare = value.clone();
        remove(&mut bare, "", "tenant")?;
        remove(&mut bare, "/labels", "ostyr_producer")?;
        Ok(bare.to_string().len())
    };
    let base = stripped(&remainder(0)?)?;
    let exact = remainder(MAX_COLLECTOR_LINE_BYTES - base)?;
    assert_eq!(stripped(&exact)?, MAX_COLLECTOR_LINE_BYTES);
    assert!(exact.to_string().len() <= MAX_EVENT_PAYLOAD_BYTES);
    assert_eq!(rejected(&exact)?, None);
    let over = remainder(MAX_COLLECTOR_LINE_BYTES - base + 1)?;
    assert_eq!(rejected(&over)?, Some(Refusal::Line));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_stamped_collector_line_through_the_gateway_is_accepted() -> TestResult {
    use agent_linux::site_drain::stamp_line;
    use core_export::collector_line::{check_collector_line, CollectorKind};
    use event_gateway::publish::forced_payload;
    let mut line = event(ADDRESS, MAC);
    remove(&mut line, "", "tenant")?;
    remove(&mut line, "/labels", "ostyr_producer")?;
    let checked = check_collector_line(CollectorKind::KeaLease, line.to_string().as_bytes())?;
    let stamped = stamp_line(checked, "site-collector/kea")?;
    let payload = forced_payload(stamped.as_bytes(), TENANT)?;
    let verdict = check_delivery(TENANT, &list()?, &delivery_of(1, AGENT, payload.to_vec()));
    assert!(verdict.is_ok(), "{verdict:?}");
    Ok(())
}


#[test]
fn nothing_of_the_payload_reaches_the_error_of_a_refusal() -> TestResult {
    let mut hostile = event(ADDRESS, MAC);
    set(&mut hostile, "/host/hostname", json!("SECRET-MARKER bad host"))?;
    let found = check_delivery(TENANT, &list()?, &delivery(1, AGENT, &hostile)).err().ok_or("accepted")?;
    assert!(!format!("{found:?} {}", found.refusal).contains("SECRET-MARKER"));
    Ok(())
}
