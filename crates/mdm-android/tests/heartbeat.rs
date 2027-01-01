use mdm_android::error::{ActionsError, ReportError};
use mdm_android::inventory::{malformed, parse_heartbeat, parse_inventory, Heartbeat, MAX_HEARTBEAT_BYTES};
use std::error::Error;


const MARKER: &str = "MARKERZZ";


const SEQ: u64 = 3;


const SENT_AT: i64 = -9;


const LINE_ONE: usize = 1;


const LINE_TWO: usize = 2;


fn everything_printed(error: &(dyn Error + 'static)) -> String {
    let sources: Vec<String> = std::iter::successors(error.source(), |&source| source.source())
        .map(|source| format!("{source} {source:?}"))
        .collect();
    format!("{error} {error:?} {}", sources.join(" "))
}


#[test]
fn a_heartbeat_parses() -> Result<(), Box<dyn Error>> {
    let heartbeat = parse_heartbeat(br#"{"v":1,"seq":3,"sent_at":-9}"#)?;
    assert_eq!(heartbeat, Heartbeat { seq: SEQ, sent_at: SENT_AT });
    Ok(())
}


#[test]
fn a_heartbeat_over_its_cap_is_named_too_large() -> Result<(), Box<dyn Error>> {
    let body = vec![b' '; MAX_HEARTBEAT_BYTES + 1];
    assert_eq!(
        parse_heartbeat(&body),
        Err(ReportError::TooLarge {
            bytes: MAX_HEARTBEAT_BYTES + 1
        })
    );
    let at_cap = vec![b' '; MAX_HEARTBEAT_BYTES];
    assert!(matches!(parse_heartbeat(&at_cap), Err(ReportError::Malformed { category: "eof", .. })));
    Ok(())
}


#[test]
fn a_heartbeat_is_exactly_the_schema() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_heartbeat(br#"{"v":2,"seq":3,"sent_at":1}"#), Err(ReportError::BadVersion));
    let refused = [
        &br#"{"v":1,"seq":3,"sent_at":1,"extra":1}"#[..],
        br#"{"v":1,"seq":3,"seq":4,"sent_at":1}"#,
        br#"{"v":1,"seq":3}"#,
        br#"{"v":1,"seq":-3,"sent_at":1}"#,
        br#"{"v":1,"seq":3,"sent_at":1} x"#,
        b"",
    ];
    assert!(refused
        .iter()
        .all(|body| matches!(parse_heartbeat(body), Err(ReportError::Malformed { .. }))));
    Ok(())
}


#[test]
fn malformed_carries_a_position_and_no_text() -> Result<(), Box<dyn Error>> {
    let error = parse_heartbeat(b"{\n  nope").err();
    assert!(matches!(
        error,
        Some(ReportError::Malformed {
            category: "syntax",
            line: LINE_TWO,
            ..
        })
    ));
    let parsed = serde_json::from_str::<u8>("x").err();
    assert!(parsed.is_some_and(|source| malformed(&source)
        == ReportError::Malformed {
            category: "syntax",
            line: LINE_ONE,
            column: LINE_ONE
        }));
    Ok(())
}


#[test]
fn no_peer_text_reaches_display_debug_or_a_source() -> Result<(), Box<dyn Error>> {
    let bodies: Vec<Vec<u8>> = vec![
        format!(r#"{{"v":1,"seq":3,"sent_at":1,"{MARKER}":1}}"#).into_bytes(),
        format!(r#"{{"v":"{MARKER}","seq":3,"sent_at":1}}"#).into_bytes(),
        format!(r#"{{"v":1,"seq":"{MARKER}","sent_at":1}}"#).into_bytes(),
        format!(r#"{{"v":1,"seq":3,"seq":4,"sent_at":1,"{MARKER}":1}}"#).into_bytes(),
        "{\"v\":1,\"seq\":3,\"sent_at\":1,\"MARK\u{ff}\u{fe}ERZZ\":1}".as_bytes().to_vec(),
        b"{\"v\":1,\"seq\":3,\"sent_at\":1,\"MARK\xff\xfeERZZ\":1}".to_vec(),
        MARKER.as_bytes().to_vec(),
    ];
    let inventories: Vec<String> = vec![
        format!(r#"{{"v":1,"{MARKER}":1}}"#),
        format!(
            r#"{{"v":1,"seq":1,"model":"x","manufacturer":"y","android_release":"{MARKER}\u0000","sdk_int":1,"encryption_status":1,"device_owner":true,"packages":[]}}"#
        ),
        format!(
            r#"{{"v":1,"seq":1,"model":"x","manufacturer":"y","android_release":"1","sdk_int":"{MARKER}","encryption_status":1,"device_owner":true,"packages":[]}}"#
        ),
        format!(r#"{{"v":1,"seq":1,"android_release":"1","sdk_int":1,"encryption_status":1,"device_owner":true,"packages":"{MARKER}"}}"#),
        format!(r#"{{"v":1,"seq":1,"android_release":"1","sdk_int":1,"encryption_status":1,"device_owner":true,"packages":[{{"{MARKER}":1}}]}}"#),
    ];
    let errors: Vec<ReportError> = bodies
        .iter()
        .filter_map(|body| parse_heartbeat(body).err())
        .chain(inventories.iter().filter_map(|body| parse_inventory(body.as_bytes()).err()))
        .collect();
    assert_eq!(errors.len(), bodies.len() + inventories.len() - 1);
    assert!(errors.iter().all(|error| !everything_printed(error).contains("MARK")));
    let write = ActionsError::BadActionId;
    assert!(!everything_printed(&write).contains("MARK"));
    Ok(())
}
