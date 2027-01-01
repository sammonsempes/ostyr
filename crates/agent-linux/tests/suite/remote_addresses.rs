use crate::run::{no_systemctl, write_files};
use crate::support::{captured_logs, empty_all, fill_lane, hold_spool, scoped_logging, unused_root, waiting_text};
use crate::types::{Contact, TestResult};
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::app::{production_injected, run_linux_with};
use agent_linux::cursor::open_state_dir;
use agent_linux::lanes::{append_lane, REMOTE_LANE, SURICATA_LANE};
use agent_linux::model::{RemoteBook, RemoteEnv, RemoteSettings, RemoteTally, SourceSettings, SuricataCounts, SuricataEnv, SuricataSettings};
use agent_linux::remote_addresses::{
    add_tallies, end_remote, incomplete_lines, is_incomplete, middle_missed, own_addresses, remote_of, remote_round, run_remote, sort_line,
    turn_hour, unread_middle, unread_of, Batch, Direction, MAX_IN_ADDRESSES, MAX_OUT_ADDRESSES, MAX_UNCONFIRMED_ADDRESSES, PRIVATE_NETWORKS,
    REMOTE_EVENT_BYTES, REMOTE_SPOOL_DIVISOR,
};
use agent_linux::settings::{add_remote_subscriber, invalid_remote_settings, open_settings_engine};
use agent_linux::suricata::{run_suricata, state_names, store_cursor};
use agent_linux::types::{SharedRemote, SharedSource, SharedSuricata};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{chown, symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::{tempdir, TempDir};


const SPOOL_BYTES: u64 = 67_108_864;


const LINE_LIMIT: usize = 1_048_576;


const HOUR: u64 = 3_600;


const START_HOUR: u64 = 499_512;


const FLOWS: usize = 1_000;


const TWO: u64 = 2;


const THREE: u64 = 3;


const SEVEN: u64 = 7;


const TEN: u64 = 10;


const NOBODY: u32 = 65_534;


const ALL_WRITE: u32 = 0o666;


const OPEN_WAIT: Duration = Duration::from_secs(10);


const BIG_ADDRESS: usize = 4_096;


const BIG_LINE: usize = 65_536;


const BYTE_VALUES: usize = 256;


const NAMES_OVER: usize = 65;


/// The caps and the divisor of the task, written here apart from the code.
const AGREED: (usize, usize, usize, u64) = (2_000, 500, 1_000, 32);


const UNCONFIRMED_OVER: usize = 3;


const FLOOD: usize = 10_000;


/// The flags of the machine and of the other side, as Suricata 7.0.3 wrote them in the lab.
const FULL: (&str, &str) = ("1b", "1b");


const REFUSED: (&str, &str) = ("02", "14");


const NO_ANSWER: (&str, &str) = ("02", "00");


const LATE_SYN_ACK: (&str, &str) = ("00", "00");


const NET_CHILD_ENV: &str = "AGENT_LINUX_R01LG4A2_NET_CHILD";


const NET_CHILD_TEST: &str = "remote_addresses::the_running_agent_knows_the_addresses_of_its_own_interfaces";


const NET_HANG_GUARD_SECONDS: &str = "600";


const DEFAULT_LINES: u64 = 500_000;


const MOST_LINES: u64 = 1_000_000;


const BAD_FILES: usize = 4;


const LAN: &str = "10.0.0.7";


const PUBLIC: &str = "203.0.113.9";


const OTHER_PUBLIC: &str = "198.51.100.4";


const OWN_PUBLIC: &str = "192.0.2.10";


const MARKER: &str = "SECRETMARK";


struct Rig {
    dir: TempDir,
    env: Arc<RemoteEnv>,
    eve: PathBuf,
}


fn own_public() -> io::Result<HashSet<IpAddr>> {
    OWN_PUBLIC.parse().map(|address| HashSet::from([address])).map_err(io::Error::other)
}


fn no_own() -> io::Result<HashSet<IpAddr>> {
    Err(io::Error::other("no interfaces"))
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let file = SuricataEnv {
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        cursor_file: dir.path().join("cursor.remote-cursor"),
        state: Arc::new(state),
        lock: Default::default(),
        line_limit: LINE_LIMIT,
        spawn: spawn_named,
        host: Some("pc-1".to_owned()),
        store: store_cursor,
    };
    let env = Arc::new(RemoteEnv {
        file,
        book: Default::default(),
        own: own_public,
    });
    let eve = dir.path().join("eve-flow.json");
    Ok(Rig { dir, env, eve })
}


fn settings_of(rig: &Rig) -> SuricataSettings {
    SuricataSettings {
        enabled: true,
        eve_path: rig.eve.clone(),
        ..SuricataSettings::from(&RemoteSettings::default())
    }
}


fn round(rig: &Rig, hour: u64) -> TestResult {
    Ok(remote_round(&rig.env, &settings_of(rig), SPOOL_BYTES, hour)?)
}


/// A TCP flow with `back` packets from the other side and the flags of each side.
fn tcp_flow(source: &str, destination: &str, back: &str, flags: (&str, &str)) -> String {
    let (own_flags, other_flags) = flags;
    format!(
        r#"{{"timestamp":"2026-12-26T10:00:00.123456+0000","flow_id":7,"in_iface":"eth0","event_type":"flow","src_ip":"{source}","src_port":40000,"dest_ip":"{destination}","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{{"pkts_toserver":5,"pkts_toclient":{back},"bytes_toserver":900,"bytes_toclient":4000,"start":"2026-12-26T09:59:00.123456+0000","end":"2026-12-26T09:59:30.123456+0000","age":30,"state":"closed","reason":"timeout","alerted":false}},"tcp":{{"tcp_flags":"1b","tcp_flags_ts":"{own_flags}","tcp_flags_tc":"{other_flags}","state":"closed"}}}}"#
    )
}


fn flow_with(source: &str, destination: &str, back: &str) -> String {
    tcp_flow(source, destination, back, FULL)
}


/// What a late SYN-ACK to a forged address looks like.
fn late_flow(destination: &str) -> String {
    tcp_flow(LAN, destination, "0", LATE_SYN_ACK)
}


fn udp_flow(destination: &str, back: &str) -> String {
    tcp_flow(LAN, destination, back, LATE_SYN_ACK).replace("\"proto\":\"TCP\"", "\"proto\":\"UDP\"")
}


fn flow(source: &str, destination: &str) -> String {
    flow_with(source, destination, "4")
}


/// Distinct public addresses, 8.0.0.0 and up.
fn crowd(count: usize) -> impl Iterator<Item = String> {
    (0..count).map(|i| format!("8.0.{}.{}", i / BYTE_VALUES, i % BYTE_VALUES))
}


fn append(path: &Path, lines: &[String]) -> io::Result<()> {
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    lines.iter().try_for_each(|line| writeln!(file, "{line}"))
}


fn events(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(waiting_text(&rig.env.file.spool)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?)
}


fn text_at(event: &Value, pointer: &str) -> String {
    event.pointer(pointer).and_then(Value::as_str).unwrap_or("absent").to_owned()
}


fn of_dataset(rig: &Rig, dataset: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(events(rig)?
        .into_iter()
        .filter(|event| text_at(event, "/event/dataset") == dataset)
        .collect())
}


/// The action and the message of each line that tells an hour was not complete.
fn told(rig: &Rig) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    Ok(of_dataset(rig, "suricata.remote_capped")?
        .iter()
        .map(|event| (text_at(event, "/event/action"), text_at(event, "/message")))
        .collect())
}


fn unread(message: &str) -> (String, String) {
    ("remote_lines_unread".to_owned(), format!("flow lines not read: {message}"))
}


fn position_of(rig: &Rig) -> Result<u64, Box<dyn std::error::Error>> {
    let cursor: Value = serde_json::from_str(&fs::read_to_string(&rig.env.file.cursor_file)?)?;
    Ok(cursor.get("offset").and_then(Value::as_u64).ok_or("no offset")?)
}


#[test]
fn a_thousand_flows_to_one_address_give_one_event_and_one_more_in_the_next_hour() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &vec![flow(LAN, PUBLIC); FLOWS])?;
    round(&rig, START_HOUR)?;
    append(&rig.eve, &[flow(LAN, PUBLIC)])?;
    round(&rig, START_HOUR)?;
    assert_eq!(events(&rig)?.len(), 1);
    append(&rig.eve, &[flow(LAN, PUBLIC)])?;
    round(&rig, START_HOUR + 1)?;
    assert_eq!(of_dataset(&rig, "suricata.remote")?.len(), usize::try_from(TWO)?);
    assert!(told(&rig)?.is_empty());
    Ok(())
}


#[test]
fn the_event_is_the_flow_under_its_own_dataset_and_passes_the_check_of_the_store() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, PUBLIC), flow(OTHER_PUBLIC, LAN)])?;
    round(&rig, START_HOUR)?;
    let found = events(&rig)?;
    let seen: Vec<_> = found
        .iter()
        .map(|event| {
            (
                text_at(event, "/source/ip"),
                text_at(event, "/destination/ip"),
                text_at(event, "/network/direction"),
            )
        })
        .collect();
    let expected =
        [(LAN, PUBLIC, "egress"), (OTHER_PUBLIC, LAN, "ingress")].map(|(from, to, word)| (from.to_owned(), to.to_owned(), word.to_owned()));
    assert_eq!(seen, expected);
    for event in &found {
        assert_eq!(text_at(event, "/event/dataset"), "suricata.remote");
        assert_eq!(text_at(event, "/host/name"), "pc-1");
        assert_eq!(text_at(event, "/network/transport"), "tcp");
        assert_eq!(event.pointer("/event/category"), Some(&serde_json::json!(["network"])));
        assert_eq!(event.pointer("/event/type"), Some(&serde_json::json!(["connection"])));
        assert!(siem_ingest::parse::check_message(event.to_string().as_bytes(), LINE_LIMIT).is_ok());
    }
    Ok(())
}


#[test]
fn the_first_address_over_each_table_is_counted_and_told_when_the_hour_closes() -> TestResult {
    let rig = rig()?;
    let out: Vec<String> = crowd(MAX_OUT_ADDRESSES + 1).map(|address| flow(LAN, &address)).collect();
    let inward: Vec<String> = crowd(MAX_IN_ADDRESSES + 1).map(|address| flow(&address, LAN)).collect();
    append(&rig.eve, &inward)?;
    append(&rig.eve, &out)?;
    let unconfirmed: Vec<String> = (0..MAX_UNCONFIRMED_ADDRESSES + UNCONFIRMED_OVER)
        .map(|i| late_flow(&format!("9.0.{}.{}", i / BYTE_VALUES, i % BYTE_VALUES)))
        .collect();
    append(&rig.eve, &unconfirmed)?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1"), late_flow("9.0.0.1")])?;
    let first = captured_logs(|| assert!(round(&rig, START_HOUR).is_ok()))?;
    let sent = of_dataset(&rig, "suricata.remote")?;
    let egress = sent.iter().filter(|event| text_at(event, "/network/direction") == "egress").count();
    assert_eq!(
        (egress, sent.len() - egress),
        (MAX_OUT_ADDRESSES + MAX_UNCONFIRMED_ADDRESSES, MAX_IN_ADDRESSES)
    );
    assert!(told(&rig)?.is_empty() && !first.contains("not complete"));
    let second = captured_logs(|| assert!(round(&rig, START_HOUR + 1).is_ok()))?;
    let expected = [
        ("remote_out_capped", "flows to other public addresses not listed: 1, listed: 2000"),
        (
            "remote_unconfirmed_capped",
            "flows to other public addresses not known as contacts, not listed: 3, listed: 500",
        ),
        ("remote_in_capped", "flows from other public addresses not listed: 1, listed: 1000"),
    ]
    .map(|(action, message)| (action.to_owned(), message.to_owned()));
    assert_eq!(told(&rig)?, expected);
    assert_eq!(second.matches("not complete").count(), 1);
    assert!(second.contains("out_over=1 unconfirmed_over=3 in_over=1"), "{second}");
    assert!(!second.contains("8.0.") && !second.contains("9.0."));
    round(&rig, START_HOUR + TWO)?;
    assert_eq!(told(&rig)?.len(), expected.len());
    Ok(())
}


#[test]
fn the_caps_and_the_share_are_the_agreed_ones() -> TestResult {
    assert_eq!(
        (MAX_OUT_ADDRESSES, MAX_UNCONFIRMED_ADDRESSES, MAX_IN_ADDRESSES, REMOTE_SPOOL_DIVISOR),
        AGREED
    );
    Ok(())
}


#[test]
fn an_unanswered_flow_from_outside_is_dropped_and_one_from_the_machine_is_kept() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(
        &rig.eve,
        &[
            flow_with(OTHER_PUBLIC, LAN, "0"),
            flow_with(LAN, PUBLIC, "0"),
            flow_with("8.8.8.8", LAN, "\"0\""),
            flow_with("8.8.4.4", LAN, "1"),
            flow(LAN, "10.0.0.7"),
        ],
    )?;
    round(&rig, START_HOUR)?;
    let sources: Vec<String> = events(&rig)?.iter().map(|event| text_at(event, "/source/ip")).collect();
    assert_eq!(sources, [LAN, "8.8.8.8", "8.8.4.4"]);
    let tally = rig.env.book.lock().tally;
    assert_eq!((tally.unanswered, tally.no_remote, tally.sent), (1, 1, THREE));
    Ok(())
}


/// The address, the direction and the mark of each event.
fn contacts(rig: &Rig) -> Result<Vec<Contact>, Box<dyn std::error::Error>> {
    Ok(of_dataset(rig, "suricata.remote")?
        .iter()
        .map(|event| {
            (
                text_at(event, "/destination/ip"),
                text_at(event, "/network/direction"),
                text_at(event, "/event/action"),
            )
        })
        .collect())
}


fn contact(address: &str, action: &str) -> Contact {
    (address.to_owned(), "egress".to_owned(), action.to_owned())
}


#[test]
fn a_crowd_of_late_syn_acks_never_takes_the_place_of_a_contact() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &crowd(FLOOD).map(|address| late_flow(&address)).collect::<Vec<_>>())?;
    append(&rig.eve, &[tcp_flow(LAN, PUBLIC, "0", NO_ANSWER)])?;
    round(&rig, START_HOUR)?;
    let found = contacts(&rig)?;
    assert_eq!(found.len(), MAX_UNCONFIRMED_ADDRESSES + 1);
    assert_eq!(found.last(), Some(&contact(PUBLIC, "absent")));
    assert!(found.iter().rev().skip(1).all(|(_, _, action)| action == "remote_unconfirmed"));
    round(&rig, START_HOUR + 1)?;
    let expected = (
        "remote_unconfirmed_capped".to_owned(),
        "flows to other public addresses not known as contacts, not listed: 9500, listed: 500".to_owned(),
    );
    assert_eq!(told(&rig)?, [expected]);
    Ok(())
}


#[test]
fn a_contact_is_a_syn_of_the_machine_for_tcp_and_a_packet_back_for_the_rest() -> TestResult {
    let is_contact = |line: String| -> Result<bool, Box<dyn std::error::Error>> {
        let batch = sort_line(&RemoteBook::default(), Batch::default(), &line, &HashSet::new(), REMOTE_EVENT_BYTES, None)?;
        assert_eq!(
            (batch.outward.len() + batch.unconfirmed.len(), batch.lines.len(), batch.tally.sent),
            (1, 1, 1),
            "{line}"
        );
        assert_eq!(
            batch.lines.iter().all(|event| event.contains("\"remote_unconfirmed\"")),
            batch.outward.is_empty(),
            "{line}"
        );
        Ok(batch.outward.len() == 1)
    };
    let without = |line: String, part: &str| {
        assert!(line.contains(part), "{line}");
        line.replace(part, "")
    };
    for (back, flags) in [("4", FULL), ("1", REFUSED), ("0", NO_ANSWER), ("4", ("ff", "00")), ("4", ("1A", "00"))] {
        assert!(is_contact(tcp_flow(LAN, PUBLIC, back, flags))?, "{flags:?}");
    }
    assert!(is_contact(tcp_flow(LAN, PUBLIC, "4", FULL).replace("\"TCP\"", "\"tcp\""))?);
    for own_flags in ["00", "04", "10", "14", "fd", "012", "2", "zz", "+2", ""] {
        assert!(!is_contact(tcp_flow(LAN, PUBLIC, "4", (own_flags, "1b")))?, "{own_flags}");
    }
    assert!(!is_contact(without(flow(LAN, PUBLIC), "\"tcp_flags_ts\":\"1b\","))?);
    assert!(!is_contact(flow(LAN, PUBLIC).replace("\"tcp_flags_ts\":\"1b\"", "\"tcp_flags_ts\":12"))?);
    assert!(!is_contact(without(flow(LAN, PUBLIC), "\"proto\":\"TCP\","))?);
    assert!(is_contact(udp_flow(PUBLIC, "1"))?);
    for back in ["0", "\"4\"", "-1", "null", "1.5"] {
        assert!(!is_contact(udp_flow(PUBLIC, back))?, "{back}");
    }
    assert!(!is_contact(without(udp_flow(PUBLIC, "4"), "\"pkts_toclient\":4,"))?);
    assert!(!is_contact(
        udp_flow(PUBLIC, "0").replace("\"tcp_flags_ts\":\"00\"", "\"tcp_flags_ts\":\"02\"")
    )?);
    Ok(())
}


/// In one round or in two: the contact after the unconfirmed flow is told once more, the reverse is not.
#[test]
fn an_address_contacted_later_in_the_hour_gets_its_contact_event_too() -> TestResult {
    let _log = scoped_logging();
    for one_round in [true, false] {
        let rig = rig()?;
        for lines in [
            [late_flow(PUBLIC), late_flow(PUBLIC)],
            [late_flow(PUBLIC), flow(LAN, PUBLIC)],
            [flow(LAN, PUBLIC), flow(LAN, PUBLIC)],
            [late_flow(PUBLIC), flow(LAN, OTHER_PUBLIC)],
            [late_flow(OTHER_PUBLIC), flow(LAN, PUBLIC)],
        ] {
            append(&rig.eve, &lines)?;
            if !one_round {
                round(&rig, START_HOUR)?;
            }
        }
        round(&rig, START_HOUR)?;
        let expected = [
            contact(PUBLIC, "remote_unconfirmed"),
            contact(PUBLIC, "absent"),
            contact(OTHER_PUBLIC, "absent"),
        ];
        assert_eq!(contacts(&rig)?, expected, "{one_round}");
        let tally = rig.env.book.lock().tally;
        assert_eq!((tally.sent, is_incomplete(&tally)), (THREE, false));
        append(&rig.eve, &[late_flow(PUBLIC)])?;
        round(&rig, START_HOUR + 1)?;
        assert_eq!(contacts(&rig)?.last(), Some(&contact(PUBLIC, "remote_unconfirmed")));
        assert_eq!(contacts(&rig)?.len(), expected.len() + 1);
    }
    Ok(())
}


#[test]
fn a_flow_without_a_count_of_packets_back_is_kept() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(OTHER_PUBLIC, LAN).replace("\"pkts_toclient\":4,", "")])?;
    round(&rig, START_HOUR)?;
    assert_eq!(events(&rig)?.len(), 1);
    Ok(())
}


/// The first and the last address of each network of the look-up, and the public ones on each side of it.
#[test]
fn each_network_of_the_look_up_is_dropped_on_both_sides_and_its_neighbours_are_not() -> TestResult {
    let inside = [
        ("0.0.0.0", "0.255.255.255"),
        ("10.0.0.0", "10.255.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("224.0.0.0", "239.255.255.255"),
        ("240.0.0.0", "255.255.255.255"),
        ("::", "::"),
        ("::1", "::1"),
        ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ];
    assert_eq!(inside.len(), PRIVATE_NETWORKS.len());
    let own = HashSet::new();
    let lan: IpAddr = LAN.parse()?;
    for (first, last) in inside {
        for text in [first, last] {
            let address: IpAddr = text.parse()?;
            assert_eq!(remote_of(lan, address, &own), None, "{text}");
            assert_eq!(remote_of(address, lan, &own), None, "{text}");
        }
    }
    for text in [
        "1.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "223.255.255.255",
        "::2",
        "fbff::1",
        "fe00::1",
        "fec0::1",
        "2001:db8::1",
    ] {
        let address: IpAddr = text.parse()?;
        assert_eq!(remote_of(lan, address, &own), Some((Direction::Out, address)), "{text}");
        assert_eq!(remote_of(address, lan, &own), Some((Direction::In, address)), "{text}");
    }
    Ok(())
}


/// The list of the look-up is read in its source: a network added there must be added here.
#[test]
fn the_networks_are_those_of_the_look_up() -> TestResult {
    let source = include_str!("../../../intel-feeds/src/retro.rs");
    let (_, tail) = source.split_once("pub const BUILTIN_NETWORKS").ok_or("no list")?;
    let (list, _) = tail.split_once("];").ok_or("no end")?;
    let theirs: HashSet<String> = list
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"').and_then(|rest| rest.strip_suffix("\",")))
        .map(str::to_owned)
        .collect();
    let ours: HashSet<String> = PRIVATE_NETWORKS
        .iter()
        .map(|network| match network {
            ipnet::IpNet::V4(found) => format!("::ffff:{}/{}", found.addr(), MAPPED_BITS + u16::from(found.prefix_len())),
            ipnet::IpNet::V6(found) => found.to_string(),
        })
        .collect();
    assert_eq!(ours, theirs);
    Ok(())
}


const MAPPED_BITS: u16 = 96;


#[test]
fn the_own_addresses_decide_between_two_public_ends() -> TestResult {
    let own = own_public()?;
    let ends = |from: &str, to: &str| -> Result<_, Box<dyn std::error::Error>> { Ok(remote_of(from.parse()?, to.parse()?, &own)) };
    let public: IpAddr = PUBLIC.parse()?;
    assert_eq!(ends(OWN_PUBLIC, PUBLIC)?, Some((Direction::Out, public)));
    assert_eq!(ends(PUBLIC, OWN_PUBLIC)?, Some((Direction::In, public)));
    assert_eq!(ends(OTHER_PUBLIC, PUBLIC)?, Some((Direction::Out, public)));
    assert_eq!(ends(OWN_PUBLIC, LAN)?, None);
    assert_eq!(ends(LAN, OWN_PUBLIC)?, None);
    assert_eq!(ends(OWN_PUBLIC, OWN_PUBLIC)?, None);
    assert_eq!(ends(LAN, "::ffff:203.0.113.9")?, Some((Direction::Out, public)));
    assert_eq!(ends("::ffff:192.0.2.10", "::ffff:10.0.0.1")?, None);
    Ok(())
}


#[test]
fn the_own_addresses_are_read_at_each_round_and_a_failure_is_an_empty_list() -> TestResult {
    let found = own_addresses()?;
    assert!(found.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let has_v6 = fs::read_to_string("/proc/net/if_inet6").is_ok_and(|text| text.contains(" lo"));
    assert_eq!(found.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)), has_v6);
    let mut rig = rig()?;
    let env = Arc::get_mut(&mut rig.env).ok_or("shared")?;
    env.own = no_own;
    append(&rig.eve, &[flow(PUBLIC, OWN_PUBLIC)])?;
    let logs = captured_logs(|| assert!(round(&rig, START_HOUR).is_ok()))?;
    assert!(logs.contains("own addresses not read"));
    assert_eq!(
        events(&rig)?.iter().map(|event| text_at(event, "/network/direction")).collect::<Vec<_>>(),
        ["egress"]
    );
    Arc::get_mut(&mut rig.env).ok_or("shared")?.own = own_public;
    append(&rig.eve, &[flow(PUBLIC, OWN_PUBLIC)])?;
    round(&rig, START_HOUR)?;
    let words: Vec<String> = events(&rig)?.iter().map(|event| text_at(event, "/network/direction")).collect();
    assert_eq!(words, ["egress", "ingress"]);
    Ok(())
}


#[test]
fn a_line_that_cannot_be_read_is_counted_and_told() -> TestResult {
    let rig = rig()?;
    let odd = [
        format!("{{\"event_type\":\"flow\",\"src_ip\":\"{}\"", MARKER),
        flow(LAN, &"9".repeat(BIG_ADDRESS)),
        flow(LAN, PUBLIC).replace(",\"dest_ip\":\"203.0.113.9\"", ""),
        flow(LAN, PUBLIC).replace("2026-12-26T10:00:00.123456+0000", MARKER),
        flow(LAN, PUBLIC).replace("eth0", &"x".repeat(BIG_LINE)),
        flow(LAN, PUBLIC).replace("event_type\":\"flow", "event_type\":\"dns"),
        flow(LAN, OTHER_PUBLIC),
    ];
    append(&rig.eve, &odd)?;
    let logs = captured_logs(|| assert!(round(&rig, START_HOUR).is_ok() && round(&rig, START_HOUR + 1).is_ok()))?;
    assert!(!logs.contains(MARKER) && !logs.contains(OTHER_PUBLIC));
    assert_eq!(told(&rig)?, [unread("5")]);
    assert_eq!(of_dataset(&rig, "suricata.remote")?.len(), 1);
    Ok(())
}


#[test]
fn an_event_over_its_bound_is_a_line_not_read_and_the_address_stays_free() -> TestResult {
    let _log = scoped_logging();
    let own = HashSet::new();
    let line = flow(LAN, PUBLIC);
    let book = RemoteBook::default();
    let whole = sort_line(&book, Batch::default(), &line, &own, REMOTE_EVENT_BYTES, None)?;
    let size = whole.lines.first().map(String::len).ok_or("no event")?;
    let exact = sort_line(&book, Batch::default(), &line, &own, size, None)?;
    assert_eq!((exact.lines.len(), exact.outward.len(), exact.tally.unread), (1, 1, 0));
    let cut = sort_line(&book, Batch::default(), &line, &own, size - 1, None)?;
    assert_eq!((cut.lines.len(), cut.outward.len(), cut.tally.unread), (0, 0, 1));
    Ok(())
}


/// Renames the flow file away, as a rotation does, and gives it the date `seconds` after the epoch.
fn rotate(rig: &Rig, name: &str, seconds: u64) -> io::Result<()> {
    let away = rig.dir.path().join(name);
    fs::rename(&rig.eve, &away)?;
    dated(&away, seconds)
}


fn dated(path: &Path, seconds: u64) -> io::Result<()> {
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
    File::options().write(true).open(path)?.set_times(FileTimes::new().set_modified(time))
}


#[test]
fn a_file_rotated_twice_between_two_rounds_is_told_as_unknown() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&rig, START_HOUR)?;
    rotate(&rig, "eve-flow.json.2", TEN)?;
    append(&rig.eve, &[flow(LAN, "8.0.0.2")])?;
    rotate(&rig, "eve-flow.json.1", TEN + 1)?;
    append(&rig.eve, &[flow(LAN, "8.0.0.3")])?;
    round(&rig, START_HOUR)?;
    assert_eq!(of_dataset(&rig, "suricata.remote")?.len(), usize::try_from(TWO)?);
    round(&rig, START_HOUR + 1)?;
    assert_eq!(told(&rig)?, [unread("unknown")]);
    Ok(())
}


#[test]
fn a_file_rotated_once_loses_nothing_and_tells_nothing() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&rig, START_HOUR)?;
    append(&rig.eve, &[flow(LAN, "8.0.0.2")])?;
    rotate(&rig, "eve-flow.json.1", TEN)?;
    append(&rig.eve, &[flow(LAN, "8.0.0.3")])?;
    round(&rig, START_HOUR)?;
    round(&rig, START_HOUR + 1)?;
    assert_eq!(events(&rig)?.len(), usize::try_from(THREE)?);
    assert!(told(&rig)?.is_empty());
    let cursor: Value = serde_json::from_str(&fs::read_to_string(&rig.env.file.cursor_file)?)?;
    assert_eq!(cursor.get("inode").and_then(Value::as_u64), Some(fs::metadata(&rig.eve)?.ino()));
    Ok(())
}


/// Each thing that makes a neighbour of the flow file a rotated file nobody read, taken away one at a time.
#[test]
fn only_a_later_regular_file_with_lines_and_another_inode_is_a_missed_one() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("eve-flow.json");
    fs::write(&path, "new\n")?;
    let new_inode = fs::metadata(&path)?.ino();
    let drained = dir.path().join("eve-flow.json.2");
    fs::write(&drained, "old\n")?;
    dated(&drained, TEN)?;
    let held = File::open(&drained)?;
    let other = dir.path().join("eve-flow.json.1");
    let missed = || unread_middle(&path, &held, new_inode);
    assert!(!missed()?);
    fs::write(&other, "middle\n")?;
    dated(&other, TEN + 1)?;
    assert!(missed()?);
    assert!(!unread_middle(&path, &held, fs::metadata(&other)?.ino())?);
    dated(&other, TEN)?;
    assert!(missed()?);
    dated(&other, TEN - 1)?;
    assert!(!missed()?);
    fs::write(&other, "")?;
    assert!(!missed()?);
    fs::remove_file(&other)?;
    symlink(&path, &other)?;
    assert!(!missed()?);
    fs::remove_file(&other)?;
    let foreign = dir.path().join("eve.json.1");
    fs::write(&foreign, "alerts\n")?;
    assert!(!missed()?);
    dated(&drained, TWO)?;
    assert!(!missed()?);
    fs::remove_file(&foreign)?;
    (1..NAMES_OVER - 1).try_for_each(|i| fs::write(dir.path().join(format!("eve-flow.json-{i}")), ""))?;
    assert!(!missed()?);
    fs::write(dir.path().join("eve-flow.json-0"), "")?;
    assert!(missed()?);
    Ok(())
}


#[test]
fn a_directory_that_cannot_be_listed_counts_as_a_loss() -> TestResult {
    let dir = tempdir()?;
    let drained = dir.path().join("old");
    fs::write(&drained, "")?;
    let held = File::open(&drained)?;
    let mut missed = false;
    let logs = captured_logs(|| missed = middle_missed(&dir.path().join("gone/eve-flow.json"), &held, 0))?;
    assert!(missed && logs.contains("flow directory not listed"));
    Ok(())
}


#[test]
fn a_file_cut_in_place_or_replaced_while_the_agent_was_stopped_is_told() -> TestResult {
    let _log = scoped_logging();
    let cut = rig()?;
    append(&cut.eve, &[flow(LAN, "8.0.0.1"), flow(LAN, "8.0.0.2")])?;
    round(&cut, START_HOUR)?;
    fs::write(&cut.eve, "")?;
    round(&cut, START_HOUR)?;
    round(&cut, START_HOUR + 1)?;
    assert_eq!(told(&cut)?, [unread("unknown")]);
    let stopped = rig()?;
    append(&stopped.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&stopped, START_HOUR)?;
    *stopped.env.book.lock() = RemoteBook::default();
    rotate(&stopped, "eve-flow.json.1", TEN)?;
    append(&stopped.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&stopped, START_HOUR)?;
    assert_eq!(of_dataset(&stopped, "suricata.remote")?.len(), usize::try_from(TWO)?);
    round(&stopped, START_HOUR + 1)?;
    assert_eq!(told(&stopped)?, [unread("unknown")]);
    Ok(())
}


#[test]
fn a_link_a_pipe_a_directory_and_a_file_of_another_user_are_not_read_and_told_once_an_hour() -> TestResult {
    let _log = scoped_logging();
    let prepare: [fn(&Path) -> io::Result<()>; BAD_FILES] = [
        |path| {
            fs::write(path.with_extension("real"), format!("{}\n", flow(LAN, PUBLIC)))?;
            symlink(path.with_extension("real"), path)
        },
        |path| rustix::fs::mkfifoat(rustix::fs::CWD, path, rustix::fs::Mode::from_raw_mode(ALL_WRITE)).map_err(io::Error::from),
        |path| fs::create_dir(path),
        |path| {
            fs::write(path, format!("{}\n", flow(LAN, PUBLIC)))?;
            chown(path, Some(NOBODY), None)
        },
    ];
    for make in prepare {
        let rig = rig()?;
        make(&rig.eve)?;
        round(&rig, START_HOUR)?;
        round(&rig, START_HOUR)?;
        round(&rig, START_HOUR + 1)?;
        assert_eq!(told(&rig)?, [unread("unknown")]);
        assert_eq!(events(&rig)?.len(), 1);
    }
    Ok(())
}


#[test]
fn a_file_replaced_by_a_link_during_a_run_keeps_the_held_one_and_is_told() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&rig, START_HOUR)?;
    fs::rename(&rig.eve, rig.dir.path().join("away"))?;
    symlink("/etc/shadow", &rig.eve)?;
    append(&rig.dir.path().join("away"), &[flow(LAN, "8.0.0.2")])?;
    round(&rig, START_HOUR)?;
    let logs = captured_logs(|| assert!(round(&rig, START_HOUR).is_ok()))?;
    assert_eq!(logs.matches("a successor eve.json is refused").count(), 1);
    round(&rig, START_HOUR + 1)?;
    assert_eq!(of_dataset(&rig, "suricata.remote")?.len(), usize::try_from(TWO)?);
    assert_eq!(told(&rig)?, [unread("unknown")]);
    Ok(())
}


#[test]
fn a_new_file_of_another_user_during_a_run_is_never_read_and_told() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&rig, START_HOUR)?;
    fs::rename(&rig.eve, rig.dir.path().join("away"))?;
    append(&rig.eve, &[flow(LAN, PUBLIC)])?;
    chown(&rig.eve, Some(NOBODY), None)?;
    round(&rig, START_HOUR)?;
    round(&rig, START_HOUR)?;
    round(&rig, START_HOUR + 1)?;
    assert_eq!(contacts(&rig)?, [contact("8.0.0.1", "absent")]);
    assert_eq!(told(&rig)?, [unread("unknown")]);
    Ok(())
}


#[test]
fn an_absent_file_is_not_an_event() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    round(&rig, START_HOUR)?;
    round(&rig, START_HOUR + 1)?;
    assert!(events(&rig)?.is_empty());
    Ok(())
}


/// The lane at its share: nothing enters the tables, the cursor stays; with room again the same lines give the same events.
#[test]
fn a_full_lane_loses_nothing_and_leaves_the_cursor() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&rig, START_HOUR)?;
    let before = position_of(&rig)?;
    let file = &rig.env.file;
    hold_spool(&file.sending)?;
    fill_lane(&file.spool, &REMOTE_LANE, SPOOL_BYTES / REMOTE_SPOOL_DIVISOR)?;
    append(&rig.eve, &[flow(LAN, "8.0.0.2")])?;
    round(&rig, START_HOUR)?;
    assert_eq!(file.lock.lock().lanes.get("remote").map(|state| state.refused), Some(1));
    assert_eq!(position_of(&rig)?, before);
    assert_eq!(rig.env.book.lock().outward.len(), 1);
    empty_all(&file.spool)?;
    fs::remove_file(&file.sending)?;
    round(&rig, START_HOUR)?;
    assert!(position_of(&rig)? > before);
    let addresses: Vec<String> = events(&rig)?.iter().map(|event| text_at(event, "/destination/ip")).collect();
    assert_eq!(addresses, ["8.0.0.2"]);
    assert!(!is_incomplete(&rig.env.book.lock().tally));
    Ok(())
}


#[test]
fn an_event_larger_than_the_whole_share_is_passed_and_told() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
    remote_round(&rig.env, &settings_of(&rig), REMOTE_SPOOL_DIVISOR, START_HOUR)?;
    let tally = rig.env.book.lock().tally;
    assert_eq!((tally.sent, tally.unread), (0, 1));
    assert!(rig.env.book.lock().outward.is_empty());
    round(&rig, START_HOUR + 1)?;
    assert_eq!(told(&rig)?, [unread("1")]);
    Ok(())
}


/// An event and its line feed that fill the share exactly are sent; one byte less of share and it can never fit.
#[test]
fn an_event_that_fills_the_share_exactly_is_sent_and_one_byte_more_is_told() -> TestResult {
    let _log = scoped_logging();
    let of_share = |share: u64| -> Result<(u64, u64, usize), Box<dyn std::error::Error>> {
        let rig = rig()?;
        append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
        remote_round(&rig.env, &settings_of(&rig), share * REMOTE_SPOOL_DIVISOR, START_HOUR)?;
        let tally = rig.env.book.lock().tally;
        Ok((tally.sent, tally.unread, waiting_text(&rig.env.file.spool)?.len()))
    };
    let (_, _, whole) = of_share(SPOOL_BYTES)?;
    let line = u64::try_from(whole)?;
    assert_eq!(of_share(line)?, (1, 0, whole));
    assert_eq!(of_share(line - 1)?, (0, 1, 0));
    Ok(())
}


#[test]
fn a_line_of_another_type_is_counted_and_is_not_a_line_unread() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(
        &rig.eve,
        &["{\"event_type\":\"stats\"}".to_owned(), "{\"event_type\":\"dns\"}".to_owned()],
    )?;
    round(&rig, START_HOUR)?;
    let tally = rig.env.book.lock().tally;
    assert_eq!((tally.other_types, tally.unread), (TWO, 0));
    Ok(())
}


#[test]
fn a_failing_lane_or_spool_ends_the_round_with_the_error() -> TestResult {
    let _log = scoped_logging();
    let lane = rig()?;
    append(&lane.eve, &[flow(LAN, PUBLIC)])?;
    fs::create_dir(&lane.env.file.spool)?;
    assert!(round(&lane, START_HOUR).is_err());
    let owed = rig()?;
    fs::create_dir(&owed.env.file.spool)?;
    owed.env.book.lock().owed.unread = 1;
    assert!(round(&owed, START_HOUR).is_err());
    let logs = captured_logs(|| end_remote(&owed.env, SPOOL_BYTES, Duration::ZERO))?;
    assert!(logs.contains("last hour of the remote addresses not told"));
    Ok(())
}


/// Without room under the whole bound the lines stay owed; hours that wait together are one event a cause.
#[test]
fn what_an_hour_left_out_waits_for_room() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &["not json".to_owned()])?;
    round(&rig, START_HOUR)?;
    remote_round(&rig.env, &settings_of(&rig), 1, START_HOUR + 1)?;
    assert!(events(&rig)?.is_empty());
    append(&rig.eve, &["not json".to_owned()])?;
    round_without_room(&rig, START_HOUR + 1)?;
    round(&rig, START_HOUR + TWO)?;
    round(&rig, START_HOUR + THREE)?;
    assert_eq!(told(&rig)?, [unread("2")]);
    Ok(())
}


fn round_without_room(rig: &Rig, hour: u64) -> TestResult {
    Ok(remote_round(&rig.env, &settings_of(rig), 1, hour)?)
}


/// Back or forward, a changed hour empties the tables: an address is told again, never hidden.
#[test]
fn a_clock_set_back_or_forward_repeats_addresses_and_hides_none() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    for (hour, expected) in [(START_HOUR, 1), (START_HOUR - 1, TWO), (START_HOUR + TEN, THREE)] {
        append(&rig.eve, &[flow(LAN, PUBLIC)])?;
        round(&rig, hour)?;
        round(&rig, hour)?;
        assert_eq!(events(&rig)?.len(), usize::try_from(expected)?);
    }
    Ok(())
}


#[test]
fn the_messages_never_say_zero_for_what_is_not_known() -> TestResult {
    let texts = |tally: &RemoteTally| -> Vec<String> {
        incomplete_lines(tally, "2026-12-26T10:00:00Z", None)
            .iter()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .map(|event| text_at(&event, "/message"))
            .collect()
    };
    let unknown = RemoteTally {
        unread_unknown: true,
        ..RemoteTally::default()
    };
    assert!(texts(&RemoteTally::default()).is_empty());
    assert_eq!(texts(&unknown), ["flow lines not read: unknown"]);
    assert_eq!(
        texts(&RemoteTally { unread: SEVEN, ..unknown }),
        ["flow lines not read: unknown, 7 at least"]
    );
    assert_eq!(
        texts(&RemoteTally {
            unread: SEVEN,
            ..RemoteTally::default()
        }),
        ["flow lines not read: 7"]
    );
    Ok(())
}


#[test]
fn the_line_of_an_incomplete_hour_passes_the_check_of_the_store() -> TestResult {
    let tally = RemoteTally {
        out_over: SEVEN,
        ..RemoteTally::default()
    };
    let lines = incomplete_lines(&tally, "2026-12-26T10:00:00Z", Some("pc-1"));
    let line = lines.first().ok_or("no line")?;
    assert_eq!(
        serde_json::from_str::<Value>(line)?,
        serde_json::json!({
            "@timestamp": "2026-12-26T10:00:00Z",
            "ecs": {"version": core_audit::ecs::ECS_VERSION},
            "message": "flows to other public addresses not listed: 7, listed: 2000",
            "event": {
                "kind": "event", "category": ["network"], "type": ["info"], "dataset": "suricata.remote_capped", "action": "remote_out_capped",
            },
            "host": {"name": "pc-1", "hostname": "pc-1"},
        })
    );
    assert!(siem_ingest::parse::check_message(line.as_bytes(), LINE_LIMIT).is_ok());
    Ok(())
}


#[test]
fn every_count_is_added_and_each_unread_cause_is_known_or_unknown() -> TestResult {
    let one = RemoteTally {
        sent: 1,
        no_remote: TWO,
        unanswered: THREE,
        other_types: SEVEN,
        out_over: TEN,
        unconfirmed_over: SEVEN + TEN,
        in_over: HOUR,
        unread: START_HOUR,
        unread_unknown: false,
    };
    let known = RemoteTally {
        unread_unknown: true,
        ..RemoteTally::default()
    };
    let sum = add_tallies(add_tallies(one, one), known);
    let doubled = RemoteTally {
        sent: TWO,
        no_remote: TWO + TWO,
        unanswered: THREE + THREE,
        other_types: SEVEN + SEVEN,
        out_over: TEN + TEN,
        unconfirmed_over: SEVEN + TEN + SEVEN + TEN,
        in_over: HOUR + HOUR,
        unread: START_HOUR + START_HOUR,
        unread_unknown: true,
    };
    assert_eq!(sum, doubled);
    assert!(add_tallies(known, one).unread_unknown);
    let base = SuricataCounts::default();
    for counts in [
        SuricataCounts { truncated: 1, ..base },
        SuricataCounts {
            rotated_while_down: 1,
            ..base
        },
        SuricataCounts { open_refused: 1, ..base },
        SuricataCounts {
            successors_refused: 1,
            ..base
        },
        SuricataCounts {
            successors_missed: 1,
            ..base
        },
        SuricataCounts {
            rotated_unread_bytes: 1,
            ..base
        },
        SuricataCounts { missed_bytes: 1, ..base },
    ] {
        assert_eq!(unread_of(&counts), known, "{counts:?}");
    }
    assert_eq!(unread_of(&SuricataCounts { malformed: TWO, ..base }).unread, TWO);
    assert_eq!(
        unread_of(&SuricataCounts {
            missing: 1,
            rotations: 1,
            ..base
        }),
        RemoteTally::default()
    );
    assert!([
        RemoteTally {
            out_over: 1,
            ..RemoteTally::default()
        },
        RemoteTally {
            unconfirmed_over: 1,
            ..RemoteTally::default()
        },
        RemoteTally {
            in_over: 1,
            ..RemoteTally::default()
        },
        RemoteTally {
            unread: 1,
            ..RemoteTally::default()
        },
        known,
    ]
    .iter()
    .all(is_incomplete));
    assert!(!is_incomplete(&RemoteTally {
        out_over: 0,
        unconfirmed_over: 0,
        in_over: 0,
        unread: 0,
        ..one
    }));
    Ok(())
}


#[test]
fn a_book_keeps_its_hour_until_it_changes() -> TestResult {
    let mut book = RemoteBook::default();
    let first = captured_logs(|| turn_hour(&mut book, Some(1)))?;
    assert!(!first.contains("of the hour"));
    book.tally.no_remote = SEVEN;
    let again = captured_logs(|| turn_hour(&mut book, Some(1)))?;
    assert!(again.is_empty());
    assert_eq!(book.tally.no_remote, SEVEN);
    let closed = captured_logs(|| turn_hour(&mut book, None))?;
    assert!(closed.contains("no_remote=7") && !closed.contains("not complete"));
    assert_eq!((book.hour, book.tally), (None, RemoteTally::default()));
    Ok(())
}


/// The end of the agent tells the hour in progress; a round that still holds the book is not waited for longer than told.
#[test]
fn the_end_of_the_agent_tells_the_hour_in_progress() -> TestResult {
    let rig = rig()?;
    append(&rig.eve, &["not json".to_owned()])?;
    round(&rig, START_HOUR)?;
    let held = rig.env.book.lock();
    let logs = captured_logs(|| end_remote(&rig.env, SPOOL_BYTES, Duration::ZERO))?;
    drop(held);
    assert!(logs.contains("flow round still running"));
    assert!(events(&rig)?.is_empty());
    let quiet = captured_logs(|| end_remote(&rig.env, SPOOL_BYTES, OPEN_WAIT))?;
    assert!(quiet.contains("not complete"));
    assert_eq!(told(&rig)?, [unread("1")]);
    Ok(())
}


fn shared_settings(rig: &Rig, enabled: bool) -> SharedRemote {
    Arc::new(ArcSwap::from_pointee(remote_section(rig, enabled)))
}


fn remote_section(rig: &Rig, enabled: bool) -> RemoteSettings {
    RemoteSettings {
        enabled,
        eve_path: rig.eve.clone(),
        ..RemoteSettings::default()
    }
}


fn source() -> SharedSource {
    Arc::new(ArcSwap::from_pointee(SourceSettings::default()))
}


/// Off from the start: no thread, no cursor. Turned off during an hour: the hour is told, then nothing more runs.
#[tokio::test]
async fn a_source_that_is_off_reads_nothing_and_closes_its_hour() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, PUBLIC), "not json".to_owned()])?;
    let remote = shared_settings(&rig, false);
    run_remote(&remote, &source(), &rig.env, TWO, &|_| Box::pin(async {}), &|| 0, &|| HOUR).await?;
    assert!(!rig.env.file.cursor_file.exists() && events(&rig)?.is_empty());
    let (switched, polls, off) = (Arc::clone(&remote), AtomicU64::new(0), remote_section(&rig, false));
    remote.store(Arc::new(remote_section(&rig, true)));
    let pauses = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen = Arc::clone(&pauses);
    let pause = move |delay: Duration| -> PauseFuture {
        seen.lock().push(delay.as_secs());
        if polls.fetch_add(1, Ordering::SeqCst) == 0 {
            switched.store(Arc::new(off.clone()));
        }
        Box::pin(async {})
    };
    run_remote(&remote, &source(), &rig.env, THREE, &pause, &|| 0, &|| HOUR).await?;
    assert_eq!(of_dataset(&rig, "suricata.remote")?.len(), 1);
    assert_eq!(told(&rig)?, [unread("1")]);
    let book = rig.env.book.lock();
    assert!(book.hour.is_none() && book.held.is_none());
    assert_eq!(*pauses.lock(), [TEN, MINUTE, MINUTE]);
    Ok(())
}


const MINUTE: u64 = 60;


/// The hour of a round is that of the wall clock, not of a line.
#[tokio::test]
async fn the_hour_comes_from_the_clock_of_the_agent() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, PUBLIC)])?;
    let remote = shared_settings(&rig, true);
    for (wall, hour) in [(HOUR - 1, 0), (HOUR, 1), (HOUR + HOUR - 1, 1)] {
        run_remote(&remote, &source(), &rig.env, 1, &|_| Box::pin(async {}), &|| 0, &move || wall).await?;
        assert_eq!(rig.env.book.lock().hour, Some(hour));
    }
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


#[tokio::test]
async fn a_round_whose_thread_is_refused_is_tried_again_and_a_failing_write_ends_the_loop() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    append(&rig.eve, &[flow(LAN, PUBLIC)])?;
    let remote = shared_settings(&rig, true);
    Arc::get_mut(&mut rig.env).ok_or("shared")?.file.spawn = refuse_thread;
    run_remote(&remote, &source(), &rig.env, 1, &|_| Box::pin(async {}), &|| 0, &|| HOUR).await?;
    assert!(events(&rig)?.is_empty());
    Arc::get_mut(&mut rig.env).ok_or("shared")?.file.spawn = spawn_named;
    fs::create_dir(&rig.env.file.spool)?;
    let ended = run_remote(&remote, &source(), &rig.env, 1, &|_| Box::pin(async {}), &|| 0, &|| HOUR).await;
    assert!(ended.is_err());
    Ok(())
}


/// The refused thread leaves a warning, so its absence says that none was asked for.
#[test]
fn a_source_that_is_off_starts_no_thread() -> TestResult {
    let mut rig = rig()?;
    Arc::get_mut(&mut rig.env).ok_or("shared")?.file.spawn = refuse_thread;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let warned = |enabled: bool| -> Result<bool, Box<dyn std::error::Error>> {
        let (remote, wide) = (shared_settings(&rig, enabled), source());
        let mut ended = Ok(());
        let logs = captured_logs(|| {
            ended = runtime.block_on(run_remote(&remote, &wide, &rig.env, 1, &|_| Box::pin(async {}), &|| 0, &|| HOUR));
        })?;
        ended?;
        Ok(logs.contains("flow round not started"))
    };
    assert!(warned(true)?);
    assert!(!warned(false)?);
    Ok(())
}


#[test]
fn a_cursor_file_without_a_name_is_an_error() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    append(&rig.eve, &[flow(LAN, PUBLIC)])?;
    let env = Arc::get_mut(&mut rig.env).ok_or("shared")?;
    env.file.cursor_file = PathBuf::from("/");
    assert!(state_names(&env.file).is_err());
    assert!(round(&rig, START_HOUR).is_err());
    Ok(())
}


#[test]
fn a_round_reads_no_more_lines_than_its_budget() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &crowd(FLOWS).map(|address| flow(LAN, &address)).collect::<Vec<_>>())?;
    let few = SuricataSettings {
        max_events_per_round: SEVEN,
        ..settings_of(&rig)
    };
    remote_round(&rig.env, &few, SPOOL_BYTES, START_HOUR)?;
    assert_eq!(events(&rig)?.len(), usize::try_from(SEVEN)?);
    Ok(())
}


#[test]
fn a_file_whose_read_fails_is_told_and_the_place_is_kept() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &[flow(LAN, "8.0.0.1")])?;
    round(&rig, START_HOUR)?;
    {
        let mut book = rig.env.book.lock();
        let held = book.held.as_mut().ok_or("nothing held")?;
        held.follower.file = Arc::new(File::open(rig.dir.path())?);
    }
    let logs = captured_logs(|| assert!(round(&rig, START_HOUR).is_ok()))?;
    assert_eq!(logs.matches("flow file not read").count(), 1);
    assert!(rig.env.book.lock().tally.unread_unknown);
    Ok(())
}


/// The flow file full of lines, its lane at its share: the alert of the same moment is read by its own source.
#[tokio::test]
async fn the_alert_file_has_its_own_place_budget_and_lane() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    append(&rig.eve, &crowd(FLOWS).map(|address| flow(LAN, &address)).collect::<Vec<_>>())?;
    let file = &rig.env.file;
    hold_spool(&file.sending)?;
    fill_lane(&file.spool, &REMOTE_LANE, SPOOL_BYTES / REMOTE_SPOOL_DIVISOR)?;
    round(&rig, START_HOUR)?;
    let alerts = rig.dir.path().join("eve.json");
    let alert = flow(LAN, PUBLIC).replace("event_type\":\"flow", "event_type\":\"alert\",\"alert\":{\"action\":\"allowed\",\"gid\":1,\"signature_id\":1,\"rev\":1,\"signature\":\"ET\",\"category\":\"Misc\",\"severity\":2},\"x\":\"");
    append(&alerts, &[alert])?;
    let suricata: SharedSuricata = Arc::new(ArcSwap::from_pointee(SuricataSettings {
        enabled: true,
        eve_path: alerts,
        ..SuricataSettings::default()
    }));
    let env = SuricataEnv {
        cursor_file: rig.dir.path().join("cursor.suricata-cursor"),
        ..file.clone()
    };
    let spooled = run_suricata(&suricata, &source(), &env, 1, &|_| Box::pin(async {}), &|| 0).await?;
    assert_eq!(spooled, 1);
    assert!(append_lane(
        &file.lock,
        &file.spool,
        &file.sending,
        &SURICATA_LANE,
        SPOOL_BYTES,
        &["x".to_owned()]
    )?);
    Ok(())
}


#[test]
fn the_settings_are_off_by_default_and_checked_under_their_own_names() -> TestResult {
    let default = RemoteSettings::default();
    assert_eq!(
        default,
        RemoteSettings {
            enabled: false,
            eve_path: PathBuf::from("/var/log/suricata/eve-flow.json"),
            interval_seconds: TEN,
            max_events_per_round: DEFAULT_LINES,
        }
    );
    assert!(invalid_remote_settings(&default).is_empty());
    let lines = |max_events_per_round: u64| {
        invalid_remote_settings(&RemoteSettings {
            max_events_per_round,
            ..RemoteSettings::default()
        })
    };
    assert!(lines(MOST_LINES).is_empty() && lines(1).is_empty());
    assert_eq!(lines(MOST_LINES + 1), ["remote_addresses.max_events_per_round"]);
    let wrong = RemoteSettings {
        enabled: true,
        eve_path: PathBuf::from("eve-flow.json"),
        interval_seconds: TEN - 1,
        max_events_per_round: 0,
    };
    assert_eq!(
        invalid_remote_settings(&wrong),
        [
            "remote_addresses.eve_path",
            "remote_addresses.interval_seconds",
            "remote_addresses.max_events_per_round"
        ]
    );
    Ok(())
}


#[test]
fn a_reload_turns_the_source_on_and_a_wrong_or_unknown_key_is_refused() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let text = fs::read_to_string(&config)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.jsonl"))?);
    let context = reload_context(&config, "agent-linux", "t1", "test");
    let (mut engine, ..) = open_settings_engine(config.clone(), shared_log_audit(&log), context)?;
    let shared = add_remote_subscriber(&mut engine);
    assert!(!shared.load().enabled);
    fs::write(&config, format!("{text}remote_addresses: {{enabled: true, interval_seconds: 20}}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!((shared.load().enabled, shared.load().interval_seconds), (true, TWO * TEN));
    let state = fs::read_to_string(dir.path().join("audit.jsonl"))?;
    assert!(state.contains("remote_addresses_enabled") && state.contains("remote_addresses_interval_seconds"));
    for wrong in ["{enabled: false, max_events_per_round: 0}", "{enabled: false, path: /x}"] {
        fs::write(&config, format!("{text}remote_addresses: {wrong}\n"))?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
        assert!(shared.load().enabled);
    }
    Ok(())
}


/// The production run: the source reads, the end tells; without the section nothing of it exists.
#[tokio::test]
async fn the_running_agent_reads_the_flow_file_and_tells_at_its_end() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let eve = dir.path().join("eve-flow.json");
    append(&eve, &[flow(LAN, PUBLIC), "not json".to_owned()])?;
    let text = fs::read_to_string(&config)?;
    let section = format!("remote_addresses: {{enabled: true, eve_path: {}}}\n", eve.display());
    for (added, expected) in [("", (0, 0)), (section.as_str(), (1, 1))] {
        fs::write(&config, format!("{text}{added}"))?;
        let injected = production_injected(unused_root());
        run_linux_with(&config, 1, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
        let spool = waiting_text(&dir.path().join("spool"))?;
        let count = |needle: &str| spool.lines().filter(|line| line.contains(needle)).count();
        assert_eq!((count("\"suricata.remote\""), count("remote_lines_unread")), expected);
        assert_eq!(dir.path().join("cursor.remote-cursor").exists(), !added.is_empty());
    }
    Ok(())
}


/// Gives the loopback of a private network namespace a public address, then runs the agent as `main` does.
async fn own_addresses_child_arm() -> TestResult {
    let _log = scoped_logging();
    for words in [vec!["link", "set", "lo", "up"], vec!["addr", "add", "192.0.2.10/32", "dev", "lo"]] {
        assert!(Command::new("/usr/sbin/ip").args(&words).status()?.success(), "{words:?}");
    }
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let eve = dir.path().join("eve-flow.json");
    append(&eve, &[flow(PUBLIC, OWN_PUBLIC)])?;
    let text = fs::read_to_string(&config)?;
    fs::write(
        &config,
        format!("{text}remote_addresses: {{enabled: true, eve_path: {}}}\n", eve.display()),
    )?;
    let injected = production_injected(unused_root());
    run_linux_with(&config, 1, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
    let spool = waiting_text(&dir.path().join("spool"))?;
    let line = spool.lines().find(|line| line.contains("\"suricata.remote\"")).ok_or("no remote event")?;
    assert_eq!(text_at(&serde_json::from_str(line)?, "/network/direction"), "ingress");
    Ok(())
}


#[tokio::test]
async fn the_running_agent_knows_the_addresses_of_its_own_interfaces() -> TestResult {
    if std::env::var_os(NET_CHILD_ENV).is_some() {
        own_addresses_child_arm().await
    } else {
        let output = Command::new("/usr/bin/timeout")
            .args(["--signal=KILL", NET_HANG_GUARD_SECONDS, "/usr/bin/unshare", "--net"])
            .arg(std::env::current_exe()?)
            .args([NET_CHILD_TEST, "--exact", "--test-threads=1"])
            .env(NET_CHILD_ENV, "1")
            .output()?;
        let (stdout, stderr) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success(), "{stdout} {stderr}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        Ok(())
    }
}
