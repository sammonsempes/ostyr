use crate::support::{captured_logs, captured_logs_at};
use crate::types::TestResult;
use agent_linux::capabilities::read_bounded;
use agent_linux::hostmetrics::{
    link_state, list_names, net_dev_bytes, parse_number, path_exists, read_identity, read_interfaces, stat_mounts, valid_interface_name,
    MAX_INTERFACES, MAX_NET_ENTRIES, MAX_PROC_BYTES,
};
use agent_linux::model::{DiskPlace, InterfaceSurvey, LinkState};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Error, ErrorKind};
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path};
use tempfile::{tempdir, TempDir};


const ETH0_RX: u64 = 1_000;


const ETH0_TX: u64 = 2_000;


const ETH1_RX: u64 = 5;


const ETH1_TX: u64 = 7;


const LO_BYTES: u64 = 40_000;


const OVER_CAP_DEVICES: usize = 65;


const VETH_COUNT: usize = 200;


const REFUSED_NAMES: u64 = 10;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const BIG_COUNTER: u64 = 123_456_789;


const SMALL_COUNTER: u64 = 55;


const DOWN_STATES: u64 = 2;


const ENTRIES: u64 = 5;


const ENTRY_LIMIT: usize = 3;


const FAILED_PROBES: u64 = 2;


const FILE_ENTRIES: usize = 5;


const OVERSIZE_PADDING: usize = 2 * 1_048_576;


fn root_of(nics: &[(&str, Option<&str>, bool)], dev: &str) -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir_all(dir.path().join("proc/net"))?;
    fs::create_dir_all(dir.path().join("targets"))?;
    nics.iter()
        .try_for_each(|(name, state, device)| add_nic(dir.path(), name, *state, *device))?;
    fs::write(dir.path().join("proc/net/dev"), dev)?;
    Ok(dir)
}


fn add_nic(root: &Path, name: &str, state: Option<&str>, device: bool) -> TestResult {
    let nic = root.join("sys/class/net").join(name);
    fs::create_dir_all(&nic)?;
    if let Some(text) = state {
        fs::write(nic.join("operstate"), format!("{text}\n"))?;
    }
    if device {
        std::os::unix::fs::symlink(root.join("targets"), nic.join("device"))?;
    }
    Ok(())
}


fn dev_line(name: &str, receive: u64, transmit: u64) -> String {
    format!("{name:>6}:{receive} 1 0 0 0 0 0 0 {transmit} 1 0 0 0 0 0 0\n")
}


const DEV_HEADER: &str = "Inter-|   Receive\n face |bytes    packets\n";


fn dev_text(lines: &[(&str, u64, u64)]) -> String {
    let body: String = lines
        .iter()
        .map(|(name, receive, transmit)| dev_line(name, *receive, *transmit))
        .collect();
    format!("{DEV_HEADER}{body}")
}


fn survey(root: &TempDir) -> InterfaceSurvey {
    read_interfaces(root.path(), read_bounded, path_exists, list_names)
}


fn standard() -> Result<TempDir, Box<dyn std::error::Error>> {
    root_of(
        &[
            ("eth0", Some("up"), true),
            ("eth1", Some("down"), true),
            ("lo", Some("unknown"), false),
            ("docker0", Some("up"), false),
            ("br0", Some("up"), false),
        ],
        &dev_text(&[
            ("lo", LO_BYTES, LO_BYTES),
            ("eth0", ETH0_RX, ETH0_TX),
            ("eth1", ETH1_RX, ETH1_TX),
            ("docker0", LO_BYTES, LO_BYTES),
            ("br0", LO_BYTES, LO_BYTES),
        ]),
    )
}


#[test]
fn only_physical_interfaces_are_counted() -> TestResult {
    let found = survey(&standard()?);
    assert_eq!(found.up, Some(1));
    assert_eq!(found.down, Some(1));
    assert_eq!(found.receive_bytes, Some(ETH0_RX + ETH1_RX));
    assert_eq!(found.transmit_bytes, Some(ETH0_TX + ETH1_TX));
    assert_eq!((found.refused, found.unread, found.over_cap), (0, 0, false));
    Ok(())
}


#[test]
fn receive_and_transmit_are_not_swapped() -> TestResult {
    let root = root_of(&[("eth0", Some("up"), true)], &dev_text(&[("eth0", ETH0_RX, ETH0_TX)]))?;
    let found = survey(&root);
    assert_eq!(found.receive_bytes, Some(ETH0_RX));
    assert_eq!(found.transmit_bytes, Some(ETH0_TX));
    Ok(())
}


fn many(count: usize, root_extra: &[(&str, Option<&str>, bool)]) -> Result<TempDir, Box<dyn std::error::Error>> {
    let names: Vec<String> = (0..count).map(|index| format!("ens{index}")).collect();
    let mut nics: Vec<(&str, Option<&str>, bool)> = names.iter().map(|name| (name.as_str(), Some("up"), true)).collect();
    nics.extend_from_slice(root_extra);
    let lines: Vec<(&str, u64, u64)> = names.iter().map(|name| (name.as_str(), 1, 1)).collect();
    root_of(&nics, &dev_text(&lines))
}


#[test]
fn sixty_five_physical_interfaces_make_every_key_absent() -> TestResult {
    let found = survey(&many(OVER_CAP_DEVICES, &[])?);
    assert!(found.over_cap);
    assert_eq!(
        (found.up, found.down, found.receive_bytes, found.transmit_bytes),
        (None, None, None, None)
    );
    Ok(())
}


#[test]
fn sixty_four_physical_interfaces_are_counted() -> TestResult {
    let found = survey(&many(MAX_INTERFACES, &[])?);
    assert!(!found.over_cap);
    assert_eq!(found.up, Some(MAX_INTERFACES as u64));
    assert_eq!(found.receive_bytes, Some(MAX_INTERFACES as u64));
    Ok(())
}


#[test]
fn two_hundred_virtual_entries_do_not_hide_the_physical_one() -> TestResult {
    let veths: Vec<String> = (0..VETH_COUNT).map(|index| format!("veth{index}")).collect();
    let mut nics: Vec<(&str, Option<&str>, bool)> = veths.iter().map(|name| (name.as_str(), Some("up"), false)).collect();
    nics.push(("eth0", Some("up"), true));
    let found = survey(&root_of(&nics, &dev_text(&[("eth0", ETH0_RX, ETH0_TX)]))?);
    assert_eq!(found.up, Some(1));
    assert_eq!(found.receive_bytes, Some(ETH0_RX));
    Ok(())
}


fn names_of(count: usize) -> Vec<OsString> {
    (0..count).map(|index| OsString::from(format!("v{index}"))).collect()
}


fn list_at_cap(_: &Path, limit: usize) -> std::io::Result<Vec<OsString>> {
    let mut names = names_of(MAX_NET_ENTRIES - 1);
    names.push(OsString::from("eth0"));
    Ok(names.into_iter().take(limit).collect())
}


fn list_over_cap(_: &Path, limit: usize) -> std::io::Result<Vec<OsString>> {
    let mut names = names_of(MAX_NET_ENTRIES);
    names.push(OsString::from("eth0"));
    Ok(names.into_iter().take(limit).collect())
}


fn exists_only_eth0(path: &Path) -> std::io::Result<bool> {
    Ok(path.parent().and_then(Path::file_name) == Some("eth0".as_ref()))
}


#[test]
fn the_entry_cap_is_inclusive_and_over_it_hides_every_key() -> TestResult {
    let root = root_of(&[("eth0", Some("up"), true)], &dev_text(&[("eth0", ETH0_RX, ETH0_TX)]))?;
    let at_cap = read_interfaces(root.path(), read_bounded, exists_only_eth0, list_at_cap);
    assert!(!at_cap.over_cap);
    assert_eq!(at_cap.up, Some(1));
    let over = read_interfaces(root.path(), read_bounded, exists_only_eth0, list_over_cap);
    assert!(over.over_cap);
    assert_eq!((over.up, over.down, over.receive_bytes, over.transmit_bytes), (None, None, None, None));
    Ok(())
}


fn list_hostile(_: &Path, _: usize) -> std::io::Result<Vec<OsString>> {
    Ok(vec![
        OsString::from("../../etc"),
        OsString::from("eth0 "),
        OsString::from("ETH0\n"),
        OsString::from("abcdefghijklmnop"),
        OsString::from("a\0b"),
        OsString::from("-x"),
        OsString::from("a/b"),
        OsString::from("a:b"),
        OsString::from(""),
        OsString::from_vec(NOT_UTF8.to_vec()),
        OsString::from("eth0"),
        OsString::from("a.b_c@d-0123456"),
    ])
}


fn exists_strict(path: &Path) -> std::io::Result<bool> {
    let hostile = path.components().any(|part| match part {
        Component::ParentDir => true,
        Component::Normal(text) => text.to_str().is_none_or(|name| name.contains([' ', '\n', '\0', ':', '/'])),
        _ => false,
    });
    if hostile {
        Err(Error::new(ErrorKind::InvalidInput, "a hostile name reached a path"))
    } else {
        Ok(true)
    }
}


#[test]
fn hostile_names_are_refused_before_any_path_is_built() -> TestResult {
    let root = root_of(&[("eth0", Some("up"), true)], &dev_text(&[("eth0", ETH0_RX, ETH0_TX)]))?;
    let found = read_interfaces(root.path(), read_bounded, exists_strict, list_hostile);
    assert_eq!(found.refused, REFUSED_NAMES);
    assert_eq!(found.unread, 1);
    assert_eq!(found.up, Some(1));
    assert_eq!(found.receive_bytes, Some(ETH0_RX));
    Ok(())
}


#[test]
fn the_name_grammar_is_pinned() -> TestResult {
    let accepted = ["eth0", "ens3", "wlp2s0", "a", "bond0.100", "x_y-z@1", "abcdefghijklmno"];
    let refused = ["", "-eth", ".eth", "_eth", "abcdefghijklmnop", "eth 0", "eth\n", "a:b", "a/b", "..", "é"];
    assert!(accepted.iter().all(|name| valid_interface_name(&OsString::from(*name)).is_some()));
    assert!(refused.iter().all(|name| valid_interface_name(&OsString::from(*name)).is_none()));
    Ok(())
}


#[test]
fn a_malformed_missing_or_short_line_adds_nothing_and_is_counted() -> TestResult {
    let nics = [
        ("eth0", Some("up"), true),
        ("eth1", Some("up"), true),
        ("eth2", Some("up"), true),
        ("eth3", Some("up"), true),
    ];
    let dev = format!(
        "{DEV_HEADER}{}  eth1: abc 1 0 0 0 0 0 0 9 1\n  eth2:1 2 3\n{}",
        dev_line("eth0", ETH0_RX, ETH0_TX),
        dev_line("eth9", LO_BYTES, LO_BYTES)
    );
    let found = survey(&root_of(&nics, &dev)?);
    assert_eq!(found.up, Some(nics.len() as u64));
    assert_eq!(found.unread, nics.len() as u64 - 1);
    assert_eq!(found.receive_bytes, Some(ETH0_RX));
    assert_eq!(found.transmit_bytes, Some(ETH0_TX));
    Ok(())
}


#[test]
fn a_transmit_field_that_does_not_parse_leaves_the_interface_unread() -> TestResult {
    let dev = "  eth0:1 1 0 0 0 0 0 0 x 1 0 0 0 0 0 0\n";
    let found = survey(&root_of(&[("eth0", Some("up"), true)], dev)?);
    assert_eq!((found.unread, found.receive_bytes, found.transmit_bytes), (1, Some(0), Some(0)));
    Ok(())
}


#[test]
fn a_counter_touching_the_colon_is_read() -> TestResult {
    assert_eq!(
        net_dev_bytes(&format!("eth0:{BIG_COUNTER} 1 0 0 0 0 0 0 {SMALL_COUNTER} 1\n"), "eth0"),
        Some((BIG_COUNTER, SMALL_COUNTER))
    );
    assert_eq!(net_dev_bytes("  eth0:1 1 0 0 0 0 0 0 2\n", "eth"), None);
    Ok(())
}


#[test]
fn a_sum_that_overflows_makes_that_key_absent() -> TestResult {
    let nics = [("eth0", Some("up"), true), ("eth1", Some("up"), true)];
    let dev = dev_text(&[("eth0", u64::MAX, ETH0_TX), ("eth1", 1, ETH1_TX)]);
    let found = survey(&root_of(&nics, &dev)?);
    assert_eq!(found.receive_bytes, None);
    assert_eq!(found.transmit_bytes, Some(ETH0_TX + ETH1_TX));
    let reverse = dev_text(&[("eth0", ETH0_RX, u64::MAX), ("eth1", ETH1_RX, 1)]);
    let again = survey(&root_of(&nics, &reverse)?);
    assert_eq!(again.receive_bytes, Some(ETH0_RX + ETH1_RX));
    assert_eq!(again.transmit_bytes, None);
    Ok(())
}


#[test]
fn an_oversized_proc_net_dev_hides_every_key() -> TestResult {
    let root = standard()?;
    let big = format!("{}{}", dev_text(&[("eth0", ETH0_RX, ETH0_TX)]), "x".repeat(OVERSIZE_PADDING));
    assert!(big.len() as u64 > MAX_PROC_BYTES);
    fs::write(root.path().join("proc/net/dev"), big)?;
    let found = survey(&root);
    assert_eq!(
        (found.up, found.down, found.receive_bytes, found.transmit_bytes),
        (None, None, None, None)
    );
    fs::remove_file(root.path().join("proc/net/dev"))?;
    assert_eq!(survey(&root).up, None);
    Ok(())
}


#[test]
fn operstate_decides_the_gauges() -> TestResult {
    let nics = [
        ("a", Some("up"), true),
        ("b", Some("down"), true),
        ("c", Some("lowerlayerdown"), true),
        ("d", Some("unknown"), true),
        ("e", Some("dormant"), true),
        ("f", None, true),
        ("g", Some("testing"), true),
    ];
    let dev = dev_text(&nics.map(|(name, _, _)| (name, ETH1_RX, ETH1_TX)));
    let found = survey(&root_of(&nics, &dev)?);
    assert_eq!((found.up, found.down), (Some(1), Some(DOWN_STATES)));
    assert_eq!(found.receive_bytes, Some(ETH1_RX * nics.len() as u64));
    assert_eq!(link_state(" up\n"), LinkState::Up);
    assert_eq!(link_state("lowerlayerdown"), LinkState::Down);
    Ok(())
}


fn list_failing(_: &Path, _: usize) -> std::io::Result<Vec<OsString>> {
    Err(Error::new(ErrorKind::PermissionDenied, "no"))
}


fn exists_failing(_: &Path) -> std::io::Result<bool> {
    Err(Error::new(ErrorKind::PermissionDenied, "no"))
}


#[test]
fn a_failing_list_or_probe_gives_no_key_and_never_panics() -> TestResult {
    let root = standard()?;
    let listed = read_interfaces(root.path(), read_bounded, path_exists, list_failing);
    assert_eq!(listed, InterfaceSurvey::default());
    let probed = read_interfaces(root.path(), read_bounded, exists_failing, list_names);
    assert_eq!(probed.unread, ENTRIES);
    assert_eq!(probed.up, None);
    Ok(())
}


#[test]
fn the_real_calls_behave() -> TestResult {
    let dir = tempdir()?;
    (0..FILE_ENTRIES).try_for_each(|index| fs::write(dir.path().join(format!("f{index}")), "x"))?;
    assert_eq!(list_names(dir.path(), ENTRY_LIMIT)?.len(), ENTRY_LIMIT);
    assert_eq!(list_names(dir.path(), MAX_NET_ENTRIES)?.len(), FILE_ENTRIES);
    assert!(list_names(&dir.path().join("f0"), ENTRY_LIMIT).is_err());
    assert!(path_exists(&dir.path().join("f0"))?);
    assert!(!path_exists(&dir.path().join("absent"))?);
    std::os::unix::fs::symlink(dir.path().join("absent"), dir.path().join("dangling"))?;
    assert!(path_exists(&dir.path().join("dangling"))?);
    assert!(!path_exists(&dir.path().join("f0/below"))?);
    std::os::unix::fs::symlink("loop", dir.path().join("loop"))?;
    assert!(path_exists(&dir.path().join("loop/below")).is_err());
    Ok(())
}


#[test]
fn caps_refusals_and_failures_are_logged_as_counts_never_names() -> TestResult {
    let root = standard()?;
    let listing = captured_logs(|| {
        read_interfaces(root.path(), read_bounded, path_exists, list_failing);
    })?;
    assert!(listing.contains("network interface directory unreadable"), "{listing}");
    let capped = captured_logs(|| {
        read_interfaces(root.path(), read_bounded, exists_only_eth0, list_over_cap);
    })?;
    assert!(capped.contains("network interface cap exceeded"), "{capped}");
    let hostile = captured_logs(|| {
        read_interfaces(root.path(), read_bounded, exists_strict, list_hostile);
    })?;
    assert!(hostile.contains("network interfaces refused or unread"), "{hostile}");
    assert!(!hostile.contains("etc"), "{hostile}");
    Ok(())
}


fn stat_failing(_: &Path, _: Option<&DiskPlace>) -> io::Result<rustix::fs::StatVfs> {
    Err(rustix::io::Errno::NOENT.into())
}


#[test]
fn the_other_host_metric_refusals_are_logged() -> TestResult {
    let parsed = captured_logs_at(tracing::Level::DEBUG, || {
        parse_number::<u64>("x");
    })?;
    assert!(parsed.contains("host metric field refused"), "{parsed}");
    let mounts = captured_logs(|| {
        stat_mounts(&[Path::new("/").to_path_buf()], &HashMap::new(), stat_failing);
    })?;
    assert!(mounts.contains("mount statistics unavailable"), "{mounts}");
    let dir = tempdir()?;
    fs::create_dir_all(dir.path().join("proc/sys/kernel"))?;
    fs::write(dir.path().join("proc/sys/kernel/hostname"), "-bad\n")?;
    let identity = captured_logs(|| {
        read_identity(dir.path(), read_bounded);
    })?;
    assert!(identity.contains("host identity fields refused"), "{identity}");
    Ok(())
}


fn list_one_bad(_: &Path, _: usize) -> std::io::Result<Vec<OsString>> {
    Ok(vec![OsString::from("eth0"), OsString::from("bad name")])
}


#[test]
fn the_refused_or_unread_line_needs_a_count_of_either_kind() -> TestResult {
    let root = standard()?;
    let clean = captured_logs(|| {
        read_interfaces(root.path(), read_bounded, path_exists, list_names);
    })?;
    assert!(!clean.contains("refused or unread"), "{clean}");
    let refused_only = captured_logs(|| {
        read_interfaces(root.path(), read_bounded, path_exists, list_one_bad);
    })?;
    assert!(refused_only.contains("refused or unread"), "{refused_only}");
    let unread_only = captured_logs(|| {
        read_interfaces(root.path(), read_bounded, exists_failing, list_names);
    })?;
    assert!(unread_only.contains("refused or unread"), "{unread_only}");
    Ok(())
}


#[test]
fn a_regular_file_beside_an_interface_is_not_an_unread_interface() -> TestResult {
    let root = root_of(&[("eth0", Some("up"), true)], &dev_text(&[("eth0", ETH0_RX, ETH0_TX)]))?;
    fs::write(root.path().join("sys/class/net/bonding_masters"), "bond0\n")?;
    let mut found = InterfaceSurvey::default();
    let logged = captured_logs(|| found = survey(&root))?;
    assert_eq!((found.refused, found.unread, found.over_cap), (0, 0, false));
    assert_eq!((found.up, found.down), (Some(1), Some(0)));
    assert_eq!((found.receive_bytes, found.transmit_bytes), (Some(ETH0_RX), Some(ETH0_TX)));
    assert!(!logged.contains("WARN"), "{logged}");
    Ok(())
}


fn list_three(_: &Path, _: usize) -> std::io::Result<Vec<OsString>> {
    Ok(vec![OsString::from("eth0"), OsString::from("eth1"), OsString::from("eth2")])
}


fn exists_denied_then_timed_out(path: &Path) -> std::io::Result<bool> {
    match path.parent().and_then(Path::file_name).and_then(|name| name.to_str()) {
        Some("eth0") => Ok(true),
        Some("eth1") => Err(Error::new(ErrorKind::PermissionDenied, "no")),
        _ => Err(Error::new(ErrorKind::TimedOut, "late")),
    }
}


#[test]
fn a_failed_probe_is_unread_and_the_warning_names_the_first_kind_only() -> TestResult {
    let root = standard()?;
    let mut found = InterfaceSurvey::default();
    let logged = captured_logs(|| found = read_interfaces(root.path(), read_bounded, exists_denied_then_timed_out, list_three))?;
    assert_eq!((found.refused, found.unread, found.up), (0, FAILED_PROBES, Some(1)));
    assert!(logged.contains("unread=2 probe_error=PermissionDenied"), "{logged}");
    assert!(!logged.contains("TimedOut") && !logged.contains("eth"), "{logged}");
    let refused_only = captured_logs(|| {
        read_interfaces(root.path(), read_bounded, path_exists, list_one_bad);
    })?;
    assert!(
        refused_only.contains("refused=1 unread=0") && !refused_only.contains("probe_error"),
        "{refused_only}"
    );
    Ok(())
}
