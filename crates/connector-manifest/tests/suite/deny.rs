use crate::common::types::TestResult;
use connector_manifest::deny::{cidr_contains, classify, embedded, parse_cidr, pick_v4, prefix_digits, to_wide, Cidr, Verdict};
use connector_manifest::error::ConnectorError;
use connector_manifest::netfile::{
    inet6_network, network_byte, own_subnets, parse_inet6, parse_networks, parse_routes, read_private_networks, read_proc, route_network,
    MAX_NETWORK_BYTES, MAX_NETWORK_LINES,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;


const LOCAL_USE_POSITIONS: [usize; 4] = [6, 7, 9, 10];


const MISSING_POSITIONS: [usize; 4] = [6, 7, 9, 99];


const LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);


const NEARLY_LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 1, 0);


const MAPPED_TEN_PREFIX: u8 = 104;


const IPV4_BITS_TEST: u32 = 32;


const TWO_LINES: usize = 2;


const REFUSED_FILES: usize = 14;


const WORLD_WRITABLE: u32 = 0o666;


const LONG_NAME: usize = 300;


const THREE_NETWORKS: usize = 3;


fn address(text: &str) -> Result<IpAddr, std::net::AddrParseError> {
    IpAddr::from_str(text)
}


fn cidr(text: &str) -> Result<Cidr, Box<dyn std::error::Error>> {
    parse_cidr(text).ok_or_else(|| format!("not a cidr: {text}").into())
}


fn verdict(text: &str, lifted: &[Cidr], own: &[Cidr]) -> Result<Verdict, Box<dyn std::error::Error>> {
    Ok(classify(address(text)?, lifted, own))
}


#[test]
fn every_hard_address_is_refused_even_when_listed_in_the_operator_file() -> TestResult {
    let everything = [cidr("0.0.0.0/0")?, cidr("::/0")?];
    [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.169.254",
        "169.254.0.1",
        "192.0.0.1",
        "100.100.100.200",
        "198.18.0.1",
        "198.19.255.255",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "192.88.99.1",
        "::",
        "::1",
        "::2",
        "::8.8.8.8",
        "fe80::1",
        "febf::1",
        "fc00::1",
        "fd12::1",
        "ff02::1",
        "fec0::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:0.0.0.0",
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "2002:7f00:1::",
        "2002:a9fe:a9fe::1",
    ]
    .iter()
    .try_for_each(|text| -> TestResult {
        assert_eq!(verdict(text, &[], &[])?, Verdict::Hard, "{text}");
        assert_eq!(verdict(text, &everything, &[])?, Verdict::Hard, "{text} listed");
        Ok(())
    })
}


#[test]
fn private_ranges_are_refused_until_the_operator_lifts_them() -> TestResult {
    let lifted = [cidr("10.1.0.0/16")?, cidr("192.168.0.0/24")?];
    assert_eq!(verdict("10.0.0.5", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("172.16.0.1", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("172.31.255.255", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("192.168.1.1", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("100.64.0.1", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("100.127.255.255", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("::ffff:10.0.0.5", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("10.1.2.3", &lifted, &[])?, Verdict::Allowed);
    assert_eq!(verdict("192.168.0.9", &lifted, &[])?, Verdict::Allowed);
    assert_eq!(verdict("10.2.0.1", &lifted, &[])?, Verdict::Private, "outside the listed network");
    assert_eq!(verdict("192.168.1.9", &lifted, &[])?, Verdict::Private);
    assert_eq!(verdict("169.254.169.254", &lifted, &[])?, Verdict::Hard);
    assert_eq!(verdict("127.0.0.1", &lifted, &[])?, Verdict::Hard);
    Ok(())
}


#[test]
fn public_addresses_and_the_edges_of_every_range_are_allowed() -> TestResult {
    [
        "8.8.8.8",
        "1.1.1.1",
        "172.15.255.255",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "192.0.1.1",
        "223.255.255.255",
        "126.255.255.255",
        "128.0.0.1",
        "169.253.1.1",
        "169.255.0.1",
        "2606:4700::1111",
        "2001:db8::1",
        "64:ff9b::808:808",
        "2002:808:808::1",
        "::ffff:8.8.8.8",
    ]
    .iter()
    .try_for_each(|text| -> TestResult {
        assert_eq!(verdict(text, &[], &[])?, Verdict::Allowed, "{text}");
        Ok(())
    })
}


#[test]
fn an_address_that_embeds_a_private_one_is_judged_by_the_private_list() -> TestResult {
    let lifted = [cidr("10.0.0.0/8")?];
    assert_eq!(verdict("64:ff9b::a00:5", &[], &[])?, Verdict::Private);
    assert_eq!(verdict("64:ff9b::a00:5", &lifted, &[])?, Verdict::Allowed);
    assert_eq!(verdict("2002:a00:5::1", &[], &[])?, Verdict::Private);
    assert_eq!(
        verdict("64:ff9b:1:a00:0:500::", &[], &[])?,
        Verdict::Private,
        "the local-use prefix carries 10.0.0.5 around its reserved octet"
    );
    let teredo_client = address("2001:0:4136:e378:8000:63bf:f5ff:fffa")?;
    assert_eq!(
        classify(teredo_client, &[], &[]),
        Verdict::Private,
        "the client address is stored inverted: 10.0.0.5"
    );
    let teredo_server = address("2001:0:7f00:1:8000:63bf:8a8a:8a8a")?;
    assert_eq!(classify(teredo_server, &[], &[]), Verdict::Hard, "the server address inside is 127.0.0.1");
    Ok(())
}


#[test]
fn the_local_use_nat64_prefix_reads_its_address_around_the_reserved_octet() -> TestResult {
    let loopback = address("64:ff9b:1:7f00:0:100::")?;
    assert_eq!(classify(loopback, &[], &[]), Verdict::Hard);
    let octets = Ipv6Addr::from_str("64:ff9b:1:7f00:0:100::")?.octets();
    assert_eq!(pick_v4(&octets, LOCAL_USE_POSITIONS), Some(LOOPBACK));
    assert_eq!(pick_v4(&octets, MISSING_POSITIONS), None);
    assert_eq!(embedded(Ipv6Addr::from_str("64:ff9b:1:7f00:1::")?), vec![NEARLY_LOOPBACK]);
    assert!(embedded(Ipv6Addr::from_str("2606:4700::1")?).is_empty());
    Ok(())
}


#[test]
fn the_runners_own_subnets_are_hard_even_when_the_operator_lifts_the_range() -> TestResult {
    let own = [cidr("172.17.0.0/16")?, cidr("2606:4700::/32")?];
    let lifted = [cidr("172.16.0.0/12")?];
    assert_eq!(verdict("172.17.0.1", &lifted, &own)?, Verdict::Hard);
    assert_eq!(verdict("172.18.0.1", &lifted, &own)?, Verdict::Allowed);
    assert_eq!(verdict("2606:4700::1111", &[], &own)?, Verdict::Hard);
    assert_eq!(verdict("8.8.8.8", &[], &own)?, Verdict::Allowed);
    Ok(())
}


#[test]
fn a_cidr_is_canonical_or_refused() -> TestResult {
    assert_eq!(
        cidr("10.0.0.0/8")?,
        Cidr {
            base: to_wide(address("10.0.0.0")?),
            prefix: MAPPED_TEN_PREFIX
        }
    );
    assert!(cidr_contains(cidr("10.0.0.0/8")?, address("10.255.0.1")?));
    assert!(!cidr_contains(cidr("10.0.0.0/8")?, address("11.0.0.1")?));
    assert!(cidr_contains(cidr("0.0.0.0/0")?, address("8.8.8.8")?));
    assert!(cidr_contains(cidr("::/0")?, address("2606:4700::1")?));
    assert!(cidr_contains(cidr("fd00::/8")?, address("fdff::1")?));
    assert!(cidr_contains(cidr("192.168.5.7/32")?, address("192.168.5.7")?));
    assert!(!cidr_contains(cidr("192.168.5.7/32")?, address("192.168.5.8")?));
    [
        "10.0.0.1/8",
        "10.0.0.0/33",
        "10.0.0.0/",
        "10.0.0.0",
        "/8",
        "10.0.0.0/08",
        "10.0.0.0/-1",
        "10.0.0.0/1000",
        "010.0.0.0/8",
        "::1/129",
        "fd00::1/8",
        "FD00::/8",
        "fd00:0::/8",
        "10.0.0.0/8 ",
        "a.b.c.d/8",
    ]
    .iter()
    .for_each(|text| assert_eq!(parse_cidr(text), None, "{text:?}"));
    assert_eq!(prefix_digits("0"), Some(0));
    assert_eq!(prefix_digits("32"), Some(u8::try_from(IPV4_BITS_TEST)?));
    assert_eq!(prefix_digits("256"), None);
    Ok(())
}


#[test]
fn the_operator_file_is_an_ascii_allowlist_with_a_line_and_byte_cap() -> TestResult {
    assert!(parse_networks(b"")?.is_empty());
    assert!(parse_networks(b"\n")?.is_empty());
    assert_eq!(parse_networks(b"10.0.0.0/8\n192.168.0.0/16\n")?.len(), TWO_LINES);
    assert_eq!(parse_networks(b"10.0.0.0/8")?.len(), 1, "the final newline is optional");
    let refused: [&[u8]; REFUSED_FILES] = [
        b"# a comment\n",
        b"10.0.0.0/8\t\n",
        b"10.0.0.0/8\r\n",
        b"10.0.0.0/8\0\n",
        "10.0.0.0/8\u{e9}\n".as_bytes(),
        b"10.0.0.0/8\n\n",
        b"\n\n",
        b"10.0.0.1/8\n",
        b"10.0.0.0/8 \n",
        b"10.0.0.0/8 # x\n",
        b"FD00::/8\n",
        b"10.0.0.0/8\n#\n",
        b"10.0.0.0/8\n\n10.0.0.0/8\n",
        b"fd00::/8;\n",
    ];
    refused.iter().for_each(|bytes| assert!(parse_networks(bytes).is_err(), "{bytes:?}"));
    let by_bytes = [
        b"#\n".as_slice(),
        b"10.0.0.0/8\t\n".as_slice(),
        b"10.0.0.0/8\r\n".as_slice(),
        b"10.0.0.0/8\0\n".as_slice(),
        "10.0.0.0/8\u{e9}\n".as_bytes(),
        b"FD00::/8\n".as_slice(),
    ];
    by_bytes.iter().for_each(|bytes| {
        assert!(
            matches!(parse_networks(bytes), Err(ConnectorError::PrivateNetworksInvalid { reason: "bytes" })),
            "{bytes:?} is refused by the byte allowlist before any parse"
        )
    });
    let lines = |count: usize| "10.0.0.0/8\n".repeat(count);
    assert_eq!(parse_networks(lines(MAX_NETWORK_LINES).as_bytes())?.len(), MAX_NETWORK_LINES);
    assert!(parse_networks(lines(MAX_NETWORK_LINES + 1).as_bytes()).is_err());
    let long = "1".repeat(usize::try_from(MAX_NETWORK_BYTES)? + 1);
    assert!(parse_networks(long.as_bytes()).is_err());
    assert!(network_byte(b'a') && !network_byte(b'g') && !network_byte(b'A') && network_byte(b'\n') && !network_byte(b' '));
    Ok(())
}


#[test]
fn a_missing_file_lifts_nothing_and_a_bad_one_refuses_the_run() -> TestResult {
    let directory = tempfile::tempdir()?;
    assert!(read_private_networks(&directory.path().join("absent.txt"))?.is_empty());
    assert!(read_private_networks(&directory.path().join("no-such-directory").join("absent.txt"))?.is_empty());
    let good = directory.path().join("good.txt");
    std::fs::write(&good, "10.9.0.0/16\n")?;
    assert_eq!(read_private_networks(&good)?.len(), 1);
    let bad = directory.path().join("bad.txt");
    std::fs::write(&bad, "# nope\n")?;
    assert!(read_private_networks(&bad).is_err());
    assert!(read_private_networks(Path::new("relative.txt")).is_err());
    assert!(read_private_networks(Path::new("/etc/passwd/not-a-directory.txt")).is_err());
    let long_name = directory.path().join("n".repeat(LONG_NAME));
    assert!(
        read_private_networks(&long_name).is_err(),
        "a name the file system refuses is not a missing file"
    );
    let loose = directory.path().join("loose.txt");
    std::fs::write(&loose, "10.9.0.0/16\n")?;
    std::fs::set_permissions(&loose, std::os::unix::fs::PermissionsExt::from_mode(WORLD_WRITABLE))?;
    assert!(read_private_networks(&loose).is_err(), "a file others can write is never read");
    Ok(())
}


#[test]
fn the_file_is_read_through_one_handle() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("nets.txt");
    std::fs::write(&path, "10.9.0.0/16\n")?;
    let first = read_private_networks(&path)?;
    std::fs::remove_file(&path)?;
    std::fs::write(&path, "10.8.0.0/16\n")?;
    let second = read_private_networks(&path)?;
    assert_ne!(first, second, "each run takes its own snapshot");
    assert_eq!(first, vec![cidr("10.9.0.0/16")?]);
    Ok(())
}


#[test]
fn the_kernel_route_and_address_tables_give_the_connected_networks() -> TestResult {
    let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                  eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
                  eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
                  docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
                  odd\t000011AC\t00000000\t0001\t0\t0\t0\t00FF00FF\t0\t0\t0\n\
                  short\n";
    let networks = parse_routes(routes);
    assert_eq!(networks, vec![cidr("192.168.0.0/16")?, cidr("172.17.0.0/16")?]);
    assert_eq!(route_network("eth0 0000A8C0 00000000 0001 0 0 0 0000FFFF"), Some(cidr("192.168.0.0/16")?));
    assert_eq!(route_network("eth0 zz 00000000 0001 0 0 0 0000FFFF"), None);
    assert_eq!(route_network("eth0 0000A8C0 00000000 0001 0 0 0 zz"), None);
    assert_eq!(route_network("eth0 0000A8C0 zz 0001 0 0 0 0000FFFF"), None);
    let inet6 = "fe800000000000000000000000000001 02 40 20 80 eth0\n20010db8000000000000000000000001 03 40 00 80 eth1\n00000000000000000000000000000001 01 80 10 80 lo\nzz 01 40 00 80 bad\n2606470000000000000000000000abcd 04 00 00 80 zero\n2606470000000000000000000000abcd 04 zz 00 80 badprefix\n";
    let found = parse_inet6(inet6);
    assert_eq!(found.len(), THREE_NETWORKS);
    assert_eq!(found.get(1).copied(), Some(cidr("2001:db8::/64")?));
    assert_eq!(inet6_network("short"), None);
    assert_eq!(inet6_network("00000000000000000000000000000001 01 81 10 80 x"), None, "129 is no prefix");
    Ok(())
}


#[test]
fn the_runners_own_tables_are_read_and_a_missing_one_is_empty() -> TestResult {
    assert!(own_subnets().is_ok());
    assert_eq!(read_proc("/proc/net/no-such-table")?, "");
    assert!(read_proc("/proc/net").is_err());
    Ok(())
}
