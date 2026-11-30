use crate::TestResult;
use admission::source::source_key;
use std::net::IpAddr;


fn ip(text: &str) -> Result<IpAddr, std::net::AddrParseError> {
    text.parse()
}


#[test]
fn an_ipv4_address_is_its_own_key() -> TestResult {
    assert_eq!(source_key(ip("192.0.2.7")?), ip("192.0.2.7")?);
    Ok(())
}


#[test]
fn an_ipv4_mapped_address_equals_the_ipv4_key() -> TestResult {
    assert_eq!(source_key(ip("::ffff:192.0.2.7")?), source_key(ip("192.0.2.7")?));
    assert_eq!(source_key(ip("::ffff:192.0.2.7")?), ip("192.0.2.7")?);
    Ok(())
}


#[test]
fn two_addresses_in_one_slash_64_share_a_key() -> TestResult {
    assert_eq!(source_key(ip("2001:db8:0:1:aaaa:bbbb:cccc:dddd")?), ip("2001:db8:0:1::")?);
    assert_eq!(source_key(ip("2001:db8:0:1:1:2:3:4")?), source_key(ip("2001:db8:0:1:9:9:9:9")?));
    Ok(())
}


#[test]
fn addresses_in_different_slash_64_do_not_share_a_key() -> TestResult {
    assert_ne!(source_key(ip("2001:db8:0:1::1")?), source_key(ip("2001:db8:0:2::1")?));
    Ok(())
}
