#[path = "common/types.rs"]
mod types;


use agent_channel::relay::parse_endpoint;
use std::net::SocketAddr;
use sys_windows::isolation_plan::validate_plan;
use sys_windows::isolation_types::IsolationPlan;
use types::TestResult;


const ENDPOINT_TEXTS: [&str; 24] = [
    "192.0.2.1:8443",
    "192.0.2.1:0",
    "0.0.0.0:8443",
    "224.0.0.1:8443",
    "255.255.255.255:8443",
    "169.254.1.1:8443",
    "10.0.0.5:443",
    "[2001:db8::1]:8443",
    "[2001:db8::1]:0",
    "[::]:8443",
    "[ff02::1]:8443",
    "[fe80::1]:8443",
    "[fe80::1%3]:8443",
    "[2001:db8::1%3]:8443",
    "[::ffff:192.0.2.1]:8443",
    "[::192.0.2.1]:8443",
    "[::1:2]:8443",
    "[64:ff9b::192.0.2.1]:8443",
    "[64:ff9b:1::1]:8443",
    "[2002:c000:201::1]:8443",
    "[2001:0:1::1]:8443",
    "[febf::1]:8443",
    "[fec0::1]:8443",
    "[2606:4700::1]:443",
];


fn accepted_by_isolation(address: SocketAddr) -> bool {
    validate_plan(&IsolationPlan { endpoints: vec![address] }).is_ok()
}


#[test]
fn isolation_accepts_exactly_the_endpoints_the_channel_accepts() -> TestResult {
    ENDPOINT_TEXTS.iter().try_for_each(|text| {
        let channel = parse_endpoint(0, text);
        let address: Result<SocketAddr, _> = text.parse();
        let isolation = match address {
            Ok(parsed) => accepted_by_isolation(parsed),
            Err(parse_error) => {
                assert!(channel.is_err(), "{text} does not parse ({parse_error}) yet the channel accepts it");
                false
            }
        };
        assert_eq!(channel.is_ok(), isolation, "{text}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn isolation_also_refuses_loopback_which_the_channel_allows() -> TestResult {
    let loopbacks = ["127.0.0.1:8443", "[::1]:8443"];
    loopbacks.iter().try_for_each(|text| {
        assert!(parse_endpoint(0, text).is_ok(), "{text}");
        assert!(!accepted_by_isolation(text.parse()?), "{text}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
