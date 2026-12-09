#![cfg(target_os = "linux")]
#[path = "common/mini_server.rs"]
mod mini_server;
#[path = "common/types.rs"]
mod types;


use ad_export::directory::Deadlines;
use ad_export::frames::parse_frames;
use ad_export::request::{limits_of, wire_limits, BindRequest, SearchRequest};
use ad_export::search::{default_caps, search_in_child};
use ad_posture::limits::Limits;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use mini_server::{done_bytes, entry_bytes, loopback_pki, serve};
use secrecy::SecretString;
use std::io::Write;
use std::time::Duration;
use types::TestResult;


const PAGES: usize = 200;


const PER_PAGE: usize = 500;


const KIB: u64 = 1_024;


const PEAK_BOUND_KIB: u64 = 65_536;


const GENEROUS_SECONDS: u64 = 120;


fn peak_kib() -> Result<u64, Box<dyn std::error::Error>> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:")).ok_or("no VmHWM")?;
    Ok(line.split_whitespace().nth(1).ok_or("no value")?.parse()?)
}


fn page(id: u64, index: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::new();
    (0..PER_PAGE).for_each(|number| {
        let (dn, class) = if index == 0 && number == 0 {
            ("DC=lab,DC=test", "domainDNS")
        } else {
            ("CN=same,DC=lab,DC=test", "user")
        };
        bytes.extend(entry_bytes(id, dn.as_bytes(), "objectClass", class.as_bytes()));
    });
    let cookie = if index + 1 < PAGES {
        u16::try_from(index + 1).map_or_else(|_| Vec::new(), |number| number.to_be_bytes().to_vec())
    } else {
        Vec::new()
    };
    bytes.extend(done_bytes(id, &cookie));
    bytes
}


#[tokio::test(flavor = "current_thread")]
async fn a_hundred_thousand_copies_of_one_entry_complete_under_a_fixed_bound() -> TestResult {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), page).await?;
    let long = Duration::from_secs(GENEROUS_SECONDS);
    let request = SearchRequest {
        bind: BindRequest {
            url: format!("ldaps://127.0.0.1:{}", directory.port),
            dn: "CN=ro,DC=lab,DC=test".to_owned(),
            ca: vec![STANDARD.encode(&pki.ca_der)],
            deadlines: Deadlines {
                connect: long,
                tls: long,
                bind: long,
                total: long,
            },
        },
        base_dn: "DC=lab,DC=test".to_owned(),
        page_deadline: long,
        limits: wire_limits(&Limits::default()),
        caps: default_caps(),
    };
    let mut out = Vec::new();
    tokio::time::timeout(long, search_in_child(&request, SecretString::from("secret"), &mut out)).await??;
    let parsed = parse_frames(&out, &limits_of(&request.limits))?;
    assert_eq!(parsed.entries.len(), PAGES * PER_PAGE);
    writeln!(std::io::stdout(), "VmHWM {} KiB", peak_kib()?)?;
    let peak = peak_kib()?;
    assert!(
        peak <= PEAK_BOUND_KIB,
        "peak {peak} KiB over {PEAK_BOUND_KIB} KiB ({} MiB)",
        PEAK_BOUND_KIB / KIB
    );
    Ok(())
}
