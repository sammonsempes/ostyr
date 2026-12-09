#![cfg(target_os = "linux")]
#[path = "common/mini_server.rs"]
mod mini_server;
#[path = "common/types.rs"]
mod types;


use ad_export::collect::search_domain_with;
use ad_export::directory::Deadlines;
use ad_export::entry::{entry_json, write_entry};
use ad_export::isolate::{Isolation, CHILD_ARGUMENT, CHILD_AS_BYTES, PRLIMIT_PROGRAM};
use ad_export::search::{default_caps, page_deadline};
use ad_export::settings::TenantEntry;
use ad_posture::limits::Limits;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core_config::secret::SecretRef;
use mini_server::{done_bytes, entry_bytes, loopback_pki, serve};
use secrecy::SecretString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use types::TestResult;


const ENTRIES: usize = 500;


const VALUE_BYTES: usize = 67_000;


const KIB: u64 = 1_024;


const GENEROUS_SECONDS: u64 = 120;


const PRIVATE_MODE: u32 = 0o700;


const READABLE_MODE: u32 = 0o644;


const PEM_LINE_BYTES: usize = 64;


const POLL_MILLIS: u64 = 2;


const MAX_POLLS: usize = 1_000_000;


const OBJECT_NAME: &str = "DC=lab,DC=test";


fn value() -> Vec<u8> {
    vec![b'x'; VALUE_BYTES]
}


fn page(id: u64, _index: usize) -> Vec<u8> {
    let mut bytes = entry_bytes(id, OBJECT_NAME.as_bytes(), "objectClass", b"domainDNS");
    (1..ENTRIES).for_each(|number| bytes.extend(entry_bytes(id, format!("CN=u{number:05},{OBJECT_NAME}").as_bytes(), "memberOf", &value())));
    bytes.extend(done_bytes(id, b""));
    bytes
}


fn json_len(dn: &str, attribute: &str, bytes: &[u8]) -> Result<u64, Box<dyn std::error::Error>> {
    let attributes = vec![(attribute.as_bytes(), vec![bytes])];
    let mapped = entry_json(dn.as_bytes(), &attributes);
    let mut out = Vec::new();
    write_entry(&mut out, &mapped.entry)?;
    Ok(u64::try_from(out.len())? + 1)
}


fn child_peak_kib(own: u32) -> Option<u64> {
    let marker = CHILD_ARGUMENT.as_bytes();
    fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|process| {
            let path = process.path();
            let status = fs::read_to_string(path.join("status")).ok()?;
            let command = fs::read(path.join("cmdline")).ok()?;
            let parent = status.lines().find_map(|line| line.strip_prefix("PPid:"))?.trim().parse::<u32>().ok()?;
            let ours = parent == own && command.windows(marker.len()).any(|window| window == marker);
            let peak = status
                .lines()
                .find_map(|line| line.strip_prefix("VmHWM:"))?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?;
            ours.then_some(peak)
        })
        .max()
}


#[tokio::test(flavor = "current_thread")]
async fn one_honest_page_of_exactly_the_byte_cap_passes_the_child_address_space_limit() -> TestResult {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), page).await?;
    let domain_len = json_len(OBJECT_NAME, "objectClass", b"domainDNS")?;
    let mut total = domain_len;
    (1..ENTRIES).try_for_each(|number| json_len(&format!("CN=u{number:05},{OBJECT_NAME}"), "memberOf", &value()).map(|length| total += length))?;
    let limits = Limits {
        max_bytes: total,
        ..Limits::default()
    };
    let dir = tempfile::Builder::new()
        .permissions(PermissionsExt::from_mode(PRIVATE_MODE))
        .tempdir_in(PathBuf::from(env!("CARGO_BIN_EXE_ad_export")).parent().ok_or("no parent")?)?;
    let ca_file = dir.path().join("ca.pem");
    let lines = STANDARD
        .encode(&pki.ca_der)
        .as_bytes()
        .chunks(PEM_LINE_BYTES)
        .map(|chunk| String::from_utf8(chunk.to_vec()))
        .collect::<Result<Vec<_>, _>>()?;
    fs::write(
        &ca_file,
        format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n")),
    )?;
    fs::set_permissions(&ca_file, PermissionsExt::from_mode(READABLE_MODE))?;
    let entry = TenantEntry {
        name: "lab".to_owned(),
        snapshot_file: "/var/lib/ostyr/lab.json".to_owned(),
        ldaps_url: format!("ldaps://127.0.0.1:{}", directory.port),
        bind_dn: "CN=ro,DC=lab,DC=test".to_owned(),
        base_dn: OBJECT_NAME.to_owned(),
        ca_file: ca_file.display().to_string(),
        bind_password: SecretRef("sops:lab.yaml#bind".to_owned()),
    };
    let isolation = Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: PathBuf::from(env!("CARGO_BIN_EXE_ad_export")),
    };
    let long = Duration::from_secs(GENEROUS_SECONDS);
    let deadlines = Deadlines {
        connect: long,
        tls: long,
        bind: long,
        total: long,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicU64::new(0));
    let watcher = {
        let (flag, best) = (stop.clone(), seen.clone());
        let own = std::process::id();
        thread::spawn(move || {
            (0..MAX_POLLS).for_each(|_| {
                if !flag.load(Ordering::Relaxed) {
                    best.fetch_max(child_peak_kib(own).unwrap_or(0), Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(POLL_MILLIS));
                }
            });
        })
    };
    let held = tokio::task::spawn_blocking(move || {
        search_domain_with(
            &isolation,
            &entry,
            &SecretString::from("secret"),
            (&deadlines, &limits, default_caps(), page_deadline()),
        )
    });
    let outcome = tokio::time::timeout(long, held).await??;
    stop.store(true, Ordering::Relaxed);
    watcher.join().map_err(|_| "watcher panicked")?;
    let found = outcome?;
    assert_eq!(found.entries.len(), ENTRIES);
    let peak = seen.load(Ordering::Relaxed);
    let bound = CHILD_AS_BYTES / KIB;
    assert!(peak <= bound, "child VmHWM {peak} KiB over {bound} KiB");
    Ok(())
}
