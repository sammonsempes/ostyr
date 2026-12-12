#![cfg(unix)]

mod common;


use common::types::TestResult;
use network_devices::model::{PlanEntry, SnmpVersion};
use network_devices::snmp_credentials::{
    parse_credentials, read_credentials, read_credentials_from, tenant_bound_path, MAX_CREDENTIAL_BYTES, MAX_PASSWORD_BYTES, MAX_USERNAME_BYTES,
    MIN_PASSWORD_BYTES,
};
use network_devices::snmp_error::CredentialError;
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::Path;


const MARKER: &str = "MARKERpassword99";


const GOOD: &str = "username: lab\nauth_password: labauthpass1\npriv_password: labprivpass1\n";


const OTHER_OWNER: u32 = 65534;


const SECRET_MODE: u32 = 0o600;


const GROUP_READABLE_MODE: u32 = 0o640;


const WORLD_READABLE_MODE: u32 = 0o644;


const INVALID_UTF8: [u8; 2] = [0xff, 0xfe];


const SEPARATOR_BYTES: usize = 3;


const PAIR: usize = 2;


fn entry(tenant: &str, credentials: &str) -> PlanEntry {
    PlanEntry {
        tenant: tenant.to_owned(),
        name: "core-sw1".to_owned(),
        addresses: Vec::new(),
        version: SnmpVersion::V3,
        auth_protocol: None,
        priv_protocol: None,
        credentials: credentials.to_owned(),
    }
}


fn text_of_chain(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |cause| (*cause).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect::<Vec<_>>()
        .join(" ")
}


fn write_secret(directory: &Path, name: &str, text: &[u8]) -> TestResult {
    let path = directory.join(name);
    fs::write(&path, text)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(SECRET_MODE))?;
    Ok(())
}


fn word(result: Result<impl Sized, CredentialError>) -> String {
    result.err().map_or_else(|| "accepted".to_owned(), |error| error.to_string())
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }
}


#[test]
fn a_good_file_is_read_through_the_secret_checks() -> TestResult {
    let directory = tempfile::tempdir()?;
    fs::create_dir(directory.path().join("acme"))?;
    write_secret(directory.path(), "acme/core-sw1.snmp", GOOD.as_bytes())?;
    let read = read_credentials(directory.path(), &entry("acme", "acme/core-sw1.snmp"))?;
    assert_eq!(read.username.as_str(), "lab");
    assert_eq!(read.auth_password.as_str(), "labauthpass1");
    assert_eq!(read.priv_password.as_str(), "labprivpass1");
    Ok(())
}


#[test]
fn another_tenants_reference_is_refused_before_any_open() -> TestResult {
    let directory = tempfile::tempdir()?;
    [
        "globex/x",
        "acme/../globex/x",
        "acme",
        "/acme/x",
        "./acme/x",
        "acme/./x",
        "acme/x y",
        "acme\\x",
        "",
    ]
    .iter()
    .for_each(|reference| {
        assert_eq!(
            word(read_credentials(directory.path(), &entry("acme", reference))),
            "tenant",
            "{reference}"
        )
    });
    assert!(tenant_bound_path(&entry("acme", "acme/x")).is_ok());
    Ok(())
}


#[test]
fn the_secret_file_checks_apply() -> TestResult {
    let directory = tempfile::tempdir()?;
    let base = directory.path();
    fs::create_dir(base.join("acme"))?;
    write_secret(base, "acme/shadow", GOOD.as_bytes())?;
    symlink(base.join("acme/shadow"), base.join("acme/link"))?;
    fs::create_dir(base.join("acme/folder"))?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        base.join("acme/fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(SECRET_MODE),
        0,
    )?;
    write_secret(base, "acme/loose", GOOD.as_bytes())?;
    fs::set_permissions(base.join("acme/loose"), fs::Permissions::from_mode(GROUP_READABLE_MODE))?;
    write_secret(base, "acme/foreign", GOOD.as_bytes())?;
    fs::set_permissions(base.join("acme/foreign"), fs::Permissions::from_mode(WORLD_READABLE_MODE))?;
    chown(base.join("acme/foreign"), Some(OTHER_OWNER), None)?;
    let read = |name: &str| word(read_credentials(base, &entry("acme", &format!("acme/{name}"))));
    assert_eq!(read("link"), "open");
    assert_eq!(read("folder"), "open");
    assert_eq!(read("fifo"), "open");
    assert_eq!(read("missing"), "open");
    assert_eq!(read("loose"), "mode");
    assert_eq!(read("foreign"), "owner");
    let caused = read_credentials(base, &entry("acme", "acme/loose")).err().ok_or("accepted")?;
    assert!(caused.source().is_some());
    Ok(())
}


#[test]
fn the_size_cap_is_exact_and_a_read_error_keeps_its_cause() -> TestResult {
    let padded = |length: usize| format!("{GOOD}{}", "\n".repeat(length - GOOD.len()));
    assert!(read_credentials_from(&mut padded(MAX_CREDENTIAL_BYTES).as_bytes()).is_ok());
    assert_eq!(word(read_credentials_from(&mut padded(MAX_CREDENTIAL_BYTES + 1).as_bytes())), "too_large");
    assert_eq!(word(read_credentials_from(&mut INVALID_UTF8.as_slice())), "grammar");
    let failure = read_credentials_from(&mut Failing).err().ok_or("accepted")?;
    assert_eq!(failure.to_string(), "read");
    assert!(failure.source().is_some());
    Ok(())
}


#[test]
fn every_grammar_refusal_is_a_fixed_word_without_the_marker() -> TestResult {
    let long_user = "u".repeat(MAX_USERNAME_BYTES + 1);
    let short_pass = "p".repeat(MIN_PASSWORD_BYTES - 1);
    let long_pass = "p".repeat(MAX_PASSWORD_BYTES + 1);
    let documents = vec![
        format!("username: lab\nauth_password: {MARKER}\npriv_password: {MARKER}\nextra: 1\n"),
        format!("username: lab\nauth_password: !!str {MARKER}\npriv_password: {MARKER}\n"),
        format!("username: lab\nauth_password: &a {MARKER}\npriv_password: *a\n"),
        format!("username: lab\nauth_password: \"{MARKER}\\x41\"\npriv_password: {MARKER}\n"),
        format!("username: lab\nauth_password: |\n  {MARKER}\npriv_password: {MARKER}\n"),
        format!("username: lab\nauth_password: {MARKER}\n"),
        format!("username: lab\nauth_password: {MARKER}\npriv_password: {short_pass}\n"),
        format!("username: lab\nauth_password: {short_pass}\npriv_password: {MARKER}\n"),
        format!("username: lab\nauth_password: {MARKER}\npriv_password: {long_pass}\n"),
        format!("username: {long_user}\nauth_password: {MARKER}\npriv_password: {MARKER}\n"),
        format!("username: \"\"\nauth_password: {MARKER}\npriv_password: {MARKER}\n"),
        format!("username: \"a b\"\nauth_password: {MARKER}\npriv_password: {MARKER}\n"),
        format!("username: lab\nauth_password: {MARKER}\u{e9}\npriv_password: {MARKER}\n"),
        format!("username: lab\nauth_password: [{MARKER}]\npriv_password: {MARKER}\n"),
        format!("<<: {MARKER}\nusername: lab\nauth_password: {MARKER}\npriv_password: {MARKER}\n"),
        format!("username: [: {MARKER}\n"),
    ];
    documents.iter().for_each(|document| match parse_credentials(document) {
        Err(error) => {
            assert_eq!(error.to_string(), "grammar");
            assert!(!text_of_chain(&error).contains(MARKER));
        }
        Ok(_) => assert!(document.is_empty(), "accepted {document:?}"),
    });
    Ok(())
}


#[test]
fn the_limits_of_the_value_grammar_are_accepted() -> TestResult {
    let user = "U".repeat(MAX_USERNAME_BYTES - SEPARATOR_BYTES) + "._-";
    let low = "p".repeat(MIN_PASSWORD_BYTES);
    let high = " ~".repeat(MAX_PASSWORD_BYTES / PAIR);
    let document = format!("username: {user}\nauth_password: \"{low}\"\npriv_password: \"{high}\"\n");
    assert!(parse_credentials(&document).is_ok());
    Ok(())
}
