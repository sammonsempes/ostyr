//! Usage: `agent_enrol_sign <tenant> <csr.pem> <device_ca.pem> <device_ca.key>`: prints the signed device certificate, then the agent id and serial on stderr (live proof of T1140B2).
use agent_enrol::cert::issue_certificate;
use agent_enrol::csr::public_key_from_csr;
use rcgen::{Issuer, KeyPair};
use std::error::Error;
use std::fs;
use std::io::{stdout, Write};
use time::OffsetDateTime;


const VALIDITY_DAYS: u32 = 365;


const ARGUMENTS: usize = 4;


const USAGE: &str = "usage: agent_enrol_sign <tenant> <csr.pem> <device_ca.pem> <device_ca.key>";


fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [tenant, csr_path, ca_path, key_path]: &[String; ARGUMENTS] = arguments.as_slice().try_into().map_err(|_refused| USAGE)?;
    let key = public_key_from_csr(&fs::read(csr_path)?)?;
    let issuer = Issuer::from_ca_cert_pem(&fs::read_to_string(ca_path)?, KeyPair::from_pem(&fs::read_to_string(key_path)?)?)?;
    let issued = issue_certificate(
        tenant,
        &key,
        &issuer,
        OffsetDateTime::now_utc() + time::Duration::days(i64::from(VALIDITY_DAYS)),
        OffsetDateTime::now_utc(),
        VALIDITY_DAYS,
        getrandom::fill,
    )?;
    writeln!(stdout(), "{}", issued.pem)?;
    writeln!(std::io::stderr(), "agent_id={} serial={}", issued.agent_id, issued.serial)?;
    Ok(())
}
