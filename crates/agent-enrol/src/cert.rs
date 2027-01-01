use crate::code::{check_agent_id, check_serial};
use crate::error::EnrolError;
use crate::limits::{AGENT_ID_PREFIX, BACKDATE_MINUTES, MAX_VALIDITY_DAYS, SERIAL_BYTES, SERIAL_NONZERO_BIT, SERIAL_VALUE_MASK};
use crate::types::FillFn;
use core_audit::tenant::is_customer_tenant;
use data_encoding::HEXLOWER;
use rcgen::string::Ia5String;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
    SubjectPublicKeyInfo,
};
use siem_ingest::tenant::is_tenant_char;
use time::{Duration, OffsetDateTime};


const IDENTITY_URI_PREFIX: &str = "urn:ostyr:agent:";


/// What the caller needs after signing: the certificate, its serial as the channel prints it, and the agent id.
#[derive(Debug)]
pub struct IssuedCertificate {
    pub pem: String,
    pub serial: String,
    pub serial_bytes: [u8; SERIAL_BYTES],
    pub agent_id: String,
}


/// A fresh `android-<32 hex>` agent id from the injected source.
pub fn generate_agent_id(fill: FillFn) -> Result<String, EnrolError> {
    let mut bytes = [0u8; SERIAL_BYTES];
    fill(bytes.as_mut_slice())?;
    let agent_id = format!("{AGENT_ID_PREFIX}{}", HEXLOWER.encode(bytes.as_slice()));
    check_agent_id(&agent_id)?;
    Ok(agent_id)
}


/// 16 random bytes whose first byte is forced into `0x40..=0x7f`: a positive DER integer without a padding byte.
pub fn generate_serial(fill: FillFn) -> Result<[u8; SERIAL_BYTES], EnrolError> {
    let mut serial = [0u8; SERIAL_BYTES];
    fill(serial.as_mut_slice())?;
    serial
        .iter_mut()
        .take(1)
        .for_each(|first| *first = (*first & SERIAL_VALUE_MASK) | SERIAL_NONZERO_BIT);
    check_serial(serial.as_slice())?;
    Ok(serial)
}


/// Signs a device certificate for `public_key` under `issuer` (which ends at `issuer_not_after`); nothing but the key comes from the request, the tenant is the caller's claim.
pub fn issue_certificate(
    tenant: &str,
    public_key: &SubjectPublicKeyInfo,
    issuer: &Issuer<'_, KeyPair>,
    issuer_not_after: OffsetDateTime,
    now: OffsetDateTime,
    validity_days: u32,
    fill: FillFn,
) -> Result<IssuedCertificate, EnrolError> {
    check_tenant(tenant)?;
    let not_before = now.checked_sub(Duration::minutes(BACKDATE_MINUTES)).ok_or(EnrolError::InvalidValidity)?;
    let not_after = leaf_not_after(now, validity_days, issuer_not_after)?;
    let agent_id = generate_agent_id(fill)?;
    let serial = generate_serial(fill)?;
    let uri = Ia5String::try_from(format!("{IDENTITY_URI_PREFIX}{tenant}:{agent_id}")).map_err(|_refused| EnrolError::Certificate)?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, agent_id.as_str());
    let mut params = CertificateParams::default();
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(SerialNumber::from_slice(serial.as_slice()));
    params.subject_alt_names = vec![SanType::URI(uri)];
    params.distinguished_name = name;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.use_authority_key_identifier_extension = true;
    let certificate = params.signed_by(public_key, issuer).map_err(|_refused| EnrolError::Certificate)?;
    Ok(IssuedCertificate {
        pem: certificate.pem(),
        serial: HEXLOWER.encode(serial.as_slice()),
        serial_bytes: serial,
        agent_id,
    })
}


/// The caller's tenant must be a core-audit customer tenant without `.`: the channel splits the identity on `:` and NATS subjects on `.`.
pub fn check_tenant(tenant: &str) -> Result<(), EnrolError> {
    if is_customer_tenant(tenant) && tenant.chars().all(is_tenant_char) {
        Ok(())
    } else {
        Err(EnrolError::InvalidTenant)
    }
}


pub fn validity_end(now: OffsetDateTime, validity_days: u32) -> Result<OffsetDateTime, EnrolError> {
    Some(validity_days)
        .filter(|days| (1..=MAX_VALIDITY_DAYS).contains(days))
        .and_then(|days| now.checked_add(Duration::days(i64::from(days))))
        .ok_or(EnrolError::InvalidValidity)
}


/// The leaf ends at the earlier of `now + validity_days` and the issuer's own end; an issuer already ended refuses to sign.
pub fn leaf_not_after(now: OffsetDateTime, validity_days: u32, issuer_not_after: OffsetDateTime) -> Result<OffsetDateTime, EnrolError> {
    let wanted = validity_end(now, validity_days)?;
    if issuer_not_after > now {
        Ok(wanted.min(issuer_not_after))
    } else {
        Err(EnrolError::IssuerExpired)
    }
}
