use crate::support::{der_of, fill_failing, fill_high, fill_ones, fill_pattern, fill_zero, HOSTILE_CSR, PLAIN_CSR};
use agent_enrol::cert::{check_tenant, generate_agent_id, generate_serial, issue_certificate, leaf_not_after, validity_end, IssuedCertificate};
use agent_enrol::code::{check_agent_id, check_serial};
use agent_enrol::csr::public_key_from_csr;
use agent_enrol::error::EnrolError;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use std::error::Error;
use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;


const YEAR_END: i32 = 9999;


const LAST_DAY: u8 = 31;


const TWO_HEX_PER_BYTE: usize = 2;


const TENANT: &str = "acme";


const DAYS: u32 = 825;


const NOW_DAYS: i64 = 20_000;


const BACKDATE_SECONDS: i64 = 300;


const SERIAL_BYTES: usize = 16;


const SEVEN_F: u8 = 0x7f;


const FORTY: u8 = 0x40;


const PATTERN_FIRST: u8 = 0x47;


const LONG_TENANT: usize = 65;


const OVER_DAYS: u32 = 826;


const CA_NAME: &str = "device_ca";


const ID_FOR_ONES: &str = "android-01010101010101010101010101010101";


const ID_FOR_PATTERN: &str = "android-07070707070707070707070707070707";


fn now() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + Duration::days(NOW_DAYS)
}


const FAR_DAYS: i64 = 10_000;


const CAP_DAYS: i64 = 10;


fn far() -> OffsetDateTime {
    now() + Duration::days(FAR_DAYS)
}


pub struct Authority {
    pub issuer: Issuer<'static, KeyPair>,
    pub certificate_der: Vec<u8>,
}


pub fn authority() -> Result<Authority, Box<dyn Error>> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, CA_NAME);
    params.distinguished_name = name;
    let key = KeyPair::generate()?;
    let certificate = params.self_signed(&key)?;
    Ok(Authority {
        issuer: Issuer::new(params, key),
        certificate_der: certificate.der().to_vec(),
    })
}


pub fn issue(csr: &str, tenant: &str, authority: &Authority) -> Result<IssuedCertificate, Box<dyn Error>> {
    let key = public_key_from_csr(csr.as_bytes())?;
    Ok(issue_certificate(tenant, &key, &authority.issuer, far(), now(), DAYS, fill_pattern)?)
}


#[test]
fn the_leaf_carries_exactly_the_prescribed_fields() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let issued = issue(PLAIN_CSR, TENANT, &authority)?;
    assert_eq!(issued.agent_id, ID_FOR_PATTERN);
    check_agent_id(&issued.agent_id)?;
    let der = der_of(&issued.pem)?;
    let (_, leaf) = parse_x509_certificate(&der)?;
    let (_, ca) = parse_x509_certificate(&authority.certificate_der)?;
    assert_eq!(leaf.subject().iter_common_name().count(), 1);
    assert_eq!(
        leaf.subject().iter_common_name().next().map(|name| name.as_str()),
        Some(Ok(ID_FOR_PATTERN))
    );
    assert_eq!(leaf.subject().iter().count(), 1);
    let names = &leaf.subject_alternative_name()?.ok_or("no SAN")?.value.general_names;
    assert_eq!(names.len(), 1);
    assert_eq!(
        names.first(),
        Some(&GeneralName::URI("urn:ostyr:agent:acme:android-07070707070707070707070707070707"))
    );
    let usage = &leaf.extended_key_usage()?.ok_or("no EKU")?.value;
    assert!(usage.client_auth);
    assert!(!usage.server_auth && !usage.any && !usage.code_signing && !usage.email_protection && !usage.time_stamping && !usage.ocsp_signing);
    assert!(usage.other.is_empty());
    let constraints = &leaf.basic_constraints()?.ok_or("no basic constraints")?.value;
    assert!(!constraints.ca);
    assert_eq!(leaf.raw_serial().len(), SERIAL_BYTES);
    assert_eq!(leaf.raw_serial().first(), Some(&PATTERN_FIRST));
    assert_eq!(issued.serial.len(), SERIAL_BYTES * TWO_HEX_PER_BYTE);
    assert_eq!(leaf.raw_serial_as_string().replace(':', ""), issued.serial);
    assert_eq!(leaf.validity().not_before.timestamp(), now().unix_timestamp() - BACKDATE_SECONDS);
    assert_eq!(
        leaf.validity().not_after.timestamp(),
        (now() + Duration::days(i64::from(DAYS))).unix_timestamp()
    );
    assert_eq!(leaf.issuer().iter_common_name().next().map(|name| name.as_str()), Some(Ok(CA_NAME)));
    leaf.verify_signature(Some(ca.public_key()))?;
    Ok(())
}


#[test]
fn nothing_but_the_public_key_comes_from_the_request() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let issued = issue(HOSTILE_CSR, TENANT, &authority)?;
    let der = der_of(&issued.pem)?;
    let contains = |needle: &[u8]| der.windows(needle.len()).any(|window| window == needle);
    assert!(!contains(b"othertenant"));
    assert!(!contains(b"MARKERxyz"));
    assert!(!contains(b"pc01"));
    let (_, leaf) = parse_x509_certificate(&der)?;
    let uris: Vec<_> = leaf.subject_alternative_name()?.ok_or("no SAN")?.value.general_names.iter().collect();
    assert_eq!(uris.len(), 1);
    assert!(!leaf.basic_constraints()?.ok_or("no basic constraints")?.value.ca);
    assert_eq!(leaf.subject().iter().count(), 1);
    Ok(())
}


#[test]
fn the_agent_id_and_serial_follow_the_injected_source() -> Result<(), Box<dyn Error>> {
    assert_eq!(generate_agent_id(fill_ones)?, ID_FOR_ONES);
    assert_eq!(generate_agent_id(fill_pattern)?, ID_FOR_PATTERN);
    let high = generate_serial(fill_high)?;
    assert_eq!(high.first(), Some(&SEVEN_F));
    let zero = generate_serial(fill_zero)?;
    assert_eq!(zero.first(), Some(&FORTY));
    let negative = generate_serial(fill_high)?;
    check_serial(&negative)?;
    assert!(matches!(generate_agent_id(fill_failing), Err(EnrolError::Random(_))));
    assert!(matches!(generate_serial(fill_failing), Err(EnrolError::Random(_))));
    Ok(())
}


#[test]
fn a_failing_source_stops_the_signing() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    let outcome = issue_certificate(TENANT, &key, &authority.issuer, far(), now(), DAYS, fill_failing);
    assert!(matches!(outcome, Err(EnrolError::Random(_))));
    Ok(())
}


#[test]
fn a_refused_tenant_signs_nothing() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    let long = "a".repeat(LONG_TENANT);
    ["", "-x", "a.b", "a:b", "ACME corp", long.as_str()]
        .iter()
        .try_for_each(|tenant| -> Result<(), Box<dyn Error>> {
            let outcome = issue_certificate(tenant, &key, &authority.issuer, far(), now(), DAYS, fill_pattern);
            assert!(matches!(outcome, Err(EnrolError::InvalidTenant)));
            assert!(matches!(check_tenant(tenant), Err(EnrolError::InvalidTenant)));
            Ok(())
        })?;
    check_tenant(TENANT)?;
    Ok(())
}


#[test]
fn the_validity_is_one_to_825_days() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    [0, OVER_DAYS, u32::MAX].iter().try_for_each(|days| -> Result<(), Box<dyn Error>> {
        let outcome = issue_certificate(TENANT, &key, &authority.issuer, far(), now(), *days, fill_pattern);
        assert!(matches!(outcome, Err(EnrolError::InvalidValidity)));
        Ok(())
    })?;
    assert_eq!(validity_end(now(), 1)?, now() + Duration::days(1));
    assert_eq!(validity_end(now(), DAYS)?, now() + Duration::days(i64::from(DAYS)));
    Ok(())
}


#[test]
fn a_date_past_the_supported_range_is_refused() -> Result<(), Box<dyn Error>> {
    let last = PrimitiveDateTime::new(Date::from_calendar_date(YEAR_END, Month::December, LAST_DAY)?, Time::MIDNIGHT).assume_utc();
    assert!(matches!(validity_end(last, DAYS), Err(EnrolError::InvalidValidity)));
    Ok(())
}


#[test]
fn error_texts_are_fixed() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        EnrolError::InvalidValidity.to_string(),
        "the certificate validity is outside the allowed range"
    );
    assert_eq!(EnrolError::Certificate.to_string(), "the device certificate cannot be built");
    Ok(())
}


#[test]
fn the_leaf_never_outlives_the_authority() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    let ends = now() + Duration::days(CAP_DAYS);
    let issued = issue_certificate(TENANT, &key, &authority.issuer, ends, now(), DAYS, fill_pattern)?;
    let der = der_of(&issued.pem)?;
    let (_, leaf) = parse_x509_certificate(&der)?;
    assert_eq!(leaf.validity().not_after.timestamp(), ends.unix_timestamp());
    assert_eq!(leaf_not_after(now(), DAYS, ends)?, ends);
    assert_eq!(leaf_not_after(now(), 1, ends)?, now() + Duration::days(1));
    Ok(())
}


#[test]
fn an_expired_authority_refuses_to_sign_by_name() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    [now(), now() - Duration::days(1)]
        .iter()
        .try_for_each(|ends| -> Result<(), Box<dyn Error>> {
            let outcome = issue_certificate(TENANT, &key, &authority.issuer, *ends, now(), DAYS, fill_pattern);
            assert!(matches!(outcome, Err(EnrolError::IssuerExpired)));
            assert!(matches!(leaf_not_after(now(), DAYS, *ends), Err(EnrolError::IssuerExpired)));
            Ok(())
        })?;
    assert_eq!(EnrolError::IssuerExpired.to_string(), "the signing authority has expired");
    Ok(())
}


#[test]
fn a_clock_at_the_start_of_time_is_refused_without_a_panic() -> Result<(), Box<dyn Error>> {
    let authority = authority()?;
    let key = public_key_from_csr(PLAIN_CSR.as_bytes())?;
    let first = PrimitiveDateTime::MIN.assume_utc();
    let outcome = issue_certificate(TENANT, &key, &authority.issuer, far(), first, DAYS, fill_pattern);
    assert!(matches!(outcome, Err(EnrolError::InvalidValidity)));
    Ok(())
}
