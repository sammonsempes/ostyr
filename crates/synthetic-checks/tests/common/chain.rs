use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use std::error::Error;


/// A CA, an intermediate and a leaf (DER, leaf first) whose subject common name is `common_name`; `dns` are the leaf's DNS names.
pub fn chain_of(common_name: &str, dns: &[String]) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    chain_valid(common_name, dns, None)
}


/// The same chain whose leaf is valid from 1 January of the first year to 1 January of the last year when given.
pub fn chain_valid(common_name: &str, dns: &[String], years: Option<(i32, i32)>) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "root");
    let ca = ca_params.self_signed(&ca_key)?;
    let ca_issuer = Issuer::new(ca_params, ca_key);
    let middle_key = KeyPair::generate()?;
    let mut middle_params = CertificateParams::new(Vec::<String>::new())?;
    middle_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    middle_params.distinguished_name.push(DnType::CommonName, "middle");
    let middle = middle_params.signed_by(&middle_key, &ca_issuer)?;
    let middle_issuer = Issuer::new(middle_params, middle_key);
    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(Vec::<String>::new())?;
    leaf_params.distinguished_name.push(DnType::CommonName, common_name);
    if let Some((first_year, last_year)) = years {
        leaf_params.not_before = date_time_ymd(first_year, 1, 1);
        leaf_params.not_after = date_time_ymd(last_year, 1, 1);
    }
    dns.iter().try_for_each(|name| {
        leaf_params.subject_alt_names.push(SanType::DnsName(name.clone().try_into()?));
        Ok::<(), Box<dyn Error>>(())
    })?;
    let leaf = leaf_params.signed_by(&leaf_key, &middle_issuer)?;
    Ok(vec![leaf.der().to_vec(), middle.der().to_vec(), ca.der().to_vec()])
}
