use crate::tls::{certificate_user, encoded, kubeconfig, material, token_user, Material, TOKEN};
use crate::types::TestResult;
use cloud_posture::credential::{
    auth_of, credential_of, exactly_one, server_of, token_of, Auth, UserValues, MAX_CERTIFICATES, MAX_PEM_BASE64_BYTES, MAX_SERVER_BYTES,
    MAX_TOKEN_BYTES, PROVIDER,
};
use cloud_posture::model::CredentialFault;
use rcgen::KeyPair;
use rustls::crypto::ring::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::RootCertStore;
use std::process::{Command, Stdio};
use std::sync::Arc;


const SERVER: &str = "https://127.0.0.1:6443";


const BUNDLE_SIZE: usize = 2;


const NOT_UTF8: [u8; BUNDLE_SIZE] = [u8::MAX, u8::MAX - 1];


const CONTEXT: &str = "default";


const CHILD_VARIABLE: &str = "POSTURE_EMPTY_DEFAULT_PROVIDER";


const CHILD_TEST: &str = "credential::a_process_default_provider_never_reaches_the_pre_check_child";


fn fault(text: &str) -> Option<CredentialFault> {
    credential_of(text.as_bytes(), CONTEXT).err()
}


fn token_config(material: &Material) -> String {
    kubeconfig(SERVER, &material.ca_pem, &token_user(), CONTEXT)
}


fn with_server(material: &Material, server: &str) -> String {
    kubeconfig(server, &material.ca_pem, &token_user(), CONTEXT)
}


fn with_token(material: &Material, token: &str) -> String {
    kubeconfig(SERVER, &material.ca_pem, &format!("token: {token}"), CONTEXT)
}


fn with_authority(material: &Material, data: &str) -> String {
    token_config(material).replace(&encoded(&material.ca_pem), data)
}


#[test]
fn a_token_credential_and_a_certificate_credential_are_read() -> TestResult {
    let material = material(false)?;
    let credential = credential_of(token_config(&material).as_bytes(), CONTEXT).map_err(|fault| format!("{fault:?}"))?;
    assert_eq!(credential.server, SERVER);
    assert_eq!(credential.roots.len(), 1);
    assert!(matches!(credential.auth, Auth::Token(ref token) if token.as_str() == TOKEN));
    let by_certificate = kubeconfig(SERVER, &material.ca_pem, &certificate_user(&material), CONTEXT);
    let second = credential_of(by_certificate.as_bytes(), CONTEXT).map_err(|fault| format!("{fault:?}"))?;
    assert!(matches!(second.auth, Auth::Certificate { ref chain, .. } if chain.len() == 1));
    Ok(())
}


#[test]
fn both_credential_forms_or_neither_or_half_a_pair_are_refused() -> TestResult {
    let material = material(false)?;
    let both = format!("{}\n    token: {TOKEN}", certificate_user(&material));
    assert_eq!(
        fault(&kubeconfig(SERVER, &material.ca_pem, &both, CONTEXT)),
        Some(CredentialFault::AuthForm)
    );
    assert_eq!(
        fault(&kubeconfig(SERVER, &material.ca_pem, "{}", CONTEXT)),
        Some(CredentialFault::AuthForm)
    );
    let certificate_only = format!("client-certificate-data: {}", encoded(&material.client_cert_pem));
    assert_eq!(
        fault(&kubeconfig(SERVER, &material.ca_pem, &certificate_only, CONTEXT)),
        Some(CredentialFault::AuthForm)
    );
    let key_only = format!("client-key-data: {}", encoded(&material.client_key_pem));
    assert_eq!(
        fault(&kubeconfig(SERVER, &material.ca_pem, &key_only, CONTEXT)),
        Some(CredentialFault::AuthForm)
    );
    let null_token = format!("token: null\n    {}", certificate_user(&material));
    assert!(credential_of(kubeconfig(SERVER, &material.ca_pem, &null_token, CONTEXT).as_bytes(), CONTEXT).is_ok());
    Ok(())
}


#[test]
fn a_ca_bundle_keeps_every_certificate_and_only_certificates() -> TestResult {
    let material = material(false)?;
    let bundle = format!("{}{}", material.ca_pem, material.other_ca_pem);
    let credential = credential_of(with_authority(&material, &encoded(&bundle)).as_bytes(), CONTEXT).map_err(|fault| format!("{fault:?}"))?;
    assert_eq!(credential.roots.len(), BUNDLE_SIZE);
    let with_key = format!("{}{}", material.ca_pem, material.client_key_pem);
    assert_eq!(fault(&with_authority(&material, &encoded(&with_key))), Some(CredentialFault::CaInvalid));
    assert_eq!(
        fault(&with_authority(&material, &encoded(&material.client_key_pem))),
        Some(CredentialFault::CaInvalid)
    );
    let many = material.ca_pem.repeat(MAX_CERTIFICATES + 1);
    assert_eq!(fault(&with_authority(&material, &encoded(&many))), Some(CredentialFault::CaInvalid));
    let at_cap = material.ca_pem.repeat(MAX_CERTIFICATES);
    assert!(credential_of(with_authority(&material, &encoded(&at_cap)).as_bytes(), CONTEXT).is_ok());
    Ok(())
}


#[test]
fn a_bad_ca_is_refused_by_name() -> TestResult {
    let material = material(false)?;
    assert_eq!(fault(&with_authority(&material, "====")), Some(CredentialFault::CaInvalid));
    assert_eq!(fault(&with_authority(&material, "")), Some(CredentialFault::CaMissing));
    assert_eq!(fault(&with_authority(&material, &encoded("not a pem"))), Some(CredentialFault::CaInvalid));
    assert_eq!(
        fault(&with_authority(
            &material,
            &encoded("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
        )),
        Some(CredentialFault::CaInvalid)
    );
    let unpadded = encoded(&material.ca_pem).trim_end_matches('=').to_owned();
    assert_eq!(fault(&with_authority(&material, &unpadded)), Some(CredentialFault::CaInvalid));
    let huge = "A".repeat(MAX_PEM_BASE64_BYTES + 1);
    assert_eq!(fault(&with_authority(&material, &huge)), Some(CredentialFault::CaInvalid));
    let absent = token_config(&material).replace("certificate-authority-data", "extra-key");
    assert_eq!(fault(&absent), Some(CredentialFault::Shape));
    let missing = format!(
        "clusters:\n- name: c\n  cluster:\n    server: {SERVER}\nusers:\n- name: u\n  user:\n    token: {TOKEN}\ncontexts:\n- name: {CONTEXT}\n  context:\n    cluster: c\n    user: u\n"
    );
    assert_eq!(fault(&missing), Some(CredentialFault::CaMissing));
    Ok(())
}


#[test]
fn a_bad_client_certificate_or_key_is_refused_by_name() -> TestResult {
    let material = material(false)?;
    let build = |certificate: &str, key: &str| {
        kubeconfig(
            SERVER,
            &material.ca_pem,
            &format!("client-certificate-data: {}\n    client-key-data: {}", encoded(certificate), encoded(key)),
            CONTEXT,
        )
    };
    assert_eq!(
        fault(&build(&material.client_key_pem, &material.client_key_pem)),
        Some(CredentialFault::ClientCertificate)
    );
    assert_eq!(
        fault(&build(&material.client_cert_pem, &material.client_cert_pem)),
        Some(CredentialFault::ClientKey)
    );
    let two_keys = format!("{}{}", material.client_key_pem, material.client_key_pem);
    assert_eq!(fault(&build(&material.client_cert_pem, &two_keys)), Some(CredentialFault::ClientKey));
    assert_eq!(fault(&build(&material.client_cert_pem, "")), Some(CredentialFault::AuthForm));
    assert_eq!(fault(&build(&material.client_cert_pem, "x")), Some(CredentialFault::ClientKey));
    let foreign_key = KeyPair::generate()?.serialize_pem();
    assert_eq!(fault(&build(&material.client_cert_pem, &foreign_key)), Some(CredentialFault::ClientPair));
    let junk = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert_eq!(fault(&build(junk, &material.client_key_pem)), Some(CredentialFault::ClientPair));
    assert_eq!(fault(&with_authority(&material, &encoded(junk))), Some(CredentialFault::CaInvalid));
    assert!(credential_of(build(&material.client_cert_pem, &material.client_key_pem).as_bytes(), CONTEXT).is_ok());
    Ok(())
}


#[test]
fn the_token_grammar_refuses_what_pyyaml_would_type_differently() -> TestResult {
    let material = material(false)?;
    let refused = [
        "yes", "No", "TRUE", "false", "On", "off", "null", "Null", "~", "y", "N", "123", "1e3", "0x1F", "-1", "+5", ".5", ".inf", "a b", "a;b",
        "a\\b",
    ];
    refused.iter().try_for_each(|token| -> TestResult {
        let text = with_token(&material, &format!("\"{token}\""));
        assert!(fault(&text).is_some(), "{token}");
        assert_eq!(token_of((*token).to_owned()).err(), Some(CredentialFault::Token), "{token}");
        Ok(())
    })?;
    assert_eq!(token_of(String::new()).err(), Some(CredentialFault::Token));
    assert_eq!(token_of("a".repeat(MAX_TOKEN_BYTES + 1)).err(), Some(CredentialFault::Token));
    assert!(token_of("a".repeat(MAX_TOKEN_BYTES)).is_ok());
    assert!(token_of("eyJhbGciOi.J9_x-y+z/w=:~".to_owned()).is_ok());
    assert!(token_of("nulls".to_owned()).is_ok());
    assert_eq!(fault(&with_token(&material, "[a")), Some(CredentialFault::Shape));
    Ok(())
}


#[test]
fn a_token_never_reaches_a_refusal() -> TestResult {
    let material = material(false)?;
    let marker = "MARKER-SECRET-TOKEN";
    let both = format!("token: {marker}\n    {}", certificate_user(&material));
    let refused = fault(&kubeconfig(SERVER, &material.ca_pem, &both, CONTEXT)).ok_or("accepted")?;
    let text = format!("{refused:?} {refused:#?}");
    assert!(!text.contains(marker));
    let bad = token_of(format!("{marker} x")).err().ok_or("accepted")?;
    assert!(!format!("{bad:?}").contains(marker));
    Ok(())
}


#[test]
fn the_server_is_https_host_port_and_path_only() -> TestResult {
    let material = material(false)?;
    assert_eq!(server_of(Some("https://127.0.0.1:6443/")).as_deref(), Ok("https://127.0.0.1:6443"));
    assert_eq!(
        server_of(Some("https://api.example.org/k8s/clusters/c-1")).as_deref(),
        Ok("https://api.example.org/k8s/clusters/c-1")
    );
    assert_eq!(server_of(Some("https://[::1]:6443")).as_deref(), Ok("https://[::1]:6443"));
    assert_eq!(server_of(Some("https://[::1]")).as_deref(), Ok("https://[::1]"));
    assert_eq!(server_of(Some("https://example.org")).as_deref(), Ok("https://example.org"));
    let long = format!("https://{}", "a".repeat(MAX_SERVER_BYTES));
    let refused = [
        "http://127.0.0.1:6443",
        "https://user:pass@127.0.0.1:6443",
        "https://127.0.0.1:6443?x=1",
        "https://127.0.0.1:6443/#frag",
        "https://127.0.0.1:6443\\x",
        "https://",
        "https:///path",
        "https://host with space",
        "https://h\u{e9}",
        "https://host:99999",
        "https://host:",
        "https://host:12ab",
        "ftp://x",
        "127.0.0.1:6443",
        &long,
    ];
    refused.iter().try_for_each(|server| -> TestResult {
        assert_eq!(server_of(Some(server)), Err(CredentialFault::Server), "{server}");
        Ok(())
    })?;
    assert_eq!(server_of(None), Err(CredentialFault::Server));
    assert_eq!(fault(&with_server(&material, "http://127.0.0.1:6443")), Some(CredentialFault::Server));
    Ok(())
}


#[test]
fn exactly_one_cluster_user_and_context_naming_each_other() -> TestResult {
    let material = material(false)?;
    let good = token_config(&material);
    assert_eq!(fault(&good), None);
    assert_eq!(credential_of(good.as_bytes(), "other").err(), Some(CredentialFault::Names));
    assert_eq!(
        fault(&good.replace("cluster: c\n    user: u", "cluster: x\n    user: u")),
        Some(CredentialFault::Names)
    );
    assert_eq!(
        fault(&good.replace("cluster: c\n    user: u", "cluster: c\n    user: x")),
        Some(CredentialFault::Names)
    );
    assert_eq!(fault(&good.replace("- name: c\n  cluster:", "- cluster:")), Some(CredentialFault::Names));
    assert_eq!(fault(&good.replace("- name: u\n  user:", "- user:")), Some(CredentialFault::Names));
    assert_eq!(
        fault(&good.replace("- name: default\n  context:", "- context:")),
        Some(CredentialFault::Names)
    );
    let second_cluster = good.replace("users:", "- name: d\n  cluster: {server: \"https://x\"}\nusers:");
    assert_eq!(fault(&second_cluster), Some(CredentialFault::Count));
    assert_eq!(
        fault(&good.replace("contexts:", "- name: v\n  user: {token: abc}\ncontexts:")),
        Some(CredentialFault::Count)
    );
    let second_context = format!("{good}- name: z\n  context: {{cluster: c, user: u}}\n");
    assert_eq!(
        fault(&second_context.replace("current-context: default\n", "")),
        Some(CredentialFault::Count)
    );
    assert_eq!(fault("apiVersion: v1\n"), Some(CredentialFault::Count));
    assert_eq!(fault("clusters: []\nusers: []\ncontexts: []\n"), Some(CredentialFault::Count));
    assert_eq!(exactly_one::<u8>(Some(vec![1])), Ok(1));
    assert_eq!(exactly_one::<u8>(Some(vec![1, 1])), Err(CredentialFault::Count));
    assert_eq!(exactly_one::<u8>(None), Err(CredentialFault::Count));
    Ok(())
}


#[test]
fn a_wrong_shape_or_bytes_are_refused() -> TestResult {
    assert_eq!(fault("- a\n- b\n"), Some(CredentialFault::Shape));
    assert_eq!(fault("extensions: []\n"), Some(CredentialFault::Shape));
    assert_eq!(credential_of(&NOT_UTF8, CONTEXT).err(), Some(CredentialFault::Shape));
    let material = material(false)?;
    assert_eq!(fault(&token_config(&material).replace("token:", "tokenX:")), Some(CredentialFault::Shape));
    let empty = UserValues {
        token: None,
        client_certificate_data: None,
        client_key_data: None,
    };
    assert_eq!(auth_of(empty, &RootCertStore::empty(), &PROVIDER).err(), Some(CredentialFault::AuthForm));
    Ok(())
}


fn pair_user(material: &Material) -> UserValues {
    UserValues {
        token: None,
        client_certificate_data: Some(encoded(&material.client_cert_pem)),
        client_key_data: Some(encoded(&material.client_key_pem)),
    }
}


#[test]
fn the_pre_check_runs_on_the_provider_it_is_given() -> TestResult {
    let material = material(false)?;
    let store = RootCertStore::empty();
    assert!(auth_of(pair_user(&material), &store, &PROVIDER).is_ok());
    let bare = Arc::new(CryptoProvider {
        cipher_suites: Vec::new(),
        ..default_provider()
    });
    assert_eq!(auth_of(pair_user(&material), &store, &bare).err(), Some(CredentialFault::ClientPair));
    let credential = credential_of(
        kubeconfig(SERVER, &material.ca_pem, &certificate_user(&material), CONTEXT).as_bytes(),
        CONTEXT,
    )
    .map_err(|fault| format!("{fault:?}"))?;
    assert!(Arc::ptr_eq(&credential.provider, &PROVIDER));
    Ok(())
}


#[test]
fn a_process_default_provider_never_reaches_the_pre_check_child() -> TestResult {
    if std::env::var_os(CHILD_VARIABLE).is_some() {
        let installed = CryptoProvider {
            cipher_suites: Vec::new(),
            ..default_provider()
        };
        CryptoProvider::install_default(installed).map_err(|_| "a default provider was already installed")?;
        let material = material(false)?;
        let credential = credential_of(
            kubeconfig(SERVER, &material.ca_pem, &certificate_user(&material), CONTEXT).as_bytes(),
            CONTEXT,
        )
        .map_err(|fault| format!("{fault:?}"))?;
        assert!(Arc::ptr_eq(&credential.provider, &PROVIDER));
        assert!(matches!(credential.auth, Auth::Certificate { .. }));
    }
    Ok(())
}


#[test]
fn credential_of_ignores_the_provider_the_process_installs() -> TestResult {
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", CHILD_TEST, "--test-threads", "1"])
        .env(CHILD_VARIABLE, "1")
        .stdin(Stdio::null())
        .output()?;
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{report}");
    assert!(report.contains("1 passed"), "{report}");
    Ok(())
}
