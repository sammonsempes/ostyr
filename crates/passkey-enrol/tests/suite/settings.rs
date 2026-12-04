use core_config::error::ConfigError;
use passkey_enrol::settings::{is_clean_path, load_enrol_settings, parse_enrol_settings, MAX_SETTINGS_BYTES, MAX_TENANTS};
use std::error::Error;
use std::fs;
use std::path::Path;
use tempfile::tempdir;


pub const SHIPPED: &str = include_str!("../../examples/enrol.yaml");


const SHIPPED_TENANTS: usize = 2;


const OVER_NAME: usize = 65;


const OVER_PATH: usize = 300;


const FIRST_ORGANISATION: usize = 1000;


const FILE: &str = "enrol.yaml";


const SECOND_TENANT_LINES: &str = "  - tenant: globex\n    organisation_id: \"280000000000000002\"\n";


fn refusal(text: &str) -> Result<String, Box<dyn Error>> {
    match parse_enrol_settings(text, FILE) {
        Err(ConfigError::WatchedFile { reason, .. }) => Ok(reason),
        Err(other) => Ok(other.to_string()),
        Ok(_) => Err("the settings were accepted".into()),
    }
}


fn with(from: &str, to: &str) -> String {
    SHIPPED.replace(from, to)
}


#[test]
fn the_shipped_settings_are_accepted() -> Result<(), Box<dyn Error>> {
    let settings = parse_enrol_settings(SHIPPED, FILE)?;
    assert_eq!(settings.tenants.len(), SHIPPED_TENANTS);
    assert_eq!(settings.rp_id, "ostyr.example.test");
    assert_eq!(settings.tenants.first().map(|entry| entry.tenant.as_str()), Some("acme"));
    Ok(())
}


#[test]
fn two_tenants_on_one_organisation_are_refused() -> Result<(), Box<dyn Error>> {
    let text = with("280000000000000002", "280000000000000001");
    assert_eq!(refusal(&text)?, "two tenants share one organisation");
    Ok(())
}


#[test]
fn a_tenant_listed_twice_is_refused() -> Result<(), Box<dyn Error>> {
    let text = with("globex", "acme");
    assert_eq!(refusal(&text)?, "a tenant is listed twice");
    Ok(())
}


#[test]
fn a_non_ascii_byte_is_refused_before_any_parse() -> Result<(), Box<dyn Error>> {
    let text = with("Ostyr", "Ostyr\u{e9}");
    assert!(refusal(&text)?.contains("only printable ASCII"));
    let carriage = with("rp_name: Ostyr\n", "rp_name: Ostyr\r\n");
    assert!(parse_enrol_settings(&carriage, FILE).is_ok());
    let lone = with("rp_name: Ostyr\n", "rp_name: Ostyr\rx: y\n");
    assert!(refusal(&lone)?.contains("only printable ASCII"));
    Ok(())
}


#[test]
fn yaml_tags_anchors_aliases_escapes_and_blocks_are_refused() -> Result<(), Box<dyn Error>> {
    for text in [
        with("rp_name: Ostyr", "rp_name: !!str Ostyr"),
        with("rp_name: Ostyr", "rp_name: &name Ostyr"),
        with("rp_name: Ostyr", "rp_name: \"Ost\\x79r\""),
        with("rp_name: Ostyr", "rp_name: |\n  Ostyr"),
        with("tenants:\n", "tenants: []\nother:\n"),
    ] {
        assert!(!refusal(&text)?.is_empty(), "{text}");
    }
    Ok(())
}


#[test]
fn an_unknown_key_a_bad_type_and_a_syntax_error_are_refused() -> Result<(), Box<dyn Error>> {
    assert!(!refusal(&format!("{SHIPPED}extra: 1\n"))?.is_empty());
    assert!(!refusal(&with("rp_name: Ostyr", "rp_name: [1]"))?.is_empty());
    assert!(!refusal("tenants: [\n")?.is_empty());
    Ok(())
}


#[test]
fn the_base_url_must_be_a_bare_https_origin() -> Result<(), Box<dyn Error>> {
    for bad in [
        "http://zitadel.example.test",
        "https://zitadel.example.test/path",
        "https://user@zitadel.example.test",
        "zitadel.example.test",
        "https://zitadel.example.test?x=1",
    ] {
        let text = with("https://zitadel.example.test", bad);
        assert_eq!(refusal(&text)?, "zitadel_base_url must be a bare https origin", "{bad}");
    }
    Ok(())
}


#[test]
fn the_relying_party_is_checked() -> Result<(), Box<dyn Error>> {
    assert_eq!(refusal(&with("https://ostyr.example.test", "not a url"))?, "rp_origin is not a URL");
    for text in [
        with("https://ostyr.example.test", "http://ostyr.example.test"),
        with("https://ostyr.example.test", "https://other.example.test"),
        with("https://ostyr.example.test", "https://ostyr.example.test/enrol"),
        with("rp_id: ostyr.example.test", "rp_id: OSTYR.example.test"),
    ] {
        assert_eq!(refusal(&text)?, "rp_id or rp_origin is not an https relying party", "{text}");
    }
    for name in [
        "\"\"",
        "\"Ostyr\\u00e9\"",
        "Ostyr Ostyr Ostyr Ostyr Ostyr Ostyr Ostyr Ostyr Ostyr Ostyr Ostyr Ostyr",
    ] {
        let text = with("rp_name: Ostyr", &format!("rp_name: {name}"));
        assert!(!refusal(&text)?.is_empty(), "{name}");
    }
    let spaced = with("rp_name: Ostyr", "rp_name: Ostyr Passkeys");
    assert!(parse_enrol_settings(&spaced, FILE).is_ok());
    let long = with("rp_name: Ostyr", &format!("rp_name: {}", "o".repeat(OVER_NAME)));
    assert_eq!(refusal(&long)?, "rp_name must be 1 to 64 printable ASCII characters");
    Ok(())
}


#[test]
fn paths_must_be_clean_and_absolute() -> Result<(), Box<dyn Error>> {
    for bad in [
        "relative/pg.yaml",
        "/etc/../pg.yaml",
        "/etc//pg.yaml",
        "/etc/./pg.yaml",
        "/etc/pg.yaml/",
        "/etc/a b.yaml",
    ] {
        let text = with("/etc/ostyr-passkey-enrol/pg.yaml", &format!("\"{bad}\""));
        assert_eq!(
            refusal(&text)?,
            "pg_settings and credential_token_file must be clean absolute paths",
            "{bad}"
        );
    }
    let token = with("/run/secrets/enrol_zitadel_token", "token");
    assert_eq!(refusal(&token)?, "pg_settings and credential_token_file must be clean absolute paths");
    assert!(is_clean_path(Path::new("/a/b")));
    assert!(!is_clean_path(Path::new(&format!("/{}", "a".repeat(OVER_PATH)))));
    Ok(())
}


#[test]
fn the_tenant_list_is_bounded_and_valid() -> Result<(), Box<dyn Error>> {
    let head = with(
        &format!("tenants:\n  - tenant: acme\n    organisation_id: \"280000000000000001\"\n{SECOND_TENANT_LINES}"),
        "tenants:\n",
    );
    assert_eq!(refusal(&head)?, "tenants must hold 1 to 64 entries");
    let many: String = (0..=MAX_TENANTS)
        .map(|index| format!("  - tenant: t{index}\n    organisation_id: \"{}\"\n", FIRST_ORGANISATION + index))
        .collect();
    assert_eq!(refusal(&format!("{head}{many}"))?, "tenants must hold 1 to 64 entries");
    let full: String = (0..MAX_TENANTS)
        .map(|index| format!("  - tenant: t{index}\n    organisation_id: \"{}\"\n", FIRST_ORGANISATION + index))
        .collect();
    assert_eq!(parse_enrol_settings(&format!("{head}{full}"), FILE)?.tenants.len(), MAX_TENANTS);
    for bad in ["-x", "all", "platform", "a b", "x/y"] {
        let text = with("tenant: globex", &format!("tenant: \"{bad}\""));
        assert_eq!(refusal(&text)?, "a tenant is not a valid customer tenant name", "{bad}");
    }
    for bad in ["abc", "\"\"", "\"-1\"", "\"2800000000000000010000000000000000001\""] {
        let text = with("\"280000000000000002\"", bad);
        assert_eq!(refusal(&text)?, "an organisation_id must be digits", "{bad}");
    }
    Ok(())
}


#[test]
fn a_file_is_read_once_capped_and_regular() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path().join(FILE);
    fs::write(&path, SHIPPED)?;
    assert_eq!(load_enrol_settings(&path)?.tenants.len(), SHIPPED_TENANTS);
    let padded = format!("{SHIPPED}{}", " ".repeat(usize::try_from(MAX_SETTINGS_BYTES)?));
    fs::write(&path, padded)?;
    assert!(matches!(load_enrol_settings(&path), Err(ConfigError::TooLarge { .. })));
    assert!(matches!(load_enrol_settings(&dir.path().join("none.yaml")), Err(ConfigError::Io { .. })));
    assert!(load_enrol_settings(dir.path()).is_err());
    Ok(())
}
