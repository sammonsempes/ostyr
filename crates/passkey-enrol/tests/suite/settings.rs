use crate::support::{write_secret, ENROL_PAT, ENROL_USER};
use core_config::error::ConfigError;
use passkey_enrol::settings::{
    enrol_state, is_clean_path, load_enrol_settings, parse_enrol_settings, path_text, zitadel_origin, MAX_SETTINGS_BYTES, MAX_SIGN_IN_URL_CHARS,
    MAX_TENANTS,
};
use std::error::Error;
use std::fs;
use std::path::Path;
use tempfile::tempdir;


pub const SHIPPED: &str = include_str!("../../examples/enrol.yaml");


const SHIPPED_TENANTS: usize = 2;


const OVER_NAME: usize = 65;


const MAX_SIGN_IN_URL: usize = 300;


const OVER_PATH: usize = 300;


const FIRST_ORGANISATION: usize = 1000;


const FILE: &str = "enrol.yaml";


#[cfg(unix)]
const GROUP_READABLE: u32 = 0o644;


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
            "pg_settings, credential_token_file and ca_file must be clean absolute paths",
            "{bad}"
        );
    }
    let token = with("/run/secrets/enrol_zitadel_token", "token");
    assert_eq!(
        refusal(&token)?,
        "pg_settings, credential_token_file and ca_file must be clean absolute paths"
    );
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


pub fn shipped_in(dir: &Path) -> Result<String, Box<dyn Error>> {
    let token = dir.join("token");
    write_secret(&token, b"enrol-token")?;
    let recorded = dir.join("recorded.yaml");
    fs::write(&recorded, format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: {ENROL_PAT}\n"))?;
    Ok(with("/run/secrets/enrol_zitadel_token", &token.display().to_string())
        .replace("/etc/ostyr-passkey-enrol/zitadel-login.yaml", &recorded.display().to_string()))
}


#[test]
fn a_file_is_read_once_capped_and_regular() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path().join(FILE);
    let text = shipped_in(dir.path())?;
    fs::write(&path, &text)?;
    assert_eq!(load_enrol_settings(&path)?.tenants.len(), SHIPPED_TENANTS);
    let padded = format!("{text}{}", " ".repeat(usize::try_from(MAX_SETTINGS_BYTES)?));
    fs::write(&path, padded)?;
    assert!(matches!(load_enrol_settings(&path), Err(ConfigError::TooLarge { .. })));
    assert!(matches!(load_enrol_settings(&dir.path().join("none.yaml")), Err(ConfigError::Io { .. })));
    assert!(load_enrol_settings(dir.path()).is_err());
    Ok(())
}


#[test]
fn a_token_file_under_proc_sys_or_dev_is_refused_by_name() -> Result<(), Box<dyn Error>> {
    for bad in ["/proc/self/environ", "/proc/1/cmdline", "/sys/kernel/notes", "/dev/null", "/dev/stdin"] {
        let text = with("/run/secrets/enrol_zitadel_token", bad);
        assert_eq!(refusal(&text)?, "credential_token_file must not be under /proc, /sys or /dev", "{bad}");
    }
    for fine in ["/procure/token", "/run/dev/token", "/system/token"] {
        assert!(
            parse_enrol_settings(&with("/run/secrets/enrol_zitadel_token", fine), FILE).is_ok(),
            "{fine}"
        );
    }
    Ok(())
}


#[test]
#[cfg(unix)]
fn a_token_file_is_judged_on_the_opened_handle_at_load() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path().join(FILE);
    let token = dir.path().join("token");
    let reason = "credential_token_file is not a private regular file with a token";
    let rejected = |file: &Path| -> Result<bool, Box<dyn Error>> {
        match load_enrol_settings(file) {
            Err(ConfigError::WatchedFile { reason: found, .. }) => Ok(found == reason),
            other => Err(format!("not refused by name: {other:?}").into()),
        }
    };
    fs::write(&path, shipped_in(dir.path())?)?;
    assert!(load_enrol_settings(&path).is_ok());
    fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(GROUP_READABLE))?;
    assert!(rejected(&path)?, "mode 0644");
    fs::remove_file(&token)?;
    assert!(rejected(&path)?, "missing");
    let status = std::process::Command::new("mkfifo").arg(&token).status()?;
    assert!(status.success());
    assert!(rejected(&path)?, "fifo");
    fs::remove_file(&token)?;
    let target = dir.path().join("real-token");
    write_secret(&target, b"enrol-token")?;
    std::os::unix::fs::symlink(&target, &token)?;
    assert!(rejected(&path)?, "symlink");
    fs::remove_file(&token)?;
    write_secret(&token, b"")?;
    assert!(rejected(&path)?, "empty");
    Ok(())
}


#[test]
fn the_ca_file_is_optional_clean_and_start_only_state() -> Result<(), Box<dyn Error>> {
    let shipped = parse_enrol_settings(SHIPPED, FILE)?;
    assert_eq!(shipped.ca_file.as_deref(), Some(Path::new("/etc/ostyr-passkey-enrol/zitadel-ca.pem")));
    let without = parse_enrol_settings(&with("ca_file: /etc/ostyr-passkey-enrol/zitadel-ca.pem\n", ""), FILE)?;
    assert!(without.ca_file.is_none());
    for bad in ["zitadel-ca.pem", "/etc/../ca.pem", "/etc/ca.pem/", "/etc/my ca.pem"] {
        let text = with("/etc/ostyr-passkey-enrol/zitadel-ca.pem", bad);
        assert_eq!(
            refusal(&text)?,
            "pg_settings, credential_token_file and ca_file must be clean absolute paths",
            "{bad}"
        );
    }
    assert_eq!(
        enrol_state(&shipped).get("ca_file").map(String::as_str),
        Some("/etc/ostyr-passkey-enrol/zitadel-ca.pem")
    );
    assert_eq!(enrol_state(&without).get("ca_file").map(String::as_str), Some(""));
    assert_eq!(path_text(None), "");
    assert_eq!(
        enrol_state(&shipped).get("tenants").map(String::as_str),
        Some("acme=280000000000000001,globex=280000000000000002")
    );
    Ok(())
}


#[test]
fn the_zitadel_origin_is_the_bare_origin_and_never_the_raw_text() -> Result<(), Box<dyn Error>> {
    let slash = parse_enrol_settings(&with("https://zitadel.example.test\n", "https://zitadel.example.test/\n"), FILE)?;
    assert_eq!(slash.zitadel_base_url, "https://zitadel.example.test/");
    assert_eq!(zitadel_origin(&slash)?, "https://zitadel.example.test");
    let mut bad = slash.clone();
    bad.zitadel_base_url = "https://zitadel.example.test/path".to_owned();
    assert!(zitadel_origin(&bad).is_err());
    Ok(())
}


#[test]
fn the_recorded_ids_file_is_required_clean_and_never_under_proc_sys_or_dev() -> Result<(), Box<dyn Error>> {
    let shipped = parse_enrol_settings(SHIPPED, FILE)?;
    assert_eq!(shipped.recorded_ids_file, Path::new("/etc/ostyr-passkey-enrol/zitadel-login.yaml"));
    assert_eq!(
        enrol_state(&shipped).get("recorded_ids_file").map(String::as_str),
        Some("/etc/ostyr-passkey-enrol/zitadel-login.yaml")
    );
    let without = with("recorded_ids_file: /etc/ostyr-passkey-enrol/zitadel-login.yaml\n", "");
    assert!(parse_enrol_settings(&without, FILE).is_err());
    for bad in ["zitadel-login.yaml", "/etc/../x.yaml", "/etc/x.yaml/", "/etc/my x.yaml", "/etc//x.yaml"] {
        let text = with("/etc/ostyr-passkey-enrol/zitadel-login.yaml", bad);
        assert_eq!(refusal(&text)?, "recorded_ids_file must be a clean absolute path", "{bad}");
    }
    for bad in ["/proc/self/environ", "/sys/kernel/notes", "/dev/null"] {
        let text = with("/etc/ostyr-passkey-enrol/zitadel-login.yaml", bad);
        assert_eq!(refusal(&text)?, "recorded_ids_file must not be under /proc, /sys or /dev", "{bad}");
    }
    Ok(())
}


pub fn with_sign_in(url: &str) -> String {
    with("rp_name: Ostyr\n", &format!("rp_name: Ostyr\nsign_in_url: {url}\n"))
}


#[test]
fn the_sign_in_url_is_optional_and_kept_as_written() -> Result<(), Box<dyn Error>> {
    let without = parse_enrol_settings(SHIPPED, FILE)?;
    assert_eq!(without.sign_in_url, None);
    assert_eq!(enrol_state(&without).get("sign_in_url").map(String::as_str), Some(""));
    for good in [
        "https://ostyr.example.test/login",
        "https://ostyr.example.test:9443/login",
        "https://ostyr.example.test:1/login",
        "https://ostyr.example.test:65535/login",
    ] {
        let settings = parse_enrol_settings(&with_sign_in(good), FILE)?;
        assert_eq!(settings.sign_in_url.as_deref(), Some(good));
        assert_eq!(enrol_state(&settings).get("sign_in_url").map(String::as_str), Some(good));
    }
    Ok(())
}


#[test]
fn a_sign_in_url_of_any_other_form_is_refused_by_name() -> Result<(), Box<dyn Error>> {
    for bad in [
        "\"\"",
        "http://ostyr.example.test/login",
        "HTTPS://ostyr.example.test/login",
        "javascript:alert(1)//ostyr.example.test/login",
        "https://other.example.test/login",
        "https://ostyr.example.test.evil.test/login",
        "https://evil.ostyr.example.test/login",
        "https://evilostyr.example.test/login",
        "https://OSTYR.example.test/login",
        "https://user@ostyr.example.test/login",
        "https://ostyr.example.test@evil.test/login",
        "https://ostyr.example.test:9443@evil.test/login",
        "https://ostyr.example.test",
        "https://ostyr.example.test/",
        "https://ostyr.example.test/login/",
        "https://ostyr.example.test/login/x",
        "https://ostyr.example.test/x/login",
        "https://ostyr.example.test//login",
        "https://ostyr.example.test/../login",
        "https://ostyr.example.test/login?next=x",
        "\"https://ostyr.example.test/login#x\"",
        "https://ostyr.example.test?/login",
        "\"https://ostyr.example.test#/login\"",
        "'https://ostyr.example.test\" onclick=\"x\"/login'",
        "https://ostyr.example.test\"/login",
        "https://ostyr.example.test<b>/login",
        "https://ostyr.example.test:/login",
        "https://ostyr.example.test:0/login",
        "https://ostyr.example.test:09443/login",
        "https://ostyr.example.test:+443/login",
        "https://ostyr.example.test:65536/login",
        "https://ostyr.example.test:009443/login",
        "https://ostyr.example.test:94a3/login",
        "https://ostyr.example.test:9443:9443/login",
        "https://ostyr.example.test9443/login",
    ] {
        let reason = refusal(&with_sign_in(bad))?;
        assert_eq!(
            reason, "sign_in_url must be https, the rp_id host, an optional port and the path /login, at most 300 characters",
            "{bad}"
        );
    }
    Ok(())
}


#[test]
fn a_sign_in_url_holds_at_most_300_characters() -> Result<(), Box<dyn Error>> {
    let fixed = "https:///login".len();
    for (length, fits) in [(MAX_SIGN_IN_URL, true), (MAX_SIGN_IN_URL + 1, false)] {
        let host = "a".repeat(length - fixed);
        let text = with_sign_in(&format!("https://{host}/login")).replace("ostyr.example.test", &host);
        assert_eq!(parse_enrol_settings(&text, FILE).is_ok(), fits, "{length}");
    }
    assert_eq!(MAX_SIGN_IN_URL_CHARS, MAX_SIGN_IN_URL);
    Ok(())
}
