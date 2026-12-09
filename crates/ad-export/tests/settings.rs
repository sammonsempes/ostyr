#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::settings::{
    check_entry, is_clean_dn, is_clean_path, is_ldaps_url, load_ad_export_settings, parse_ad_export_settings, refused, validate_settings,
    AdExportSettings, TenantEntry, MAX_SETTINGS_BYTES,
};
use core_config::secret::SecretRef;
use std::error::Error;
use std::fs;
use std::process::Command;
use types::TestResult;


const TWO_TENANTS: usize = 2;


const INTERVAL: u64 = 86_400;


const LONG_HOST_FILL: usize = 250;


const OVER_LABEL: usize = 64;


const LABEL_BYTES: usize = 63;


const TAIL_FIT: usize = 57;


const TAIL_OVER: usize = 58;


const DN_MAX: usize = 512;


const DN_OVER: usize = 513;


const PATH_FIT: usize = 4095;


const PATH_OVER: usize = 4096;


const SOME_INDEX: usize = 3;


const TENANT_LIMIT: usize = 64;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const MARKER: &str = "MARKERPW12345";


const FILE: &str = "settings.yaml";


const EXTRA_TENANTS: usize = 65;


const TOP: [(&str, &str); 5] = [
    ("audit_file", "/var/log/ad-export/audit.log"),
    ("secrets_dir", "/etc/ostyr/secrets"),
    ("age_key_file", "/etc/ostyr/age.key"),
    ("interval_seconds", "86400"),
    ("deadline_seconds", "600"),
];


fn entry_fields(name: &str) -> Vec<(String, String)> {
    [
        ("name", name.to_owned()),
        ("snapshot_file", format!("/var/lib/ostyr/{name}.json")),
        ("ldaps_url", "ldaps://dc1.corp.example:636".to_owned()),
        ("bind_dn", "CN=svc,OU=Service,DC=corp,DC=example".to_owned()),
        ("base_dn", "DC=corp,DC=example".to_owned()),
        ("ca_file", "/etc/ostyr/dc-ca.pem".to_owned()),
        ("bind_password", "sops:ad.enc.yaml#bind.password".to_owned()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


fn entry_text(fields: &[(String, String)]) -> String {
    fields
        .iter()
        .enumerate()
        .map(|(position, (key, value))| format!("  {}{key}: '{value}'\n", if position == 0 { "- " } else { "  " }))
        .collect()
}


fn tenant_with(name: &str, field: &str, value: &str) -> String {
    let fields: Vec<(String, String)> = entry_fields(name)
        .into_iter()
        .map(|(key, current)| if key == field { (key, value.to_owned()) } else { (key, current) })
        .collect();
    entry_text(&fields)
}


fn document(top: &[(&str, &str)], tenants: &str) -> String {
    let head: String = top.iter().map(|(key, value)| format!("{key}: '{value}'\n")).collect();
    format!("{head}tenants:\n{tenants}")
}


fn top_with(field: &str, value: &str) -> Vec<(String, String)> {
    TOP.iter()
        .map(|(key, current)| ((*key).to_owned(), if *key == field { value.to_owned() } else { (*current).to_owned() }))
        .collect()
}


fn top_document(field: &str, value: &str, tenants: &str) -> String {
    let top = top_with(field, value);
    let borrowed: Vec<(&str, &str)> = top.iter().map(|(key, current)| (key.as_str(), current.as_str())).collect();
    document(&borrowed, tenants)
}


fn good_tenant(name: &str) -> String {
    tenant_with(name, "name", name)
}


fn refusal(text: &str) -> Result<String, Box<dyn Error>> {
    match parse_ad_export_settings(text, FILE) {
        Err(error) => Ok(format!("{error}")),
        Ok(_) => Err("the settings were accepted".into()),
    }
}


fn refused_field(field: &str, value: &str, expected: &str) -> TestResult {
    let message = refusal(&document(&TOP, &tenant_with("acme", field, value))).map_err(|error| format!("{field}={value}: {error}"))?;
    assert!(message.contains(expected), "{message}");
    assert!(!message.contains("acme"), "{message}");
    Ok(())
}


#[test]
fn a_good_file_parses() -> TestResult {
    let settings = parse_ad_export_settings(&document(&TOP, &format!("{}{}", good_tenant("acme"), good_tenant("beta"))), FILE)?;
    assert_eq!(settings.tenants.len(), TWO_TENANTS);
    assert_eq!(settings.interval_seconds, INTERVAL);
    assert_eq!(settings.tenants.first().map(|entry| entry.name.as_str()), Some("acme"));
    assert!(refused(FILE, "x").to_string().contains('x'));
    assert!(parse_ad_export_settings(&document(&TOP, &good_tenant("a.b")), FILE).is_ok());
    Ok(())
}


#[test]
fn the_url_grammar_accepts_names_and_addresses() -> TestResult {
    [
        "ldaps://dc1.corp.example",
        "ldaps://dc1.corp.example:636",
        "ldaps://localhost",
        "ldaps://10.0.0.1:65535",
        "ldaps://a-b.c",
    ]
    .iter()
    .for_each(|url| assert!(is_ldaps_url(url), "{url}"));
    Ok(())
}


#[test]
fn the_url_grammar_refuses_every_other_form() -> TestResult {
    let long_host = format!("ldaps://{}.example", "a".repeat(LONG_HOST_FILL));
    let long_label = format!("ldaps://{}.example", "a".repeat(OVER_LABEL));
    let refused_urls = [
        "ldap://dc.example",
        "http://dc.example",
        "LDAPS://dc.example",
        "ldaps://a@b.example/",
        "ldaps://user:pw@b.example",
        "ldaps://dc.example/",
        "ldaps://dc.example/path",
        "ldaps://dc.example?x=1",
        "ldaps:// dc.example",
        "ldaps://dc .example",
        "ldaps://",
        "ldaps://:636",
        "ldaps://[::1]",
        "ldaps://[2001:db8::1]:636",
        "ldaps://[::1",
        "ldaps://[::1]x",
        "ldaps://[::1]:",
        "ldaps://[::1]:0",
        "ldaps://[1.2.3.4]",
        "ldaps://[fe80::1%25e]",
        "ldaps://::1",
        "ldaps://127.1",
        "ldaps://a.1",
        "ldaps://a..b",
        "ldaps://-a.b",
        "ldaps://a-.b",
        "ldaps://a.b.",
        "ldaps://dc.example:0",
        "ldaps://dc.example:65536",
        "ldaps://dc.example:",
        "ldaps://dc.example:01",
        "ldaps://dc.example:6x",
        "ldaps://dc.example:1:2",
        "ldaps://-.example",
        long_host.as_str(),
        long_label.as_str(),
    ];
    refused_urls.iter().for_each(|url| assert!(!is_ldaps_url(url), "{url}"));
    Ok(())
}


#[test]
fn a_two_hundred_fifty_three_byte_host_passes_and_a_longer_one_does_not() -> TestResult {
    let label = "a".repeat(LABEL_BYTES);
    let at_limit = format!("ldaps://{label}.{label}.{label}.{}.com", "b".repeat(TAIL_FIT));
    let over = format!("ldaps://{label}.{label}.{label}.{}.com", "b".repeat(TAIL_OVER));
    assert!(is_ldaps_url(&at_limit));
    assert!(!is_ldaps_url(&over));
    Ok(())
}


#[test]
fn the_dn_grammar_counts_bytes_and_ends() -> TestResult {
    assert!(is_clean_dn(&"a".repeat(DN_MAX)));
    assert!(!is_clean_dn(&"a".repeat(DN_OVER)));
    assert!(!is_clean_dn(""));
    assert!(is_clean_dn("CN=a b,DC=x"));
    assert!(!is_clean_dn(" CN=a"));
    assert!(!is_clean_dn("CN=a "));
    assert!(!is_clean_dn("-CN=a"));
    assert!(!is_clean_dn("CN=a-"));
    assert!(!is_clean_dn("CN=\u{e9}"));
    assert!(!is_clean_dn("CN=a\tb"));
    assert!(!is_clean_dn("CN=a\u{7f}"));
    Ok(())
}


#[test]
fn the_path_grammar_refuses_unclean_paths() -> TestResult {
    assert!(is_clean_path("/etc/ostyr/a.pem"));
    ["relative/a", "/a/../b", "/a/./b", "/a//b", "/a/", "/", "/a b", "/a\u{e9}"]
        .iter()
        .for_each(|path| assert!(!is_clean_path(path), "{path}"));
    assert!(is_clean_path(&format!("/{}", "a".repeat(PATH_FIT))));
    assert!(!is_clean_path(&format!("/{}", "a".repeat(PATH_OVER))));
    Ok(())
}


#[test]
fn every_tenant_field_is_refused_by_name_and_index() -> TestResult {
    refused_field("name", "-x", "settings.tenants[0].name")?;
    refused_field("snapshot_file", "snap.json", "settings.tenants[0].snapshot_file")?;
    refused_field("snapshot_file", "/a/../b.json", "settings.tenants[0].snapshot_file")?;
    refused_field("ldaps_url", "ldap://dc.example", "settings.tenants[0].ldaps_url")?;
    refused_field("bind_dn", " CN=x", "settings.tenants[0].bind_dn")?;
    refused_field("base_dn", "", "settings.tenants[0].base_dn")?;
    refused_field("ca_file", "../ca.pem", "settings.tenants[0].ca_file")?;
    refused_field("bind_password", "vault://x", "settings.tenants[0].bind_password")?;
    refused_field("bind_password", "sops:../x.yaml#k", "settings.tenants[0].bind_password")?;
    refused_field("bind_password", "sops:x.json#k", "settings.tenants[0].bind_password")
}


#[test]
fn a_nul_in_a_name_is_refused() -> TestResult {
    let entry = TenantEntry {
        name: "a\0b".to_owned(),
        snapshot_file: "/var/lib/ostyr/a.json".to_owned(),
        ldaps_url: "ldaps://dc.example".to_owned(),
        bind_dn: "CN=a".to_owned(),
        base_dn: "DC=a".to_owned(),
        ca_file: "/a.pem".to_owned(),
        bind_password: SecretRef("sops:a.yaml#k".to_owned()),
    };
    assert!(check_entry(&entry, SOME_INDEX, FILE).is_err());
    Ok(())
}


#[test]
fn the_index_names_the_failing_entry() -> TestResult {
    let tenants = format!("{}{}", good_tenant("acme"), tenant_with("beta", "ldaps_url", "ldaps://h/"));
    let message = refusal(&document(&TOP, &tenants))?;
    assert!(message.contains("settings.tenants[1].ldaps_url"), "{message}");
    Ok(())
}


#[test]
fn an_inline_password_is_refused_without_echoing_it() -> TestResult {
    let message = refusal(&document(&TOP, &tenant_with("acme", "bind_password", MARKER)))?;
    assert!(message.contains("takes a reference"), "{message}");
    assert!(!message.contains(MARKER), "{message}");
    let empty = refusal(&document(&TOP, &tenant_with("acme", "bind_password", "")))?;
    assert!(!empty.contains(MARKER));
    let error = parse_ad_export_settings(&document(&TOP, &tenant_with("acme", "bind_password", MARKER)), FILE).err();
    assert!(!format!("{error:?}").contains(MARKER));
    Ok(())
}


#[test]
fn top_level_fields_are_checked() -> TestResult {
    let tenants = good_tenant("acme");
    ["audit_file", "secrets_dir", "age_key_file"].iter().try_for_each(|field| -> TestResult {
        let message = refusal(&top_document(field, "relative", &tenants))?;
        assert!(message.contains(&format!("settings.{field}")), "{message}");
        Ok(())
    })?;
    ["3599", "86401"].iter().try_for_each(|value| -> TestResult {
        assert!(refusal(&top_document("interval_seconds", value, &tenants))?.contains("interval_seconds"));
        Ok(())
    })?;
    ["0", "601"].iter().try_for_each(|value| -> TestResult {
        assert!(refusal(&top_document("deadline_seconds", value, &tenants))?.contains("deadline_seconds"));
        Ok(())
    })?;
    parse_ad_export_settings(&top_document("interval_seconds", "86400", &tenants), FILE)?;
    parse_ad_export_settings(&top_document("deadline_seconds", "1", &tenants), FILE)?;
    Ok(())
}


#[test]
fn the_tenant_count_is_bounded() -> TestResult {
    let empty = AdExportSettings {
        audit_file: "/a".to_owned(),
        secrets_dir: "/b".to_owned(),
        age_key_file: "/c".to_owned(),
        interval_seconds: INTERVAL,
        deadline_seconds: 1,
        tenants: Vec::new(),
    };
    assert!(validate_settings(&empty, FILE).is_err());
    let many: String = (0..EXTRA_TENANTS).map(|i| good_tenant(&format!("t{i}"))).collect();
    assert!(refusal(&document(&TOP, &many))?.contains("1 to 64"));
    let limit: String = (0..EXTRA_TENANTS - 1).map(|i| good_tenant(&format!("t{i}"))).collect();
    assert_eq!(parse_ad_export_settings(&document(&TOP, &limit), FILE)?.tenants.len(), TENANT_LIMIT);
    Ok(())
}


#[test]
fn names_and_snapshots_are_unique() -> TestResult {
    let twice = format!("{}{}", good_tenant("acme"), good_tenant("acme"));
    assert!(refusal(&document(&TOP, &twice))?.contains("name twice"));
    let shared = format!(
        "{}{}",
        good_tenant("acme"),
        tenant_with("beta", "snapshot_file", "/var/lib/ostyr/acme.json")
    );
    assert!(refusal(&document(&TOP, &shared))?.contains("snapshot_file twice"));
    Ok(())
}


fn snapshot_refusal(path: &str, file: &str) -> Result<String, Box<dyn Error>> {
    match parse_ad_export_settings(&document(&TOP, &tenant_with("acme", "snapshot_file", path)), file) {
        Err(error) => Ok(error.to_string()),
        Ok(_) => Err("the settings were accepted".into()),
    }
}


#[test]
fn a_snapshot_never_overwrites_another_file() -> TestResult {
    ["/etc/ostyr/dc-ca.pem", "/var/log/ad-export/audit.log", "/etc/ostyr/age.key"]
        .iter()
        .try_for_each(|path| -> TestResult {
            assert!(snapshot_refusal(path, FILE)?.contains("also a ca_file"));
            Ok(())
        })?;
    assert!(snapshot_refusal("/etc/ostyr/settings.yaml", "/etc/ostyr/settings.yaml")?.contains("also a ca_file"));
    Ok(())
}


#[test]
fn unknown_keys_and_yaml_features_are_refused() -> TestResult {
    let good = document(&TOP, &good_tenant("acme"));
    assert!(refusal(&format!("{good}extra: 'x'\n")).is_ok());
    assert!(refusal(&good.replace("deadline_seconds", "deadline_secs")).is_ok());
    assert!(refusal(&format!("a: &x 1\n{good}")).is_ok());
    assert!(refusal(&format!("{good}b: *x\n")).is_ok());
    assert!(refusal(&format!("<<: 1\n{good}")).is_ok());
    assert!(refusal(&format!("!!str a: 1\n{good}")).is_ok());
    assert!(refusal(&format!("a: |\n  x\n{good}")).is_ok());
    assert!(refusal(&format!("a: \"x\\n\"\n{good}")).is_ok());
    assert!(refusal(&format!("a: [1]\n{good}")).is_ok());
    assert!(refusal(&good.replace("acme", "ac\u{e9}")).is_ok());
    assert!(refusal(&good.replace("acme", "ac\tme")).is_ok());
    assert!(refusal("x: [").is_ok());
    Ok(())
}


#[test]
fn the_file_is_read_through_one_capped_regular_open() -> TestResult {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = directory.path().join(FILE);
    fs::write(&path, document(&TOP, &good_tenant("acme")))?;
    assert_eq!(load_ad_export_settings(&path)?.tenants.len(), 1);
    let link = directory.path().join("link.yaml");
    std::os::unix::fs::symlink(&path, &link)?;
    assert_eq!(load_ad_export_settings(&link)?.tenants.len(), 1);
    assert!(load_ad_export_settings(directory.path()).is_err());
    assert!(load_ad_export_settings(&directory.path().join("missing.yaml")).is_err());
    let fifo = directory.path().join("fifo.yaml");
    assert!(Command::new("/usr/bin/mkfifo").arg(&fifo).status()?.success());
    assert!(load_ad_export_settings(&fifo).is_err());
    let big = directory.path().join("big.yaml");
    fs::File::create(&big)?.set_len(MAX_SETTINGS_BYTES + 1)?;
    assert!(load_ad_export_settings(&big).is_err());
    let invalid = directory.path().join("bad.yaml");
    fs::write(&invalid, NOT_UTF8)?;
    assert!(load_ad_export_settings(&invalid).is_err());
    Ok(())
}


#[test]
fn a_bracketed_ipv6_url_is_refused_at_load() -> TestResult {
    refused_field("ldaps_url", "ldaps://[::1]:636", "settings.tenants[0].ldaps_url")
}


const SIX_TENANTS: usize = 6;


const EXACT_DEADLINE: &str = "565";


const OVER_DEADLINE: &str = "566";


fn six_tenants_at(deadline: &str) -> String {
    let tenants: String = (0..SIX_TENANTS).map(|i| good_tenant(&format!("t{i}"))).collect();
    top_document("deadline_seconds", deadline, &tenants).replace("86400", "3600")
}


#[test]
fn the_round_bound_is_tenants_times_sops_deadline_plus_deadline_plus_grace() -> TestResult {
    assert_eq!(
        parse_ad_export_settings(&six_tenants_at(EXACT_DEADLINE), FILE)?.tenants.len(),
        SIX_TENANTS
    );
    let text = refusal(&six_tenants_at(OVER_DEADLINE))?;
    assert!(text.contains("settings.deadline_seconds"));
    assert!(text.contains("6 tenants"));
    assert!(text.contains("settings.interval_seconds"));
    Ok(())
}
