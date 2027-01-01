use crate::common::{deployment_of, entry, file_of, refusal, wave_of, with, EXAMPLE};
use crate::types::TestResult;
use agent_command::action::{
    valid_apt_package, valid_apt_version, valid_service_name, valid_winget_id, valid_winget_version, validate_deploy_package,
};
use agent_command::deploy::{MAX_APT_PACKAGE_BYTES, MAX_DEPLOY_VERSION_BYTES, MAX_SERVICE_BYTES, MAX_WINGET_ID_BYTES};
use agent_command::model::PackageManager;
use patch_rollout::deploy_file::{deployments_state, parse_deployments};
use patch_rollout::types::DeploymentFile;
use patch_rollout::{valid_deployment_name, MAX_DEPLOYMENT_NAME_BYTES};
use sha2::{Digest, Sha256};
use siem_ingest::identity::MAX_AGENT_ID_BYTES;
use std::io;


const NAME_BYTES: usize = 64;


const EXAMPLE_KEYS: usize = 4;


const WINGET_PREFIX_BYTES: usize = 2;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const MARKER: &str = "zq7marker";


const FIRST_DIGEST: &str = "2c6cb94c433f77ae4e51bf13948b5ca8efc773ed4bc573762dc5a28cc4797b42";


const SECOND_DIGEST: &str = "1394c8dc94c250cd2d4929a962d63d31364be6e7d15b877532169a132e2069b5";


fn digests(text: &str) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let file = parse_deployments(text.as_bytes())?;
    Ok((
        file.file_digest.clone(),
        entry(&file, 0)?.entry_digest.clone(),
        entry(&file, 1)?.entry_digest.clone(),
    ))
}


fn with_device(device: &str) -> Result<String, io::Error> {
    with("          - PC01", &format!("          - {device}"))
}


fn state_value(file: &DeploymentFile, key: &str) -> Option<String> {
    deployments_state(&Some(file.clone())).get(key).cloned()
}


#[test]
fn the_example_file_loads_with_every_value() -> TestResult {
    let file = parse_deployments(EXAMPLE.as_bytes())?;
    assert_eq!(file.tenant, "acme");
    assert_eq!(file.file_digest, format!("{:x}", Sha256::digest(EXAMPLE.as_bytes())));
    let first = entry(&file, 0)?;
    let second = entry(&file, 1)?;
    assert_eq!((first.tenant.as_str(), first.manager), ("acme", PackageManager::Apt));
    assert_eq!(
        (
            second.manager,
            second.service.as_deref(),
            second.settle_seconds,
            second.stop_after_failures
        ),
        (PackageManager::Winget, None, 0, 0)
    );
    assert_eq!(second.waves.first().map(|wave| wave.soak_seconds), Some(0));
    let state = deployments_state(&Some(file.clone()));
    assert_eq!(state.len(), EXAMPLE_KEYS);
    assert_eq!(state.get("tenant").map(String::as_str), Some("acme"));
    assert_eq!(state.keys().next(), Some(&format!("bytes_sha256.{}", file.file_digest)));
    assert_eq!(
        state.get("deployments.nginx-security").cloned(),
        Some(format!(
            "entry_sha256={FIRST_DIGEST} manager=apt package=nginx version=1.26.3-3+deb13u1 service=nginx.service settle_seconds=30 \
             stop_after_failures=1\nwaves:\ndevices=pilot-1,pilot-2 soak_seconds=3600\ndevices=srv-1,srv-2,srv-3 soak_seconds=0\n"
        ))
    );
    assert_eq!(
        state.get("deployments.7zip").cloned(),
        Some(format!(
            "entry_sha256={SECOND_DIGEST} manager=winget package=7zip.7zip version=24.09 service=- settle_seconds=0 stop_after_failures=0\n\
             waves:\ndevices=PC01 soak_seconds=0\n"
        ))
    );
    assert!(deployments_state(&None).is_empty());
    Ok(())
}


#[test]
fn an_edit_of_one_entry_changes_its_digest_only() -> TestResult {
    let (file, first, second) = digests(EXAMPLE)?;
    let edits = [
        ("name: nginx-security", "name: nginx-securitz"),
        ("package: nginx", "package: nginy"),
        ("3+deb13u1", "3+deb13u2"),
        ("service: nginx.service", "service: nginx.servicf"),
        ("    service: nginx.service\n", ""),
        ("settle_seconds: 30", "settle_seconds: 31"),
        ("stop_after_failures: 1", "stop_after_failures: 2"),
        ("soak_seconds: 3600", "soak_seconds: 3601"),
        ("- pilot-2", "- pilot-3"),
        ("          - srv-1\n", ""),
    ];
    for (from, to) in edits {
        let (edited_file, edited_first, edited_second) = digests(&with(from, to)?)?;
        assert_ne!(edited_file, file, "{from}");
        assert_ne!(edited_first, first, "{from}");
        assert_eq!(edited_second, second, "{from}");
    }
    let (_, untouched, manager) = digests(&with("manager: winget\n    package: 7zip.7zip", "manager: apt\n    package: 7zip.7zip")?)?;
    assert_eq!(untouched, first);
    assert_ne!(manager, second);
    Ok(())
}


#[test]
fn a_device_moved_to_another_wave_is_another_entry() -> TestResult {
    let split = |left: &str, right: &str| format!("      - devices:\n{left}      - devices:\n{right}");
    let one = split("          - a1\n", "          - a2\n          - \"0\"\n          - a3\n");
    let other = split("          - a1\n          - \"0\"\n          - a2\n", "          - a3\n");
    let first = parse_deployments(file_of(&[deployment_of("a", &[one])]).as_bytes())?;
    let second = parse_deployments(file_of(&[deployment_of("a", &[other])]).as_bytes())?;
    assert_ne!(entry(&first, 0)?.entry_digest, entry(&second, 0)?.entry_digest);
    Ok(())
}


#[test]
fn a_change_of_layout_changes_the_file_digest_and_no_entry_digest() -> TestResult {
    let (file, first, second) = digests(EXAMPLE)?;
    let (spaced_file, spaced_first, spaced_second) = digests(&format!("{EXAMPLE}\n"))?;
    assert_ne!(spaced_file, file);
    assert_eq!((&spaced_first, &spaced_second), (&first, &second));
    let (_, crlf_first, crlf_second) = digests(&EXAMPLE.replace('\n', "\r\n"))?;
    assert_eq!((crlf_first, crlf_second), (first, second));
    Ok(())
}


#[test]
fn a_changed_byte_changes_the_reload_state() -> TestResult {
    let file = parse_deployments(EXAMPLE.as_bytes())?;
    let spaced = parse_deployments(format!("{EXAMPLE}\n").as_bytes())?;
    let key = format!("bytes_sha256.{}", file.file_digest);
    assert!(state_value(&file, &key).is_some());
    assert_eq!(state_value(&spaced, &key), None);
    Ok(())
}


#[test]
fn the_name_grammar_is_exported_and_stops_at_64_bytes() -> TestResult {
    assert_eq!(MAX_DEPLOYMENT_NAME_BYTES, NAME_BYTES);
    for good in ["a", "7zip", "a-", "nginx-security", "a".repeat(NAME_BYTES).as_str()] {
        assert!(valid_deployment_name(good), "{good}");
    }
    for bad in [
        "",
        "-a",
        "A",
        "aB",
        "a.b",
        "a_b",
        "a b",
        "a/b",
        "..",
        "\u{e9}",
        "a\n",
        "a".repeat(NAME_BYTES + 1).as_str(),
    ] {
        assert!(!valid_deployment_name(bad), "{bad}");
    }
    Ok(())
}


#[test]
fn a_name_outside_the_grammar_or_repeated_refuses_the_file() -> TestResult {
    for bad in ["Nginx", "-nginx", "a.b", "\"\"", &"a".repeat(NAME_BYTES + 1)] {
        assert!(
            refusal(&with("name: nginx-security", &format!("name: {bad}"))?)?.ends_with("deployments[0]: bad_name"),
            "{bad}"
        );
    }
    assert!(refusal(&with("name: 7zip", "name: nginx-security")?)?.ends_with("deployments[1]: duplicate_name"));
    Ok(())
}


#[test]
fn a_device_outside_the_gateway_grammar_refuses_the_file() -> TestResult {
    for bad in [
        "pc01.corp",
        "pc01:x",
        "\"-x\"",
        "-x",
        "\"\"",
        "\"pc 01\"",
        "pc/01",
        &"a".repeat(MAX_AGENT_ID_BYTES + 1),
    ] {
        assert!(refusal(&with_device(bad)?)?.ends_with("deployments[1]: waves[0]: bad_device"), "{bad}");
    }
    for good in ["pc_01", "x-", &"a".repeat(MAX_AGENT_ID_BYTES)] {
        assert!(parse_deployments(with_device(good)?.as_bytes()).is_ok(), "{good}");
    }
    Ok(())
}


#[test]
fn a_device_twice_in_a_deployment_is_refused_whatever_its_case() -> TestResult {
    let twice = |second: &str| with("          - srv-2\n", &format!("          - {second}\n"));
    assert!(refusal(&twice("srv-1")?)?.ends_with("deployments[0]: waves[1]: duplicate_device"));
    assert!(refusal(&twice("SRV-1")?)?.ends_with("deployments[0]: waves[1]: duplicate_device"));
    assert!(refusal(&twice("pilot-1")?)?.ends_with("deployments[0]: waves[1]: duplicate_device"));
    assert!(refusal(&twice("Pilot-1")?)?.ends_with("deployments[0]: waves[1]: duplicate_device"));
    assert!(parse_deployments(with_device("srv-1")?.as_bytes()).is_ok());
    Ok(())
}


#[test]
fn a_plain_scalar_that_is_not_a_string_refuses_the_file() -> TestResult {
    for bare in ["1.10", "123", "0x41", "1e3", "0o17", "1_000", "true", "no", "y", "null", "~", "", ".inf"] {
        let version = refusal(&with("version: \"24.09\"", &format!("version: {bare}"))?)?;
        assert!(version.contains("deployments[1].version: "), "{bare}: {version}");
        let package = refusal(&with("package: nginx", &format!("package: {bare}"))?)?;
        assert!(package.contains("deployments[0].package: "), "{bare}: {package}");
        let device = refusal(&with_device(bare)?)?;
        assert!(device.contains("deployments[1].waves[0].devices[0]: "), "{bare}: {device}");
        let service = refusal(&with("service: nginx.service", &format!("service: {bare}"))?)?;
        assert!(service.contains("deployments[0].service: "), "{bare}: {service}");
        let name = refusal(&with("name: 7zip", &format!("name: {bare}"))?)?;
        assert!(name.contains("deployments[1].name: "), "{bare}: {name}");
        let tenant = refusal(&with("tenant: acme", &format!("tenant: {bare}"))?)?;
        assert!(tenant.contains("tenant: the document"), "{bare}: {tenant}");
    }
    for quoted in ["\"123\"", "'1e3'", "\"0x41\"", "\"no\""] {
        assert!(parse_deployments(with_device(quoted)?.as_bytes()).is_ok(), "{quoted}");
    }
    Ok(())
}


#[test]
fn a_scalar_on_two_lines_never_passes_a_grammar() -> TestResult {
    assert!(refusal(&with("package: nginx\n", "package: nginx\n      evil\n")?)?.ends_with("the deploy package name is invalid"));
    assert!(refusal(&with("package: nginx\n", "package: \"nginx\n      evil\"\n")?)?.ends_with("the deploy package name is invalid"));
    assert!(refusal(&with("version: \"24.09\"", "version: 1.0 evil")?)?.ends_with("the deploy version is invalid"));
    assert!(refusal(&with("          - PC01", "          - PC01\n            evil")?)?.ends_with("bad_device"));
    Ok(())
}


#[test]
fn every_agent_validator_decides_the_file() -> TestResult {
    let apt = [
        "nginx".to_owned(),
        "n".to_owned(),
        "nginx-".to_owned(),
        "Nginx".to_owned(),
        "libstdc++6".to_owned(),
        "a".repeat(MAX_APT_PACKAGE_BYTES),
        "a".repeat(MAX_APT_PACKAGE_BYTES + 1),
    ];
    for package in apt {
        let parsed = parse_deployments(with("package: nginx", &format!("package: \"{package}\""))?.as_bytes());
        assert_eq!(parsed.is_ok(), valid_apt_package(&package), "{package}");
    }
    let winget = [
        "7zip.7zip".to_owned(),
        "7zip".to_owned(),
        "a.b.c.d".to_owned(),
        "a.b.c.d.e".to_owned(),
        "a.-b".to_owned(),
        format!("a.{}", "b".repeat(MAX_WINGET_ID_BYTES - WINGET_PREFIX_BYTES)),
        format!("a.{}", "b".repeat(MAX_WINGET_ID_BYTES - 1)),
    ];
    for package in winget {
        let parsed = parse_deployments(with("package: 7zip.7zip", &format!("package: \"{package}\""))?.as_bytes());
        assert_eq!(parsed.is_ok(), valid_winget_id(&package), "{package}");
    }
    let versions = [
        "1.0".to_owned(),
        "latest".to_owned(),
        "v1".to_owned(),
        "1.0-".to_owned(),
        "2:1.0".to_owned(),
        "1.0 evil".to_owned(),
        "1".repeat(MAX_DEPLOY_VERSION_BYTES),
        "1".repeat(MAX_DEPLOY_VERSION_BYTES + 1),
    ];
    for version in versions {
        let on_apt = parse_deployments(with("version: 1.26.3-3+deb13u1", &format!("version: \"{version}\""))?.as_bytes());
        assert_eq!(on_apt.is_ok(), valid_apt_version(&version), "{version}");
        let on_winget = parse_deployments(with("version: \"24.09\"", &format!("version: \"{version}\""))?.as_bytes());
        assert_eq!(on_winget.is_ok(), valid_winget_version(&version), "{version}");
    }
    let services = [
        "ssh".to_owned(),
        "getty@tty1".to_owned(),
        "-".to_owned(),
        "a b".to_owned(),
        "a".repeat(MAX_SERVICE_BYTES),
        "a".repeat(MAX_SERVICE_BYTES + 1),
    ];
    for service in services {
        let parsed = parse_deployments(with("service: nginx.service", &format!("service: \"{service}\""))?.as_bytes());
        assert_eq!(parsed.is_ok(), valid_service_name(&service), "{service}");
    }
    Ok(())
}


#[test]
fn a_winget_id_with_a_plus_loads() -> TestResult {
    parse_deployments(with("package: 7zip.7zip", "package: \"Notepad++.Notepad++\"")?.as_bytes())?;
    Ok(())
}


#[test]
fn a_validator_refusal_is_the_validators_own_text() -> TestResult {
    let cases = [
        ("package: nginx", "package: nginx-", ("nginx-", "1", None)),
        ("version: 1.26.3-3+deb13u1", "version: latest", ("nginx", "latest", None)),
        ("service: nginx.service", "service: a/b", ("nginx", "1", Some("a/b"))),
    ];
    for (from, to, (package, version, service)) in cases {
        let expected = validate_deploy_package(PackageManager::Apt, package, version, service, 0)
            .err()
            .ok_or("accepted")?
            .to_string();
        assert!(refusal(&with(from, to)?)?.ends_with(&format!("deployments[0]: {expected}")), "{to}");
    }
    Ok(())
}


#[test]
fn a_tenant_outside_the_grammar_refuses_the_file() -> TestResult {
    for bad in ["a.b", "\"-a\"", "\"a b\"", "\"\"", &"a".repeat(NAME_BYTES + 1)] {
        assert!(
            refusal(&with("tenant: acme", &format!("tenant: {bad}"))?)?.ends_with("bad_tenant"),
            "{bad}"
        );
    }
    assert!(parse_deployments(with("tenant: acme", &format!("tenant: {}", "a".repeat(NAME_BYTES)))?.as_bytes()).is_ok());
    Ok(())
}


#[test]
fn an_empty_or_missing_list_refuses_the_file_by_name() -> TestResult {
    assert!(refusal("tenant: acme\ndeployments:\n")?.ends_with("refused: no_deployment"));
    let (kept, _) = EXAMPLE.split_once("\n      - devices:\n          - PC01").ok_or("no wave")?;
    assert!(refusal(kept)?.ends_with("deployments[1]: no_wave"));
    assert!(refusal(&with("\n          - PC01", "")?)?.ends_with("deployments[1]: waves[0]: empty_wave"));
    assert!(refusal(&with("\n          - PC01", " []")?)?.contains("flow collections are not allowed"));
    assert!(refusal("tenant: acme\n")?.ends_with("the document is not a valid deployment file"));
    assert!(refusal("")?.ends_with("the document is not a valid deployment file"));
    Ok(())
}


#[test]
fn every_yaml_feature_that_hides_text_is_refused() -> TestResult {
    let cases = [
        ("package: nginx", "package: !!str nginx", "tags are not allowed"),
        ("package: nginx", "package: &a nginx", "anchors, aliases and merge keys are not allowed"),
        ("version: 1.26.3-3+deb13u1", "version: *a", "the document is not a valid deployment file"),
        ("package: nginx", "package: \"\\x6eginx\"", "escapes are not allowed"),
        ("package: nginx", "package: |\n      nginx", "block scalars are not allowed"),
        ("package: nginx", "package: >\n      nginx", "block scalars are not allowed"),
        ("package: nginx", "package: nginx # note", "comments are not allowed"),
        ("package: nginx", "package: ngi%6ex", "percent signs"),
        ("package: nginx", "package:\tnginx", "only printable ASCII"),
        ("package: nginx", "package: nginx\rx", "only printable ASCII"),
        ("package: nginx", "package: ngi\u{202e}nx", "only printable ASCII"),
        (
            "    package: nginx\n",
            "    <<: nginx\n",
            "anchors, aliases and merge keys are not allowed",
        ),
        (
            "    waves:\n      - devices:\n          - PC01",
            "    waves: [{devices: [PC01]}]",
            "flow collections are not allowed",
        ),
    ];
    for (from, to, reason) in cases {
        assert!(refusal(&with(from, to)?)?.contains(reason), "{to}");
    }
    let shown = parse_deployments(&NOT_UTF8).err().ok_or("accepted")?.to_string();
    assert!(shown.ends_with("not_utf8"));
    Ok(())
}


#[test]
fn a_refused_feature_is_named_by_its_entry_and_no_line() -> TestResult {
    assert_eq!(
        refusal(&with("package: 7zip.7zip", "package: !!str 7zip.7zip")?)?,
        "watched file `deployments` refused: deployments[1]: tags are not allowed"
    );
    Ok(())
}


#[test]
fn an_alias_bomb_is_refused_at_its_first_anchor() -> TestResult {
    let bomb = "a: &a\n  - x\nb: &b\n  - *a\n  - *a\nc: &c\n  - *b\n  - *b\n";
    assert!(refusal(bomb)?.ends_with("anchors, aliases and merge keys are not allowed"));
    Ok(())
}


#[test]
fn an_unknown_repeated_or_missing_key_refuses_the_file() -> TestResult {
    let cases = [
        ("tenant: acme\n", "tenant: acme\ntenant: other\n", "duplicate_key"),
        ("    package: nginx\n", "    package: nginx\n    package: evil\n", "duplicate_key"),
        (
            "        soak_seconds: 3600\n",
            "        soak_seconds: 3600\n        soak_seconds: 0\n",
            "duplicate_key",
        ),
        (
            "    package: nginx\n",
            "    package: nginx\n    groups: all\n",
            "not a valid deployment file",
        ),
        ("tenant: acme\n", "tenant: acme\ngroups: all\n", "not a valid deployment file"),
        ("        soak_seconds: 3600\n", "        groups: 3600\n", "not a valid deployment file"),
        ("    package: nginx\n", "", "not a valid deployment file"),
        ("    manager: apt\n", "", "not a valid deployment file"),
        ("    version: 1.26.3-3+deb13u1\n", "", "not a valid deployment file"),
        ("manager: apt", "manager: APT", "not a valid deployment file"),
        ("manager: apt", "manager: dnf", "not a valid deployment file"),
        ("tenant: acme\n", "tenant: acme\n---\ntenant: acme\n", "not a valid deployment file"),
    ];
    for (from, to, reason) in cases {
        let shown = refusal(&with(from, to)?)?;
        assert!(shown.ends_with(reason), "{to}: {shown}");
    }
    Ok(())
}


#[test]
fn no_refusal_repeats_a_text_of_the_file() -> TestResult {
    let upper = MARKER.to_ascii_uppercase();
    for marker in [MARKER, upper.as_str()] {
        let edits = [
            ("tenant: acme", format!("tenant: a.{marker}")),
            ("tenant: acme\n", format!("tenant: acme\n{marker}: x\n")),
            ("tenant: acme\n", format!("tenant: acme\n{marker}:\n  {marker}: x\n")),
            ("tenant: acme\n", format!("{marker}\n")),
            ("name: nginx-security", format!("name: _{marker}")),
            ("manager: apt", format!("manager: {marker}")),
            ("package: nginx", format!("package: _{marker}")),
            ("version: 1.26.3-3+deb13u1", format!("version: {marker}")),
            ("service: nginx.service", format!("service: /{marker}")),
            ("settle_seconds: 30", format!("settle_seconds: {marker}")),
            ("    package: nginx\n", format!("    package: nginx\n    {marker}: x\n")),
            ("    package: nginx\n", format!("    package: nginx\n    {marker}: x\n    {marker}: x\n")),
            ("    package: nginx\n", format!("    package:\n      {marker}: x\n")),
            ("          - srv-1\n", format!("          - {marker}.x\n")),
            (
                "          - srv-1\n          - srv-2\n",
                format!("          - {marker}\n          - {marker}\n"),
            ),
            ("package: nginx", format!("package: &{marker} nginx")),
            ("package: nginx", format!("package: \"{marker}")),
        ];
        for (from, to) in edits {
            let error = parse_deployments(with(from, &to)?.as_bytes()).err().ok_or("accepted")?;
            let shown = format!("{error} {error:?}").to_ascii_lowercase();
            assert!(!shown.contains(MARKER), "{to}: {shown}");
        }
    }
    Ok(())
}


#[test]
fn one_refused_entry_refuses_the_good_ones_too() -> TestResult {
    let good = deployment_of("good", &[wave_of("a", 1)]);
    let bad = deployment_of("Bad", &[wave_of("a", 1)]);
    assert!(parse_deployments(file_of(std::slice::from_ref(&good)).as_bytes()).is_ok());
    assert!(refusal(&file_of(&[good.clone(), bad.clone()]))?.ends_with("deployments[1]: bad_name"));
    assert!(refusal(&file_of(&[bad, good]))?.ends_with("deployments[0]: bad_name"));
    Ok(())
}
