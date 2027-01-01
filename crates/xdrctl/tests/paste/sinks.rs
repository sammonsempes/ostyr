use super::sites::{DISPLAY, SITES};
use super::{cell, inert, run, static_text, url, NAME_VALUES, UNUSABLE_NAME};
use crate::support::{invoke, offline_args, TestResult};
use crate::{ASSET_COUNTS, CASE_SUMMARY};
use std::cell::RefCell;
use std::path::Path;
use xdrctl::assets::id_segment;
use xdrctl::dhcp::UNUSABLE_MAC;
use xdrctl::error::ClientError;
use xdrctl::model::{HttpReply, HttpRequest};
use xdrctl::paste::{inert_text, paste_decode, paste_form, UNUSABLE_KEY};


pub const SINK_WORDS: [&str; 21] = [
    "dns",
    "name",
    "names",
    "san",
    "fqdn",
    "cn",
    "subject",
    "issuer",
    "host",
    "hostname",
    "user",
    "username",
    "mac",
    "ip",
    "address",
    "account",
    "asset",
    "assignee",
    "reference",
    "value",
    "baseline",
];


const GUARDED: &str = "shown_if(";


const MAC: &str = "00-11-22-33-44-55";


const LONG_VALUE_CHARS: usize = 300;


const FINGERPRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const RISK_BODY: &str = "{\"computed_at\":1780000000,\"truncated\":null,\
\"entity\":{\"kind\":\"host\",\"id\":\"srv1\",\"value\":80,\"contributions_used\":4,\"contributions_dropped\":1}}";


const TOKEN_BODY: &str = "{\"token\":\"t\",\"token_type\":\"Bearer\"}";


fn sink_word_in_display(line: &str) -> bool {
    let named = line
        .split('.')
        .skip(1)
        .filter_map(|rest| rest.split(|found: char| !found.is_ascii_alphanumeric() && found != '_').next())
        .flat_map(|field| field.split('_'))
        .any(|token| SINK_WORDS.contains(&token.to_ascii_lowercase().as_str()));
    named && !line.contains(GUARDED)
}


#[test]
fn no_display_site_prints_a_value_of_a_kind_a_command_takes_back() -> TestResult {
    let offenders: Vec<&str> = SITES
        .iter()
        .filter(|(_, _, class)| *class == DISPLAY)
        .map(|(_, line, _)| *line)
        .filter(|line| sink_word_in_display(line))
        .collect();
    assert!(offenders.is_empty(), "{offenders:?}");
    Ok(())
}


#[test]
fn the_sink_word_check_flags_raw_printers_of_sink_kinds() -> TestResult {
    assert!(sink_word_in_display("printable(&attribute.value),"));
    assert!(sink_word_in_display("shown(&key.value)"));
    assert!(sink_word_in_display("shown(&alert.host_name),"));
    assert!(sink_word_in_display("printable(&me.username),"));
    assert!(sink_word_in_display("optional(case.assignee.as_deref()),"));
    assert!(sink_word_in_display("shown(&sighting.reference),"));
    assert!(sink_word_in_display("shown(&lease.address),"));
    assert!(!sink_word_in_display("shown_if(&lease.address, valid_address, UNUSABLE_ADDRESS),"));
    assert!(!sink_word_in_display("printable(&finding.package),"));
    Ok(())
}


fn asset_detail(keys: &str, attributes: &str) -> &'static str {
    static_text(format!(
        "{{\"id\":\"a1\",\"kind\":\"host\",\"lifecycle\":\"active\",\"version\":1,{ASSET_COUNTS},\"keys\":[{keys}],\"attributes\":[{attributes}],\
         \"truncated\":false}}"
    ))
}


fn key_json(key: &str, value: &str) -> String {
    format!("{{\"key\":\"{key}\",\"value\":\"{value}\"}}")
}


fn attribute_json(name: &str, value: &str) -> String {
    format!("{{\"name\":\"{name}\",\"value\":\"{value}\",\"source\":\"s\"}}")
}


fn printed_after(out: &str, prefix: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(out.lines().find_map(|line| line.strip_prefix(prefix)).ok_or("no such line")?.to_owned())
}


#[test]
fn asset_name_keys_print_in_paste_form_and_pass_to_risk_show() -> TestResult {
    ["name", "cloud_id", "serial_number"].iter().try_for_each(|key| -> TestResult {
        NAME_VALUES.iter().try_for_each(|value| -> TestResult {
            let (shown, _) = run(&["assets", "show", "a1"], asset_detail(&key_json(key, value), ""))?;
            let printed = printed_after(&shown.out, &format!("key: {key} = "))?;
            assert!(inert(&printed), "{key} {value} {printed}");
            let (_, host_urls) = run(&["risk", "show", "host", &printed], RISK_BODY)?;
            assert_eq!(host_urls, vec![url(&format!("/risk/entities/host/{}", id_segment(value)))], "{value}");
            let (_, user_urls) = run(&["risk", "show", "user", &printed], RISK_BODY)?;
            assert_eq!(user_urls, vec![url(&format!("/risk/entities/user/{}", id_segment(value)))], "{value}");
            Ok(())
        })
    })?;
    let (hidden, _) = run(&["assets", "show", "a1"], asset_detail(&key_json("name", "a\\u001bb"), ""))?;
    assert_eq!(printed_after(&hidden.out, "key: name = ")?, UNUSABLE_NAME);
    let (other, _) = run(&["assets", "show", "a1"], asset_detail(&key_json("other", "$(id)"), ""))?;
    assert_eq!(printed_after(&other.out, "key: other = ")?, UNUSABLE_KEY);
    Ok(())
}


#[test]
fn an_asset_mac_key_prints_only_a_canonical_mac_and_passes_to_dhcp_mac() -> TestResult {
    let (shown, _) = run(&["assets", "show", "a1"], asset_detail(&key_json("mac", MAC), ""))?;
    let printed = printed_after(&shown.out, "key: mac = ")?;
    assert_eq!(printed, MAC);
    let (_, urls) = run(&["dhcp", "mac", &printed, "--from", "1", "--to", "2"], static_text("{}".to_owned()))?;
    assert_eq!(urls, vec![url(&format!("/dhcp/leases/mac?mac={MAC}&from=1&to=2"))]);
    ["x';id;'", "$(id)", "~root", "00:11:22:33:44:55", "aa-bb-cc-dd-ee-ff", "a%41"]
        .iter()
        .try_for_each(|value| -> TestResult {
            let (hostile, _) = run(&["assets", "show", "a1"], asset_detail(&key_json("mac", value), ""))?;
            assert_eq!(printed_after(&hostile.out, "key: mac = ")?, UNUSABLE_MAC, "{value}");
            Ok(())
        })
}


#[test]
fn asset_attribute_values_print_inert_whatever_their_name() -> TestResult {
    ["ip", "hostname", "mac", "user", "other"].iter().try_for_each(|name| -> TestResult {
        NAME_VALUES
            .iter()
            .chain(&["`id`", "-x", "a;b", "a|b"])
            .try_for_each(|value| -> TestResult {
                let (shown, _) = run(&["assets", "show", "a1"], asset_detail("", &attribute_json(name, value)))?;
                let line = printed_after(&shown.out, &format!("attribute: {name} = "))?;
                let printed = line.strip_suffix(" (source s)").ok_or("no source")?.to_owned();
                assert!(inert(&printed), "{name} {value} {printed}");
                assert_eq!(paste_decode(&printed, "x")?, *value);
                let (_, urls) = run(&["risk", "show", "host", &printed], RISK_BODY)?;
                let expected = if value.starts_with('-') {
                    vec![]
                } else {
                    vec![url(&format!("/risk/entities/host/{}", id_segment(value)))]
                };
                assert_eq!(urls, expected, "{value}");
                Ok(())
            })
    })
}


#[test]
fn an_inert_attribute_value_stays_readable_and_a_long_one_is_cut_inertly() -> TestResult {
    assert_eq!(inert_text("Dell Inc.7.1"), "Dell%20Inc.7.1");
    assert_eq!(inert_text("Dell.7.1:a/b@c+d,e-g"), "Dell.7.1:a/b@c+d,e-g");
    assert_eq!(inert_text("-x"), "%2Dx");
    assert_eq!(inert_text("~"), "%7E");
    let long = "a".repeat(LONG_VALUE_CHARS);
    let cut = inert_text(&long);
    assert!(cut.ends_with("%%cut") && cut.chars().all(|found| found.is_ascii_alphanumeric() || found == '%'));
    assert!(paste_decode(&cut, "x").is_err());
    let (shown, _) = run(&["assets", "show", "a1"], asset_detail("", &attribute_json("hostname", &long)))?;
    assert!(printed_after(&shown.out, "attribute: hostname = ")?.contains("%%cut (source s)"));
    Ok(())
}


fn login_body(printed: &str) -> Result<(String, String), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let bodies = RefCell::new(Vec::new());
    let capture = |_: Option<&Path>, request: &HttpRequest| -> Result<HttpReply, ClientError> {
        bodies.borrow_mut().push(request.body.clone());
        Ok(HttpReply {
            status: crate::STATUS_OK,
            body: TOKEN_BODY.to_owned(),
        })
    };
    let outcome = invoke(
        &offline_args(dir.path(), &["--server", crate::ALERTS_SERVER, "login", "--username", printed]),
        "pw\n",
        &capture,
    )?;
    let sent = bodies.borrow().first().map_or_else(String::new, Clone::clone);
    Ok((outcome.out, sent))
}


#[test]
fn whoami_prints_the_username_in_paste_form_and_login_takes_it_back() -> TestResult {
    NAME_VALUES.iter().chain(&["-x", "a b"]).try_for_each(|name| -> TestResult {
        let body = static_text(format!("{{\"username\":\"{name}\",\"roles\":[\"r\"],\"mfa_enrolled\":true}}"));
        let (shown, _) = run(&["whoami"], body)?;
        let printed = shown.out.split(' ').next().ok_or("no word")?.to_owned();
        assert!(inert(&printed), "{name} {printed}");
        assert_eq!(printed, paste_form(name));
        let (out, sent) = login_body(&printed)?;
        let parsed: serde_json::Value = serde_json::from_str(&sent)?;
        assert_eq!(parsed.get("username").and_then(serde_json::Value::as_str), Some(*name), "{sent}");
        assert_eq!(out, format!("logged in as {printed}\n"));
        let (_, user_urls) = run(&["risk", "show", "user", &printed], RISK_BODY)?;
        let expected = if name.starts_with('-') {
            vec![]
        } else {
            vec![url(&format!("/risk/entities/user/{}", id_segment(name)))]
        };
        assert_eq!(user_urls, expected, "{name}");
        Ok(())
    })
}


#[test]
fn login_refuses_an_undecodable_username_before_any_request() -> TestResult {
    ["a%zz", "%", "%FF", "a%2"].iter().try_for_each(|argument| -> TestResult {
        let (out, sent) = login_body(argument)?;
        assert!(sent.is_empty() && out.is_empty(), "{argument} {sent}");
        Ok(())
    })?;
    let (out, _) = login_body("a%41")?;
    assert_eq!(out, "logged in as aA\n");
    Ok(())
}


fn case_with_assignee(assignee: &str) -> String {
    CASE_SUMMARY.replace("\"assignee\":null", &format!("\"assignee\":\"{assignee}\""))
}


fn case_detail(assignee: &str) -> &'static str {
    static_text(format!(
        "{{{},\"description\":null,\"resolution\":null,\"template\":null,\"tasks\":[]}}",
        case_with_assignee(assignee)
    ))
}


#[test]
fn a_case_assignee_prints_in_paste_form_and_passes_to_risk_show() -> TestResult {
    NAME_VALUES.iter().try_for_each(|name| -> TestResult {
        let list = static_text(format!("{{\"items\":[{{{}}}],\"next_cursor\":null}}", case_with_assignee(name)));
        let (listed, _) = run(&["cases", "list"], list)?;
        let printed = paste_form(name);
        assert!(
            listed.out.lines().any(|line| line.split('\t').any(|found| found == printed)),
            "{name} {}",
            listed.out
        );
        let (shown, _) = run(&["cases", "show", "INC-2026-0001.a_b"], case_detail(name))?;
        assert_eq!(printed_after(&shown.out, "assignee: ")?, printed);
        let (_, urls) = run(&["risk", "show", "user", &printed], RISK_BODY)?;
        assert_eq!(urls, vec![url(&format!("/risk/entities/user/{}", id_segment(name)))], "{name}");
        Ok(())
    })?;
    let (hidden, _) = run(&["cases", "show", "INC-2026-0001.a_b"], case_detail("a\\u001bb"))?;
    assert_eq!(printed_after(&hidden.out, "assignee: ")?, UNUSABLE_NAME);
    Ok(())
}


#[test]
fn a_certificate_sighting_reference_prints_inert() -> TestResult {
    ["~root", "a%41", "x$(id)", "-x", "host1/a:b"]
        .iter()
        .try_for_each(|reference| -> TestResult {
            let body = static_text(format!(
                "{{\"fingerprint\":\"{FINGERPRINT}\",\"subject\":\"s\",\"issuer\":\"i\",\"dns_names\":[],\"not_before\":\"a\",\"not_after\":\"b\",\
             \"key_type\":\"rsa\",\"key_bits\":2048,\"self_signed\":false,\"first_seen\":\"a\",\"last_seen\":\"b\",\"expiry\":\"ok\",\
             \"sightings\":[{{\"kind\":\"tls\",\"reference\":\"{reference}\",\"last_seen\":\"b\"}}],\"sightings_skipped\":0,\
             \"sightings_truncated\":false}}"
            ));
            let (shown, _) = run(&["certs", "show", FINGERPRINT], body)?;
            let line = printed_after(&shown.out, "sighting: ")?;
            let printed = cell(&format!("{line}\n"), 0, 1)?;
            assert_eq!(printed, inert_text(reference));
            assert!(!printed.starts_with(['~', '-']) && !printed.contains(['$', '(']), "{reference} {printed}");
            Ok(())
        })
}
