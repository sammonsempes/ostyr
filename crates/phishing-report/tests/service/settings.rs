use crate::support::{options, report, site, CREATED, FORBIDDEN, SECOND, SETTINGS_TEXT, STATE_KEYS, TOKEN};
use crate::support::{plain_mail, rows_of};
use crate::types::TestResult;
use core_config::reload::{current_config, reload, ReloadOutcome};
use phishing_report::settings::{load_settings, parse_settings, settings_state, MAX_COLLECTORS, MAX_TRUSTED_IDS};
use std::io::Cursor;


fn parsed(text: &str) -> bool {
    parse_settings(&mut Cursor::new(text.as_bytes().to_vec()), "phishing.yaml").is_ok()
}


fn with_collectors(count: usize) -> String {
    let names: String = (0..count).map(|number| format!("  - c{number}\n")).collect();
    format!("collectors:\n{names}internal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n")
}


#[test]
fn the_good_file_parses_and_a_domain_is_lowered() -> TestResult {
    assert!(parsed(SETTINGS_TEXT));
    let settings = parse_settings(
        &mut Cursor::new(b"collectors:\n  - a\ninternal_domains:\n  - Corp.Test\ntrusted_authserv_ids:\n  - mx.corp.test\n".to_vec()),
        "f",
    )?;
    assert_eq!(settings.internal_domains, vec!["corp.test".to_owned()]);
    let state = settings_state(&settings);
    assert_eq!(state.get("internal_domains").map(String::as_str), Some("corp.test"));
    assert_eq!(state.len(), STATE_KEYS);
    Ok(())
}


#[test]
fn every_hidden_feature_and_every_bad_value_refuses_the_whole_file() -> TestResult {
    let base = "internal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n";
    let refused = [
        format!("collectors:\n  - !!str mailbox\n{base}"),
        format!("collectors:\n  - &a mailbox\n  - *a\n{base}"),
        format!("collectors:\n  - \"mail\\x62ox\"\n{base}"),
        format!("collectors:\n  - mailb\u{f6}x\n{base}"),
        format!("collectors:\n  - |\n    mailbox\n{base}"),
        format!("collectors:\n  - <<\n{base}"),
        format!("collectors:\n  - -x\n{base}"),
        format!("collectors:\n  - mailbox\nextra: 1\n{base}"),
        with_collectors(MAX_COLLECTORS + 1),
        "collectors:\n  - a\ninternal_domains:\n  - corp\ntrusted_authserv_ids:\n  - mx.corp.test\n".to_owned(),
        "collectors:\n  - a\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - \"a b\"\n".to_owned(),
        format!(
            "collectors:\n  - a\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n{}",
            (0..=MAX_TRUSTED_IDS).map(|number| format!("  - id{number}\n")).collect::<String>()
        ),
    ];
    for text in &refused {
        assert!(!parsed(text), "{text}");
    }
    assert!(parsed(&with_collectors(MAX_COLLECTORS)));
    Ok(())
}


#[test]
fn a_missing_file_is_an_error() -> TestResult {
    let directory = tempfile::tempdir()?;
    assert!(load_settings(&directory.path().join("absent.yaml")).is_err());
    Ok(())
}


#[tokio::test]
async fn a_bad_reload_keeps_the_old_snapshot_and_a_good_one_applies_to_the_next_request() -> TestResult {
    let fixture = site(options())?;
    let before = current_config(&fixture.engine);
    std::fs::write(&fixture.settings_file, "collectors:\n  - !!str mailbox\n")?;
    assert!(matches!(reload(&fixture.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(*current_config(&fixture.engine), *before);
    let (status, _) = report(&fixture.router, TOKEN, &plain_mail(1, "a@corp.test")).await?;
    assert_eq!(status, CREATED);
    std::fs::write(
        &fixture.settings_file,
        "collectors:\n  - other\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n",
    )?;
    assert!(matches!(reload(&fixture.engine), ReloadOutcome::Applied { .. }));
    let (denied, _) = report(&fixture.router, TOKEN, &plain_mail(SECOND, "a@corp.test")).await?;
    assert_eq!(denied, FORBIDDEN);
    assert_eq!(rows_of(&fixture.db).len(), 1);
    Ok(())
}
