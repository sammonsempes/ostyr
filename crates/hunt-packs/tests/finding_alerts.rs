mod common;


use alerts::id::alert_id;
use alerts::model::Severity;
use alerts::store::check_alert;
use common::types::TestResult;
use core_pg::scope::tenant_scope;
use hunt_packs::finding_alerts::{
    alert_of, build_alerts, day_of, escaped_entity, event_id_of, grant_for, is_unsafe_char, kind_word, rfc3339_of, Draft, Publication, Target,
    ALERT_TITLE, ENTITY_ESCAPED_CHARS, KIND_BOUND, KIND_HOST, KIND_MORE, KIND_NONE, KIND_USER, MAX_FINDING_ENTITIES, MAX_HUNT_ENTITY_ALERTS_PER_DAY,
    MORE_TITLE, SECONDS_PER_DAY,
};
use hunt_packs::model::EntityKind;
use hunt_packs::schedule::RunWindow;
use hunt_packs::stat_model::MAX_STAT_HUNTS;
use risk_score::model::{Contribution, EntityKind as RiskKind, EntityRef, Severity as RiskSeverity};
use risk_score::score::{check_contribution, MAX_ENTITIES};
use risk_score::source::{risk_severity, MAX_ALERTS};
use sha2::{Digest, Sha256};


const END: i64 = 1_700_000_000;


const START: i64 = END - 3_600;


const NOW_MICROS: u64 = 1_700_000_100_000_000;


const MANY: usize = 50_000;


const TEN_KB: usize = 10_240;


const DAYS_KEPT: usize = 7;


const HALF: usize = 2;


const DAY_NUMBER: i64 = 19_675;


const PART_CASES: usize = 5;


const THREE: usize = 3;


const PAST_YEAR_9999: i64 = 253_402_300_800;


fn publication(target: Target, names: &[&str]) -> Publication {
    Publication {
        tenant: "a".to_owned(),
        pack_id: "rarity.rare".to_owned(),
        finding_id: "rarity.rare".to_owned(),
        window: RunWindow { start: START, end: END },
        matches: THREE as u64,
        baseline: 0,
        target,
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        now_micros: NOW_MICROS,
    }
}


fn host(names: &[&str]) -> Publication {
    publication(Target::Entities(EntityKind::Host), names)
}


#[test]
fn an_entity_alert_is_low_fixed_titled_and_scored_as_a_host_or_a_user() -> TestResult {
    let scope = tenant_scope("a")?;
    let built = build_alerts(&scope, &host(&["web01"]), MAX_FINDING_ENTITIES);
    let alert = built.alerts.first().ok_or("no alert")?;
    assert_eq!((built.refused, built.omitted), (0, 0));
    assert_eq!(alert.severity, Severity::Low);
    assert_eq!(alert.rule_title, ALERT_TITLE);
    assert_eq!(alert.rule_id, "hunt.rarity.rare");
    assert_eq!(alert.host_name.as_deref(), Some("web01"));
    assert_eq!(alert.user_name, None);
    assert_eq!(alert.created_micros, NOW_MICROS);
    assert_eq!(alert.event_time, "2023-11-14T22:13:20Z");
    check_alert(&scope, alert)?;
    let users = build_alerts(&scope, &publication(Target::Entities(EntityKind::User), &["alice"]), MAX_FINDING_ENTITIES);
    let person = users.alerts.first().ok_or("no alert")?;
    assert_eq!((person.user_name.as_deref(), person.host_name.as_deref()), (Some("alice"), None));
    assert!(alert.summary.text.contains("\"entity_kind\":\"host\""));
    assert!(alert.summary.text.contains("\"matches\":3"));
    Ok(())
}


#[test]
fn the_id_is_built_on_the_raw_cut_entity_never_on_the_escaped_text() -> TestResult {
    let scope = tenant_scope("a")?;
    let built = build_alerts(&scope, &host(&["CORP\\alice"]), MAX_FINDING_ENTITIES);
    let alert = built.alerts.first().ok_or("no alert")?;
    assert_eq!(alert.host_name.as_deref(), Some("CORP\\u{5c}alice"));
    let raw = event_id_of("a", "rarity.rare", KIND_HOST, "CORP\\alice", day_of(END));
    let escaped = event_id_of("a", "rarity.rare", KIND_HOST, "CORP\\u{5c}alice", day_of(END));
    assert_eq!(alert.event_ids, vec![raw.clone()]);
    assert_ne!(raw, escaped);
    assert_eq!(alert.id, alert_id("a", "hunt.rarity.rare", &[raw]));
    Ok(())
}


#[test]
fn the_event_id_hashes_every_part_length_prefixed() -> TestResult {
    let mut hasher = Sha256::new();
    ["a", "f", "host", "e", "19675"].iter().for_each(|part| {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    });
    assert_eq!(event_id_of("a", "f", "host", "e", DAY_NUMBER), format!("hunt:{:x}", hasher.finalize()));
    let parts: [(&str, &str, &str, &str, i64); PART_CASES] = [
        ("b", "f", "host", "e", 1),
        ("a", "g", "host", "e", 1),
        ("a", "f", "user", "e", 1),
        ("a", "f", "host", "d", 1),
        ("a", "f", "host", "e", HALF as i64),
    ];
    let base = event_id_of("a", "f", "host", "e", 1);
    parts
        .iter()
        .for_each(|(tenant, finding, kind, entity, day)| assert_ne!(event_id_of(tenant, finding, kind, entity, *day), base));
    assert_ne!(event_id_of("ab", "c", "host", "e", 1), event_id_of("a", "bc", "host", "e", 1));
    Ok(())
}


#[test]
fn overlapping_windows_of_one_day_give_one_alert_and_the_next_day_a_new_one() -> TestResult {
    let scope = tenant_scope("a")?;
    let first = build_alerts(&scope, &host(&["h1"]), MAX_FINDING_ENTITIES);
    let mut later = host(&["h1"]);
    later.window = RunWindow {
        start: START + 1,
        end: END + 1,
    };
    let second = build_alerts(&scope, &later, MAX_FINDING_ENTITIES);
    assert_eq!(first.alerts.first().map(|alert| &alert.id), second.alerts.first().map(|alert| &alert.id));
    let mut next_day = host(&["h1"]);
    next_day.window = RunWindow {
        start: START + SECONDS_PER_DAY,
        end: END + SECONDS_PER_DAY,
    };
    let third = build_alerts(&scope, &next_day, MAX_FINDING_ENTITIES);
    assert_ne!(first.alerts.first().map(|alert| &alert.id), third.alerts.first().map(|alert| &alert.id));
    assert_eq!(day_of(-1), -1);
    assert_eq!(day_of(SECONDS_PER_DAY - 1), 0);
    assert_eq!(day_of(SECONDS_PER_DAY), 1);
    Ok(())
}


#[test]
fn hostile_entities_are_stored_escaped_and_cut_never_raw() -> TestResult {
    let scope = tenant_scope("a")?;
    let ten_kb = "x".repeat(TEN_KB);
    let cases = [
        "\u{1b}[31mred",
        "nul\0byte",
        "blank\u{3164}",
        "-x",
        "tab\tnew\nline",
        ten_kb.as_str(),
        "\u{202e}rtl",
    ];
    let built = build_alerts(&scope, &host(&cases), MAX_FINDING_ENTITIES);
    assert_eq!((built.alerts.len(), built.refused), (cases.len(), 0));
    built.alerts.iter().try_for_each(|alert| {
        check_alert(&scope, alert)?;
        let shown = alert.host_name.as_deref().ok_or("no host")?;
        assert!(shown.chars().count() <= ENTITY_ESCAPED_CHARS, "{shown}");
        assert!(
            !shown
                .chars()
                .any(|character| character.is_control() || character == '\u{3164}' || character == '\u{202e}'),
            "{shown}"
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let long = built.alerts.get(HALF + THREE).ok_or("no long")?;
    assert!(long.summary.text.contains("\"entity_cut\":true"));
    assert_eq!(built.alerts.get(THREE).and_then(|alert| alert.host_name.as_deref()), Some("-x"));
    let escaped = built.alerts.first().and_then(|alert| alert.host_name.clone()).ok_or("no host")?;
    assert_eq!(escaped, "\\u{1b}[31mred");
    Ok(())
}


#[test]
fn the_escape_matches_the_retro_match_alerts_and_cuts_on_a_whole_escape() -> TestResult {
    assert_eq!(escaped_entity("CORP\\alice"), ("CORP\\u{5c}alice".to_owned(), false));
    assert_eq!(escaped_entity("plain"), ("plain".to_owned(), false));
    let wide = "\u{1}".repeat(ENTITY_ESCAPED_CHARS);
    let (shown, cut) = escaped_entity(&wide);
    assert!(cut);
    assert!(shown.chars().count() <= ENTITY_ESCAPED_CHARS);
    assert!(shown.ends_with('}'));
    assert!(is_unsafe_char('\\') && is_unsafe_char('\u{7}') && is_unsafe_char('\u{e000}') && !is_unsafe_char('a'));
    assert_eq!(escaped_entity("\u{3164}").0, "\\u{3164}");
    Ok(())
}


#[test]
fn fifty_thousand_entities_give_the_cap_plus_one_more_alert_with_the_omitted_count() -> TestResult {
    let scope = tenant_scope("a")?;
    let names: Vec<String> = (0..MANY).map(|index| format!("h{index}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let built = build_alerts(&scope, &host(&refs), MAX_FINDING_ENTITIES);
    assert_eq!(built.alerts.len(), MAX_FINDING_ENTITIES + 1);
    assert_eq!(built.omitted, MANY - MAX_FINDING_ENTITIES);
    let more = built.alerts.last().ok_or("no more")?;
    assert_eq!(more.rule_id, "hunt.rarity.rare.more");
    assert_eq!(more.rule_title, MORE_TITLE);
    assert_eq!((more.host_name.as_deref(), more.user_name.as_deref()), (None, None));
    assert!(more.summary.text.contains(&format!("\"omitted\":{}", MANY - MAX_FINDING_ENTITIES)));
    assert!(more.summary.text.contains(&format!("\"entity_kind\":\"{KIND_MORE}\"")));
    let exhausted = build_alerts(&scope, &host(&refs), 0);
    assert_eq!((exhausted.alerts.len(), exhausted.omitted), (1, MANY));
    let fits = build_alerts(&scope, &host(&["a", "b"]), MAX_FINDING_ENTITIES);
    assert_eq!((fits.alerts.len(), fits.omitted), (HALF, 0));
    Ok(())
}


#[test]
fn an_empty_entity_is_skipped_and_counted_never_an_entity_less_alert() -> TestResult {
    let scope = tenant_scope("a")?;
    let built = build_alerts(&scope, &host(&["", "real", ""]), MAX_FINDING_ENTITIES);
    assert_eq!((built.alerts.len(), built.refused, built.omitted), (1, HALF, 0));
    assert_eq!(built.alerts.first().and_then(|alert| alert.host_name.as_deref()), Some("real"));
    let none = build_alerts(&scope, &host(&[""]), MAX_FINDING_ENTITIES);
    assert_eq!((none.alerts.len(), none.refused), (0, 1));
    Ok(())
}


#[test]
fn a_count_pack_and_a_bound_finding_raise_one_entity_less_alert_each() -> TestResult {
    let scope = tenant_scope("a")?;
    let plain = build_alerts(&scope, &publication(Target::Plain, &[]), MAX_FINDING_ENTITIES);
    let alert = plain.alerts.first().ok_or("no alert")?;
    assert_eq!((alert.host_name.as_deref(), alert.user_name.as_deref()), (None, None));
    assert_eq!(alert.event_ids, vec![event_id_of("a", "rarity.rare", KIND_NONE, "", day_of(END))]);
    let mut bound_publication = publication(Target::Bound, &[]);
    bound_publication.finding_id = "rarity.rare.bound".to_owned();
    let bound = build_alerts(&scope, &bound_publication, 0);
    let bound_alert = bound.alerts.first().ok_or("no alert")?;
    assert_eq!(bound_alert.rule_id, "hunt.rarity.rare.bound");
    assert_eq!(
        bound_alert.event_ids,
        vec![event_id_of("a", "rarity.rare.bound", KIND_BOUND, "", day_of(END))]
    );
    assert_eq!(kind_word(EntityKind::User), KIND_USER);
    Ok(())
}


#[test]
fn a_refused_alert_is_skipped_and_counted_with_the_other_kept() -> TestResult {
    let scope = tenant_scope("a")?;
    let mut far = host(&["h1"]);
    far.window = RunWindow {
        start: START,
        end: PAST_YEAR_9999,
    };
    let built = build_alerts(&scope, &far, MAX_FINDING_ENTITIES);
    assert_eq!((built.alerts.len(), built.refused), (0, 1));
    let plain_far = build_alerts(
        &scope,
        &{
            let mut one = publication(Target::Plain, &[]);
            one.window.end = PAST_YEAR_9999;
            one
        },
        0,
    );
    assert_eq!((plain_far.alerts.len(), plain_far.refused), (0, 1));
    let mut many_far = host(&["a", "b"]);
    many_far.window.start = PAST_YEAR_9999;
    let both = build_alerts(&scope, &many_far, 1);
    assert_eq!((both.alerts.len(), both.refused, both.omitted), (0, HALF, 1));
    assert!(rfc3339_of(PAST_YEAR_9999).is_err());
    let other = tenant_scope("b")?;
    let mismatch = build_alerts(&other, &host(&["h1"]), MAX_FINDING_ENTITIES);
    assert_eq!((mismatch.alerts.len(), mismatch.refused), (0, 1));
    let draft = Draft {
        rule_id: "hunt.x".to_owned(),
        title: ALERT_TITLE,
        kind: KIND_HOST,
        entity: "h",
        omitted: None,
    };
    assert!(check_alert(&other, &alert_of(&host(&[]), &draft)?).is_err());
    Ok(())
}


#[test]
fn the_grant_is_the_window_cap_or_what_is_left_of_the_day() -> TestResult {
    assert_eq!(grant_for(0), MAX_HUNT_ENTITY_ALERTS_PER_DAY.min(MAX_FINDING_ENTITIES));
    assert_eq!(grant_for(MAX_HUNT_ENTITY_ALERTS_PER_DAY as u64 - 1), 1);
    assert_eq!(grant_for(MAX_HUNT_ENTITY_ALERTS_PER_DAY as u64), 0);
    assert_eq!(grant_for(u64::MAX), 0);
    Ok(())
}


#[test]
fn the_risk_score_source_accepts_a_hunt_alerts_entity_at_the_low_weight() -> TestResult {
    let scope = tenant_scope("a")?;
    let hostile = ["CORP\\alice", "\u{1b}[31m", "blank\u{3164}", "plain"];
    let built = build_alerts(&scope, &host(&hostile), MAX_FINDING_ENTITIES);
    assert_eq!(built.alerts.len(), hostile.len());
    built.alerts.iter().try_for_each(|alert| {
        let id = alert.host_name.clone().ok_or("no host")?;
        let contribution = Contribution {
            entity: EntityRef { kind: RiskKind::Host, id },
            rule_id: alert.rule_id.clone(),
            severity: risk_severity(alert.severity).ok_or("ignored severity")?,
            observed_at: END,
            fleet_rate: 0,
            entity_rate: 0,
            false_positive_rate: 0,
        };
        check_contribution(&contribution)?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(risk_severity(Severity::Low), Some(RiskSeverity::Low));
    Ok(())
}


#[test]
fn the_worst_case_per_tenant_and_week_stays_under_the_risk_score_bounds() -> TestResult {
    let entity_alerts = MAX_STAT_HUNTS * MAX_HUNT_ENTITY_ALERTS_PER_DAY * DAYS_KEPT;
    assert!(entity_alerts * HALF <= MAX_ENTITIES, "{entity_alerts}");
    let entity_less = MAX_STAT_HUNTS * HALF * DAYS_KEPT;
    assert!(entity_alerts + entity_less < MAX_ALERTS);
    Ok(())
}
