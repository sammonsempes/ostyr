use crate::harness::menu;
use crate::types::TestResult;
use alert_meanings::model::Meanings;
use serde_json::{json, Map};
use std::collections::BTreeSet;
use web_ui::api::{valid_asset_id, valid_case_id};
use web_ui::model::{
    Alert, AlertDetailView, AlertPage, AssetAttributeView, AssetCountsView, AssetDetailView, AssetKeyView, AssetPageView, AssetSummaryView,
    CaseCountsView, CaseDetailView, CasePageView, CaseSummaryView, CaseTaskView, Language, LinksPanel, ObservablesPanel, RiskDetailView,
    RiskEntityView, RiskListView, RiskTruncatedView, Severity, TriageView,
};
use web_ui::pages::{
    alert_page, alerts_page, asset_page, assets_page, case_page, cases_page, clip, display_value, error_body, format_time, layout, login_page,
    optional, passkey_login_page, posture_time, risk_entity_page, risk_page, risk_row, way_out, MAX_FIELD_CHARS,
};
use web_ui::strings::{
    action_key, allowed_actions, case_severity_class, case_severity_key, checked_action, dhcp_action_key, language_tag, posture_severity_key,
    posture_status_key, resolution_key, severity_class, severity_key, shell_reason_key, status_key, table, task_status_key, text, ACTIONS, ENGLISH,
    FRENCH, MISSING_TEXT, RESOLUTIONS,
};


const LONG_ID_FILLER: usize = 300;


const LANGUAGES: [Language; 2] = [Language::English, Language::French];


const SEVERITIES: [Severity; 4] = [Severity::Low, Severity::Medium, Severity::High, Severity::Critical];


const ERROR_KEYS: [&str; 11] = [
    "error_transition_not_allowed",
    "error_resolution_required",
    "error_case_changed",
    "error_comment_full",
    "error_generic",
    "error_forbidden",
    "error_not_found",
    "error_csrf",
    "error_throttled",
    "error_bad_request",
    "error_unavailable",
];


const TRIAGE_VERSION: i64 = 2;


const CLIP_LIMIT: usize = 5;


const KEPT_EVENTS: usize = 7;


const TWICE: u64 = 2;


const EXTRA_CHARS: usize = 44;


const ID_LENGTH: usize = 64;


const ALERT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const KEPT_LIMIT: u32 = 5;


const NUMBER: u32 = 3;


fn triage(status: &str, note: Option<&str>) -> TriageView {
    TriageView {
        status: status.to_owned(),
        actor: "alice".to_owned(),
        note: note.map(str::to_owned),
        updated_at: "2026-11-22T08:00:00Z".to_owned(),
        version: TRIAGE_VERSION,
    }
}


fn detail(alert: Alert, triage: Option<TriageView>) -> AlertDetailView {
    AlertDetailView { alert, triage }
}


fn sample(severity: Severity, host: Option<&str>) -> Alert {
    Alert {
        id: "a".repeat(ID_LENGTH),
        rule_id: "r".to_owned(),
        rule_title: "title".to_owned(),
        severity,
        event_time: "t".to_owned(),
        created: "c".to_owned(),
        host_name: host.map(str::to_owned),
        user_name: None,
        event_ids: vec!["e".to_owned()],
        summary: Map::new(),
        summary_truncated: false,
        hit_count: None,
        last_seen: None,
        triage_status: None,
    }
}


#[test]
fn both_language_tables_have_the_same_keys() -> TestResult {
    let english: BTreeSet<&str> = ENGLISH.iter().map(|(key, _)| *key).collect();
    let french: BTreeSet<&str> = FRENCH.iter().map(|(key, _)| *key).collect();
    assert_eq!(english, french);
    assert_eq!(english.len(), ENGLISH.len());
    assert!(ENGLISH.iter().chain(FRENCH.iter()).all(|(_, value)| !value.is_empty()));
    assert_eq!(table(Language::English).len(), table(Language::French).len());
    Ok(())
}


#[test]
fn text_lookup_and_tags() -> TestResult {
    assert_eq!(text(Language::French, "title_login"), "Connexion");
    assert_eq!(text(Language::English, "absent"), MISSING_TEXT);
    assert_eq!(language_tag(Language::French), "fr");
    assert_eq!(language_tag(Language::English), "en");
    Ok(())
}


#[test]
fn every_page_renders_in_both_languages_without_a_missing_text() -> TestResult {
    let page = AlertPage {
        items: SEVERITIES.iter().map(|severity| sample(*severity, Some("host"))).collect(),
        next_cursor: Some("c-_=".to_owned()),
    };
    let empty = AlertPage {
        items: vec![],
        next_cursor: None,
    };
    for language in LANGUAGES {
        let mut rendered = vec![
            login_page(language, "token", None, None),
            login_page(language, "token", Some("login_failed"), Some(ALERT)),
            passkey_login_page(language, "token", Some("done_stored"), Some(ALERT)),
            alerts_page(language, menu("token"), &page),
            alerts_page(language, menu("token"), &empty),
            assets_page(language, menu("token"), &asset_page_view(Some("cursor")), Some(KEPT_LIMIT)),
            assets_page(language, menu("token"), &asset_page_view(Some("cursor")), None),
            assets_page(language, menu("token"), &asset_page_view(None), None),
            assets_page(
                language,
                menu("token"),
                &AssetPageView {
                    items: vec![],
                    next_cursor: None,
                },
                None,
            ),
            asset_page(language, menu("token"), &asset_detail_view(true)),
            asset_page(language, menu("token"), &asset_detail_view(false)),
            alert_page(
                language,
                menu("token"),
                &detail(sample(Severity::Low, None), None),
                &Meanings::default(),
                None,
            ),
            alert_page(
                language,
                menu("token"),
                &detail(sample(Severity::Low, None), Some(triage("closed", Some("why")))),
                &Meanings::default(),
                Some("done_saved"),
            ),
            alert_page(
                language,
                menu("token"),
                &detail(sample(Severity::Low, None), Some(triage("other", None))),
                &Meanings::default(),
                None,
            ),
            cases_page(language, menu("token"), &case_page_view(), Some(KEPT_LIMIT)),
            cases_page(language, menu("token"), &case_page_view(), None),
            cases_page(
                language,
                menu("token"),
                &CasePageView {
                    items: vec![],
                    next_cursor: None,
                },
                None,
            ),
            case_page(
                language,
                menu("token"),
                &case_detail_view("critical", "closed", Some("duplicate")),
                (&LinksPanel::Absent, &ObservablesPanel::Absent),
                Some("done_commented"),
            ),
            case_page(
                language,
                menu("token"),
                &case_detail_view("x", "y", None),
                (&LinksPanel::Absent, &ObservablesPanel::Absent),
                Some("done_commented"),
            ),
            case_page(
                language,
                menu("token"),
                &case_detail_view("low", "new", None),
                (&LinksPanel::Absent, &ObservablesPanel::Absent),
                Some("done_commented"),
            ),
            case_page(
                language,
                menu("token"),
                &case_detail_view("low", "in_progress", None),
                (&LinksPanel::Absent, &ObservablesPanel::Absent),
                Some("done_commented"),
            ),
            case_page(
                language,
                menu("token"),
                &case_detail_view("low", "closed", Some("benign")),
                (&LinksPanel::Absent, &ObservablesPanel::Absent),
                Some("done_commented"),
            ),
        ];
        let back = ("/cases".to_owned(), "nav_cases");
        rendered.extend(ERROR_KEYS.iter().map(|key| {
            let body = way_out(language, true, Some("note"), &error_body(language, key), Some(&back));
            layout(language, "title_error", Some(menu("token")), body)
        }));
        rendered.extend(ERROR_KEYS.iter().map(|key| {
            let body = way_out(language, false, None, &error_body(language, key), None);
            layout(language, "title_error", None, body)
        }));
        for markup in rendered {
            assert!(!markup.0.contains(MISSING_TEXT), "{}", markup.0);
            assert!(markup.0.contains("<!DOCTYPE html>"));
        }
    }
    for severity in SEVERITIES {
        assert!(!severity_class(severity).is_empty());
        assert!(ENGLISH.iter().any(|(key, _)| *key == severity_key(severity)));
    }
    Ok(())
}


fn folded(hit_count: Option<u64>, last_seen: Option<&str>) -> Alert {
    Alert {
        hit_count,
        last_seen: last_seen.map(str::to_owned),
        ..sample(Severity::Low, None)
    }
}


fn list_of(language: Language, alert: Alert) -> String {
    let page = AlertPage {
        items: vec![alert],
        next_cursor: None,
    };
    alerts_page(language, menu("token"), &page).into_string()
}


#[test]
fn the_count_is_the_folded_hits_or_one_in_every_language() -> TestResult {
    for (language, label) in [(Language::English, "Count"), (Language::French, "Nombre")] {
        for (hits, shown) in [(None, "1"), (Some(1), "1"), (Some(TWICE), "2"), (Some(u64::MAX), "18446744073709551615")] {
            let mut alert = folded(hits, None);
            alert.event_ids = vec!["e".to_owned(); KEPT_EVENTS];
            let list = list_of(language, alert.clone());
            assert!(list.contains(&format!("<th>{label}</th></tr></thead>")), "{list}");
            assert!(list.contains(&format!("<td>{shown}</td></tr>")), "{list}");
            assert_eq!(list.matches("<th>").count(), list.matches("<td").count(), "{list}");
            let page = alert_page(language, menu("token"), &detail(alert, None), &Meanings::default(), None).into_string();
            assert!(page.contains(&format!("<dt>{label}</dt><dd>{shown}</dd></dl>")), "{page}");
        }
    }
    Ok(())
}


#[test]
fn the_last_time_is_shown_only_when_present_cut_and_escaped() -> TestResult {
    let long = "9".repeat(MAX_FIELD_CHARS + EXTRA_CHARS);
    let cut = "9".repeat(MAX_FIELD_CHARS);
    for (language, label, omitted) in [
        (Language::English, "Last seen", text(Language::English, "omitted")),
        (Language::French, "Dernière observation", text(Language::French, "omitted")),
    ] {
        let raw = text(language, "raw_value");
        let shown = |last_seen: Option<&str>| {
            alert_page(
                language,
                menu("token"),
                &detail(folded(Some(TWICE), last_seen), None),
                &Meanings::default(),
                None,
            )
            .into_string()
        };
        assert!(!shown(None).contains(label));
        assert!(shown(Some("2026-12-23T11:18:22Z")).contains(&format!("<dt>{label}</dt><dd>2026-12-23 11:18:22 UTC</dd></dl>")));
        assert!(shown(Some(&long)).contains(&format!("<dt>{label} ({raw})</dt><dd>{cut}... [{EXTRA_CHARS} {omitted}]</dd></dl>")));
        let marked = shown(Some("<b>now</b>"));
        assert!(marked.contains(&format!("<dt>{label} ({raw})</dt><dd>&lt;b&gt;now&lt;/b&gt;</dd></dl>")) && !marked.contains("<b>"));
    }
    Ok(())
}


#[test]
fn the_pages_hold_no_script_and_no_inline_style() -> TestResult {
    let page = alerts_page(
        Language::English,
        menu("token"),
        &AlertPage {
            items: vec![sample(Severity::High, None)],
            next_cursor: None,
        },
    );
    assert!(!page.0.contains("<script"));
    assert!(!page.0.contains("style="));
    assert!(!page.0.contains("<a "));
    Ok(())
}


#[test]
fn clip_replaces_controls_and_marks_the_cut() -> TestResult {
    assert_eq!(
        clip(Language::English, "ab\ncd\u{202e}\u{2066}", CLIP_LIMIT),
        "ab\u{fffd}cd... [2 omitted]"
    );
    assert_eq!(
        clip(Language::English, "a\u{e0041}\u{61c}\u{115f}\u{2800}b", CLIP_LIMIT),
        "a\u{fffd}\u{fffd}\u{fffd}\u{fffd}... [1 omitted]"
    );
    assert_eq!(clip(Language::English, "abcdefgh", CLIP_LIMIT), "abcde... [3 omitted]");
    assert_eq!(clip(Language::French, "abcdefgh", CLIP_LIMIT), "abcde... [3 omis]");
    assert_eq!(optional(Language::English, None), "none");
    assert_eq!(optional(Language::French, Some(&"x".to_owned())), "x");
    Ok(())
}


#[test]
fn values_of_any_json_type_are_displayed() -> TestResult {
    assert_eq!(display_value(Language::English, &json!("text")), "text");
    assert_eq!(display_value(Language::English, &json!(NUMBER)), "3");
    assert_eq!(display_value(Language::English, &json!({"a": [1]})), "{\"a\":[1]}");
    Ok(())
}


const LONGEST_CASE_ID: usize = 128;


const BEFORE_YEAR_ZERO: i64 = -100_000_000_000;


fn case_summary(id: &str, severity: &str, status: &str) -> CaseSummaryView {
    CaseSummaryView {
        id: id.to_owned(),
        title: "t".to_owned(),
        severity: severity.to_owned(),
        status: status.to_owned(),
        assignee: None,
        case_type: None,
        created_at: 0,
        updated_at: 0,
        counts: CaseCountsView {
            tasks: 0,
            observables: 0,
            comments: 0,
            history: 0,
            alerts: 0,
        },
    }
}


fn case_page_view() -> CasePageView {
    CasePageView {
        items: vec![case_summary("ok-1", "low", "new"), case_summary("../x", "medium", "weird")],
        next_cursor: Some("c-_=".to_owned()),
    }
}


fn case_detail_view(severity: &str, status: &str, resolution: Option<&str>) -> CaseDetailView {
    CaseDetailView {
        summary: case_summary("ok-1", severity, status),
        description: resolution.map(str::to_owned),
        resolution: resolution.map(str::to_owned),
        template: None,
        tasks: vec![
            CaseTaskView {
                title: "a".to_owned(),
                status: "todo".to_owned(),
                due: None,
            },
            CaseTaskView {
                title: "b".to_owned(),
                status: "done".to_owned(),
                due: Some(0),
            },
        ],
    }
}


#[test]
fn a_case_id_outside_the_grammar_gets_no_write_form() -> TestResult {
    let mut case = case_detail_view("low", "new", None);
    case.summary.id = "../x".to_owned();
    let page = case_page(
        Language::English,
        menu("token"),
        &case,
        (&LinksPanel::Absent, &ObservablesPanel::Absent),
        None,
    )
    .0;
    assert!(!page.contains("method=\"post\" action=\"/cases/") && !page.contains("<textarea") && !page.contains("../x"));
    Ok(())
}


#[test]
fn the_write_forms_use_the_fixed_tables() -> TestResult {
    assert!(allowed_actions("weird").is_empty());
    assert_eq!(allowed_actions("new"), ["start", "close"]);
    assert_eq!(allowed_actions("in_progress"), ["close"]);
    assert_eq!(allowed_actions("closed"), ["reopen"]);
    for action in ACTIONS {
        assert!(ENGLISH.iter().any(|(key, _)| *key == action_key(action)), "{action}");
    }
    assert_eq!(action_key("drop"), "unknown");
    for resolution in RESOLUTIONS {
        assert_ne!(resolution_key(resolution), "unknown");
    }
    assert_eq!(checked_action("start", None), Some(("start", None)));
    assert_eq!(checked_action("close", Some("benign")), Some(("close", Some("benign"))));
    for (action, resolution) in [
        ("close", None),
        ("close", Some("x")),
        ("start", Some("benign")),
        ("x", None),
        ("", Some("benign")),
    ] {
        assert_eq!(checked_action(action, resolution), None, "{action} {resolution:?}");
    }
    Ok(())
}


#[test]
fn case_ids_follow_the_link_grammar() -> TestResult {
    let longest = "a".repeat(LONGEST_CASE_ID);
    let too_long = "a".repeat(LONGEST_CASE_ID + 1);
    for good in ["a", "A1", "case-1", "a.b_c", longest.as_str()] {
        assert!(valid_case_id(good), "{good}");
    }
    for bad in ["", "-x", ".x", "_x", "a/b", "a b", "a\n", "é", "%2e", too_long.as_str()] {
        assert!(!valid_case_id(bad), "{bad}");
    }
    Ok(())
}


#[test]
fn times_are_utc_rfc3339_or_unknown() -> TestResult {
    assert_eq!(format_time(Language::English, 0), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(Language::English, i64::MAX), "unknown");
    assert_eq!(format_time(Language::French, BEFORE_YEAR_ZERO), "inconnu");
    Ok(())
}


#[test]
fn case_enums_map_to_fixed_texts() -> TestResult {
    for (value, key) in [
        ("new", "status_new"),
        ("in_progress", "status_in_progress"),
        ("closed", "status_closed"),
        ("weird", "unknown"),
    ] {
        assert_eq!(status_key(value), key);
    }
    for (value, key) in [
        ("todo", "task_todo"),
        ("in_progress", "status_in_progress"),
        ("done", "task_done"),
        ("weird", "unknown"),
    ] {
        assert_eq!(task_status_key(value), key);
    }
    for (value, key) in [
        ("true_positive", "res_true_positive"),
        ("false_positive", "res_false_positive"),
        ("benign", "res_benign"),
        ("duplicate", "res_duplicate"),
        ("other", "res_other"),
        ("weird", "unknown"),
    ] {
        assert_eq!(resolution_key(value), key);
    }
    for (value, key, class) in [
        ("low", "sev_low", "sev-low"),
        ("medium", "sev_medium", "sev-medium"),
        ("high", "sev_high", "sev-high"),
        ("critical", "sev_critical", "sev-critical"),
        ("weird", "unknown", "sev-unknown"),
    ] {
        assert_eq!(case_severity_key(value), key);
        assert_eq!(case_severity_class(value), class);
    }
    Ok(())
}


const ATTRIBUTE_COUNT: u64 = 2;


const UNREADABLE_ROWS: usize = 3;


fn asset_summary_view() -> AssetSummaryView {
    AssetSummaryView {
        id: "srv/1".to_owned(),
        kind: "server".to_owned(),
        lifecycle: "active".to_owned(),
        counts: AssetCountsView {
            keys: 1,
            attributes: ATTRIBUTE_COUNT,
            open_conflicts: 0,
        },
    }
}


fn asset_page_view(next: Option<&str>) -> AssetPageView {
    AssetPageView {
        items: vec![asset_summary_view()],
        next_cursor: next.map(str::to_owned),
    }
}


fn asset_detail_view(truncated: bool) -> AssetDetailView {
    AssetDetailView {
        summary: asset_summary_view(),
        keys: vec![AssetKeyView {
            key: "serial".to_owned(),
            value: "A1".to_owned(),
        }],
        attributes: vec![AssetAttributeView {
            name: "os".to_owned(),
            value: "linux".to_owned(),
            source: "agent".to_owned(),
        }],
        truncated,
    }
}


#[test]
fn unreadable_asset_rows_are_one_fixed_row() -> TestResult {
    let mut bad_kind = asset_summary_view();
    bad_kind.kind = "k\u{e0041}".to_owned();
    let mut bad_life = asset_summary_view();
    bad_life.lifecycle = "l\u{61c}".to_owned();
    let mut bad_id = asset_summary_view();
    bad_id.id = "gap:\u{115f}".to_owned();
    let page = AssetPageView {
        items: vec![bad_kind, bad_life, bad_id, asset_summary_view()],
        next_cursor: None,
    };
    let html = assets_page(Language::English, menu("token"), &page, None).into_string();
    assert_eq!(html.matches("Unreadable asset.").count(), UNREADABLE_ROWS);
    assert_eq!(html.matches("action=\"/assets/srv%2F1\"").count(), 1);
    assert!(!html.contains("gap:") && !html.contains('\u{e0041}'));
    Ok(())
}


#[test]
fn whitespace_twins_of_an_asset_id_are_unreadable() -> TestResult {
    let twins = [
        "serial:victim ",
        " serial:victim",
        "serial_number: victim",
        "serial:vic  tim",
        "serial:victim\u{a0}",
        "serial:vic\u{3000}tim",
        "serial:victim\u{2003}",
    ];
    let mut items: Vec<AssetSummaryView> = twins
        .iter()
        .map(|twin| {
            let mut asset = asset_summary_view();
            asset.id = (*twin).to_owned();
            asset
        })
        .collect();
    let mut plain = asset_summary_view();
    plain.id = "serial:vic tim".to_owned();
    items.push(plain);
    let page = AssetPageView { items, next_cursor: None };
    let html = assets_page(Language::English, menu("token"), &page, None).into_string();
    assert_eq!(html.matches("Unreadable asset.").count(), twins.len());
    assert_eq!(html.matches("action=\"/assets/serial%3Avic%20tim\"").count(), 1);
    assert!(!html.contains("victim"));
    assert!(valid_asset_id("serial:victim") && !twins.iter().any(|twin| valid_asset_id(twin)));
    Ok(())
}


#[test]
fn a_long_asset_id_is_shown_whole_and_non_composed_twins_are_unreadable() -> TestResult {
    let long_id = format!("serial_number:{}1", "L".repeat(LONG_ID_FILLER));
    let twins = [
        "cafe\u{301}",
        "\u{212b}X",
        "a\u{307}\u{323}z",
        "\u{212a}1",
        "serial_number:\u{5d0}12",
        "serial_number:12\u{5d0}",
        "serial_number:\u{627}\u{661}",
    ];
    let mut items: Vec<AssetSummaryView> = [long_id.as_str(), "caf\u{e9}"]
        .iter()
        .chain(twins.iter())
        .map(|id| {
            let mut asset = asset_summary_view();
            asset.id = (*id).to_owned();
            asset
        })
        .collect();
    let mut other = asset_summary_view();
    other.id = format!("serial_number:{}2", "L".repeat(LONG_ID_FILLER));
    items.push(other);
    let page = AssetPageView { items, next_cursor: None };
    let html = assets_page(Language::English, menu("token"), &page, None).into_string();
    assert!(html.contains(&format!(">{long_id}<")) && !html.contains("omitted"));
    assert!(html.contains(&format!(">serial_number:{}2<", "L".repeat(LONG_ID_FILLER))));
    assert_eq!(html.matches("Unreadable asset.").count(), twins.len());
    assert_eq!(html.matches("action=\"/assets/caf%C3%A9\"").count(), 1);
    Ok(())
}


const SAMPLE_SCORE: u64 = 70;


const SAMPLE_USED: u64 = 4;


const SAMPLE_DROPPED: u64 = 2;


const SAMPLE_READ: u64 = 11;


const SAMPLE_CAP: u64 = 22;


fn risk_entity_sample(kind: &str, id: &str) -> RiskEntityView {
    RiskEntityView {
        kind: kind.to_owned(),
        id: id.to_owned(),
        value: SAMPLE_SCORE,
        contributions_used: SAMPLE_USED,
        contributions_dropped: SAMPLE_DROPPED,
    }
}


fn risk_bound(limit: &str) -> Option<RiskTruncatedView> {
    Some(RiskTruncatedView {
        limit: limit.to_owned(),
        read: SAMPLE_READ,
        cap: SAMPLE_CAP,
    })
}


#[test]
fn the_risk_pages_name_the_bound_in_both_languages() -> TestResult {
    for language in LANGUAGES {
        for limit in ["alerts", "contributions", "entities", "other"] {
            let list = RiskListView {
                computed_at: 0,
                alerts_read: 1,
                truncated: risk_bound(limit),
                entities: vec![risk_entity_sample("user", "alice"), risk_entity_sample("host", "web01")],
            };
            let detail = RiskDetailView {
                computed_at: 0,
                truncated: risk_bound(limit),
                entity: risk_entity_sample("user", "alice"),
            };
            for markup in [
                risk_page(language, menu("token"), &list),
                risk_entity_page(language, menu("token"), &detail),
            ] {
                assert!(!markup.0.contains(MISSING_TEXT), "{}", markup.0);
                assert!(markup.0.contains(&SAMPLE_READ.to_string()) && markup.0.contains(&SAMPLE_CAP.to_string()) && markup.0.contains("<meter"));
                assert!(!markup.0.contains("{limit}") && !markup.0.contains("{read}") && !markup.0.contains("{cap}"));
            }
        }
    }
    Ok(())
}


const LONG_ID_CHARS: usize = 300;


#[test]
fn a_risk_id_longer_than_the_field_cut_is_printed_whole() -> TestResult {
    let long_id = "h".repeat(LONG_ID_CHARS);
    let entity = risk_entity_sample("host", &long_id);
    let detail = RiskDetailView {
        computed_at: 0,
        truncated: None,
        entity: entity.clone(),
    };
    for language in LANGUAGES {
        let row = risk_row(language, &entity).0;
        assert!(row.contains(&format!(">{long_id}<")), "{row}");
        let page = risk_entity_page(language, menu("token"), &detail).0;
        assert!(page.contains(&format!(" {long_id}</h1>")), "{page}");
    }
    Ok(())
}


#[test]
fn shell_close_reasons_map_to_fixed_texts_and_anything_else_is_none() -> TestResult {
    for (reason, key) in [
        ("idle_timeout", "shell_reason_idle_timeout"),
        ("max_duration", "shell_reason_max_duration"),
        ("recording_failed", "shell_reason_recording_failed"),
        ("channel_dead", "shell_reason_channel_dead"),
        ("user_close", "shell_reason_user_close"),
        ("clock_skew", "shell_reason_clock_skew"),
    ] {
        assert_eq!(shell_reason_key(reason), Some(key));
        assert!(ENGLISH.iter().chain(FRENCH.iter()).any(|(found, _)| *found == key));
    }
    for other in ["", "evil", "IDLE_TIMEOUT", "user_close\u{1b}"] {
        assert_eq!(shell_reason_key(other), None);
    }
    Ok(())
}


#[test]
fn dhcp_actions_map_to_fixed_texts() -> TestResult {
    for (action, key) in [
        ("lease-assigned", "dhcp_action_assigned"),
        ("lease-released", "dhcp_action_released"),
        ("lease-declined", "dhcp_action_declined"),
        ("lease-expired-reclaimed", "dhcp_action_reclaimed"),
        ("lease-state-9", "dhcp_action_other"),
        ("evil", "dhcp_action_other"),
    ] {
        assert_eq!(dhcp_action_key(action), key);
    }
    Ok(())
}


#[test]
fn posture_status_and_severity_map_to_fixed_texts() -> TestResult {
    for (status, key) in [
        ("PASS", "posture_status_pass"),
        ("FAIL", "posture_status_fail"),
        ("MANUAL", "posture_status_manual"),
        ("MUTED", "posture_status_muted"),
        ("fail", "unknown"),
        ("evil\u{1b}", "unknown"),
    ] {
        assert_eq!(posture_status_key(status), key);
    }
    for (severity, key) in [
        ("Unknown", "posture_sev_unknown"),
        ("Informational", "posture_sev_informational"),
        ("Low", "sev_low"),
        ("Medium", "sev_medium"),
        ("High", "sev_high"),
        ("Critical", "sev_critical"),
        ("Fatal", "posture_sev_fatal"),
        ("Other", "posture_sev_other"),
        ("critical", "unknown"),
        ("evil", "unknown"),
    ] {
        assert_eq!(posture_severity_key(severity), key);
    }
    Ok(())
}


#[test]
fn a_posture_time_is_utc_or_a_fixed_marker() -> TestResult {
    assert_eq!(posture_time(Language::English, None), "-");
    assert_eq!(posture_time(Language::English, Some(0)), "1970-01-01T00:00:00Z");
    assert_eq!(posture_time(Language::English, Some(-1)), "1969-12-31T23:59:59Z");
    assert_eq!(posture_time(Language::French, Some(i64::MAX)), "inconnu");
    Ok(())
}
