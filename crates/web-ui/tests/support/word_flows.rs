use super::set_mode;
use super::way_out_flows::{plant_deployments, routes, sample, NOT_PAGES};
use crate::harness::{fire, get, get_with, harness, login_body, login_csrf, menu, post_form, sign_in, terminal_switched, Reply, Req};
use crate::stub::Mode;
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use web_ui::api::{failure_word, heartbeats_word, HOST_STOP_WORDS, NETWORK_SEEN_SECONDS};
use web_ui::error::ApiFailure;
use web_ui::model::{
    BackupItem, BackupListView, HostCell, HostOs, HostRow, HostSeen, HostVersion, HostsView, InterfacesCell, Language, LastMetric, NetworkHostRow,
    NetworkRow, NetworkSeen, NetworkView, RiskTruncatedView, SystemCell, TrafficCell, VulnCell, WorkstationRow, WorkstationsView,
};
use web_ui::pages::{
    backup_page, failed_text, hosts_page, network_failed_text, network_hosts_stopped_text, network_page, network_seen_texts, network_stopped_text,
    risk_banner, silent_text, traffic_text, vuln_cell_text, word_text, workstations_page, HOST_WORDS,
};
use web_ui::strings::{text, FRENCH, TRIAGE_STATUSES};


const LANGUAGES: [Language; 2] = [Language::English, Language::French];


/// Each word of `api.rs` and what a person reads.
const WORDS: [(&str, &str, &str); 8] = [
    ("os unknown", "unknown system", "système inconnu"),
    ("not scanned", "not scanned", "non analysé"),
    ("busy", "busy", "occupé"),
    ("unavailable", "unavailable", "indisponible"),
    ("bound", "too much data", "trop de données"),
    ("forbidden", "access denied", "accès refusé"),
    ("timeout", "too slow", "délai dépassé"),
    ("reset", "counter reset", "compteur remis à zéro"),
];


/// The English words that no French page draws, unless the platform sent them.
const ENGLISH_WORDS: [&str; 9] = [
    "busy",
    "unavailable",
    "unknown",
    "bound",
    "forbidden",
    "timeout",
    "reset",
    "scanned",
    "omitted",
];


/// The values of the stub that are one of these words, each with the page that shows it.
const SENT_WORDS: [(&str, &str); 1] = [("/backups", "timeout")];


const SENTENCES: [(&str, &str, &str); 11] = [
    (
        "error_unavailable",
        "This part of Ostyr is not answering. Try again in a few minutes.",
        "Cette partie d'Ostyr ne répond pas. Réessayez dans quelques minutes.",
    ),
    (
        "error_full",
        "Too many requests at once. Wait one minute, then reload the page.",
        "Trop de demandes en même temps. Attendez une minute, puis rechargez la page.",
    ),
    (
        "error_forbidden",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
        "Votre compte n'a pas accès à cette page. Demandez ce droit à l'administrateur d'Ostyr.",
    ),
    (
        "error_read_limit",
        "Too many events to read at once. Choose a shorter period or a single machine.",
        "Trop d'événements à lire d'un coup. Choisissez une période plus courte ou une seule machine.",
    ),
    (
        "events_tie",
        "Too many events at the same instant: this list is not complete.",
        "Trop d'événements au même instant : cette liste n'est pas complète.",
    ),
    ("vulns_kev", "Already used by attackers (KEV)", "Déjà utilisée par des attaquants (KEV)"),
    (
        "network_stopped",
        "Incomplete list: {unread} of {total} devices could not be checked ({word}).",
        "Liste incomplète : {unread} appareils sur {total} n'ont pas pu être vérifiés ({word}).",
    ),
    (
        "network_hosts_stopped",
        "Incomplete list: {unread} of {total} machines could not be checked ({word}).",
        "Liste incomplète : {unread} machines sur {total} n'ont pas pu être vérifiées ({word}).",
    ),
    (
        "hosts_more",
        "This page does not show all your machines. The full list is under \"Assets\".",
        "Cette page ne montre pas toutes vos machines. La liste complète est dans « Actifs ».",
    ),
    (
        "risk_truncated",
        "Incomplete scores: too many alerts to count. A low score does not mean that all is well. Limit reached: {limit} (read: {read}, maximum: {cap}).",
        "Scores incomplets : trop d'alertes à compter. Un score bas ne veut pas dire que tout va bien. Limite atteinte : {limit} (lus : {read}, maximum : {cap}).",
    ),
    (
        "triage_new",
        "Nobody has looked at this alert yet. Say what it was: acknowledged, closed or false positive.",
        "Personne n'a encore regardé cette alerte. Dites ce que c'était : prise en compte, clôturée ou faux positif.",
    ),
];


const OTHER_LIMIT_SECONDS: u64 = 1_800;


const READ: u64 = 41;


const CAP: u64 = 40;


/// More pages than this were drawn by the sweep, or it looked at nothing.
const SWEPT_PAGES: usize = 200;


/// The text between two tags, one entry for each, without the empty ones.
fn text_nodes(body: &str) -> Vec<&str> {
    body.split('<')
        .filter_map(|part| part.split_once('>').map(|(_, drawn)| drawn.trim()))
        .filter(|drawn| !drawn.is_empty())
        .collect()
}


/// The drawn texts that hold one of the English words and are not, whole, a value the platform sent.
fn english_nodes<'a>(body: &'a str, sent: &[&str]) -> Vec<&'a str> {
    text_nodes(body)
        .into_iter()
        .filter(|drawn| !sent.contains(drawn))
        .filter(|drawn| {
            drawn
                .split(|letter: char| !letter.is_alphanumeric())
                .any(|word| ENGLISH_WORDS.contains(&word.to_lowercase().as_str()))
        })
        .collect()
}


fn in_french(request: Req) -> Req {
    Req {
        language: Some("fr".to_owned()),
        ..request
    }
}


fn failed_row(word: &'static str, seen: HostSeen) -> HostRow {
    HostRow {
        id: "name:agent:pc01".to_owned(),
        seen,
        version: HostVersion::Failed(word),
        cpu: HostCell::Failed(word),
        memory: HostCell::Failed(word),
        disk: HostCell::Failed(word),
    }
}


/// The three pages of the machines with this word in every place that can hold one.
fn failed_pages(language: Language, word: &'static str) -> Vec<String> {
    let seen = [HostSeen::Failed(word), HostSeen::NotHeard(LastMetric::Failed(word))];
    let hosts = HostsView {
        rows: seen.iter().map(|found| failed_row(word, *found)).collect(),
        more: true,
        silent: true,
    };
    let stations = WorkstationsView {
        rows: seen
            .iter()
            .map(|found| WorkstationRow {
                row: failed_row(word, *found),
                os: HostOs::Failed(word),
                system: SystemCell::Unknown,
                vulns: VulnCell::Failed(word),
            })
            .collect(),
        more: true,
        silent: true,
        left_out: 1,
    };
    let network = NetworkView {
        rows: vec![NetworkRow {
            id: "name:netdev:sw1".to_owned(),
            detail: Err(word),
            seen: NetworkSeen::Failed(word),
        }],
        over_cap: true,
        unsearched: true,
        list_failed: Some(word),
        stopped: Some(word),
        hosts: vec![NetworkHostRow {
            id: "name:agent:pc01".to_owned(),
            interfaces: InterfacesCell::Failed(word),
            receive: TrafficCell::Failed(word),
            transmit: TrafficCell::Reset,
        }],
        hosts_found: 1,
        hosts_stopped: Some(word),
    };
    vec![
        hosts_page(language, menu("tok"), &hosts).into_string(),
        workstations_page(language, menu("tok"), &stations).into_string(),
        network_page(language, menu("tok"), &network).into_string(),
    ]
}


#[test]
fn each_word_has_its_own_text_in_both_languages() -> TestResult {
    assert_eq!(HOST_WORDS.map(|(word, _)| word), WORDS.map(|(word, _, _)| word));
    for (word, english, french) in WORDS {
        assert_eq!(failed_text(Language::English, word), format!("n/a ({english})"));
        assert_eq!(failed_text(Language::French, word), format!("n/d ({french})"));
        assert_eq!(network_failed_text(Language::English, word), format!("n/a {english}"));
        assert_eq!(network_failed_text(Language::French, word), format!("n/d {french}"));
    }
    assert_eq!(word_text(Language::French, "<b>new</b>"), "inconnu");
    Ok(())
}


#[test]
fn each_cause_gives_its_own_word() -> TestResult {
    let french = |failure: &ApiFailure| word_text(Language::French, failure_word(failure));
    assert_eq!(french(&ApiFailure::Throttled), "occupé");
    assert_eq!(french(&ApiFailure::Forbidden), "accès refusé");
    assert_eq!(french(&ApiFailure::TooLarge), "trop de données");
    assert_eq!(french(&ApiFailure::Status(StatusCode::BAD_GATEWAY.as_u16())), "indisponible");
    assert_eq!(word_text(Language::French, heartbeats_word(&ApiFailure::ReadLimit)), "trop de données");
    assert_eq!(
        HOST_STOP_WORDS.map(|word| word_text(Language::French, word)),
        ["occupé", "accès refusé", "délai dépassé"]
    );
    assert_eq!(traffic_text(Language::French, &TrafficCell::Reset), "n/d compteur remis à zéro");
    assert_eq!(vuln_cell_text(Language::French, &VulnCell::NotScanned), "n/d (non analysé)");
    Ok(())
}


#[test]
fn the_silent_line_says_the_limit_of_the_page() -> TestResult {
    assert_eq!(silent_text(Language::English, OTHER_LIMIT_SECONDS), "no message for over 30 min");
    assert_eq!(silent_text(Language::French, OTHER_LIMIT_SECONDS), "aucun message depuis plus de 30 min");
    for language in LANGUAGES {
        let (_, state) = network_seen_texts(language, &NetworkSeen::Silent(1));
        assert_eq!(state, silent_text(language, NETWORK_SEEN_SECONDS));
    }
    Ok(())
}


#[test]
fn a_stop_says_what_is_missing_why_and_what_to_do() -> TestResult {
    let row = |seen: NetworkSeen| NetworkRow {
        id: "name:netdev:sw1".to_owned(),
        detail: Err("busy"),
        seen,
    };
    let rows = [
        row(NetworkSeen::Failed("busy")),
        row(NetworkSeen::NoEvents),
        row(NetworkSeen::Failed("forbidden")),
    ];
    assert_eq!(
        network_stopped_text(Language::French, "busy", &rows),
        "Liste incomplète : 1 appareils sur 3 n'ont pas pu être vérifiés (occupé). Rechargez la page dans une minute."
    );
    assert_eq!(
        network_stopped_text(Language::English, "forbidden", &rows),
        "Incomplete list: 1 of 3 devices could not be checked (access denied)."
    );
    let host = |receive: TrafficCell| NetworkHostRow {
        id: "name:agent:pc01".to_owned(),
        interfaces: InterfacesCell::Missing,
        receive,
        transmit: TrafficCell::Missing,
    };
    let hosts = [host(TrafficCell::Failed("timeout")), host(TrafficCell::Missing)];
    assert_eq!(
        network_hosts_stopped_text(Language::French, "timeout", &hosts),
        "Liste incomplète : 1 machines sur 2 n'ont pas pu être vérifiées (délai dépassé). Rechargez la page dans une minute."
    );
    assert_eq!(
        network_hosts_stopped_text(Language::French, "forbidden", &hosts),
        "Liste incomplète : 0 machines sur 2 n'ont pas pu être vérifiées (accès refusé)."
    );
    Ok(())
}


#[test]
fn the_sentences_name_the_words_of_the_pages() -> TestResult {
    for (key, english, french) in SENTENCES {
        assert_eq!(text(Language::English, key), english);
        assert_eq!(text(Language::French, key), french);
    }
    for language in LANGUAGES {
        assert!(text(language, "hosts_more").contains(text(language, "nav_assets")));
        for status in TRIAGE_STATUSES {
            let label = text(language, &format!("triage_{status}")).to_lowercase();
            assert!(text(language, "triage_new").contains(&label), "{label}");
        }
    }
    Ok(())
}


#[test]
fn the_banner_of_the_scores_keeps_its_figures_and_draws_no_name_of_the_platform() -> TestResult {
    let bound = |limit: &str| {
        Some(RiskTruncatedView {
            limit: limit.to_owned(),
            read: READ,
            cap: CAP,
        })
    };
    let known = risk_banner(Language::French, &bound("alerts")).into_string();
    assert!(known.contains("Limite atteinte : alertes (lus : 41, maximum : 40)."), "{known}");
    let hostile = risk_banner(Language::French, &bound("<b>timeout</b>")).into_string();
    assert!(
        hostile.contains("Limite atteinte : inconnu (lus : 41") && !hostile.contains("timeout"),
        "{hostile}"
    );
    Ok(())
}


/// A guest reads that a part does not answer and to try again, and nothing of what failed.
#[tokio::test]
async fn a_guest_is_told_to_try_again_and_nothing_of_what_failed() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let csrf = login_csrf(&rig).await?;
    let request = post_form(
        "/login",
        vec![format!("__Host-ostyr_login={csrf}")],
        &login_body(&csrf, "broken", "secret"),
    );
    let reply = fire(&rig, in_french(request)).await?;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    let body = reply.body.replace("&#39;", "'");
    assert!(
        text_nodes(&body).contains(&"Cette partie d'Ostyr ne répond pas. Réessayez dans quelques minutes."),
        "{body}"
    );
    for told in ["service", "127.0.0.1", "http:", "500", "502"] {
        assert!(!body.contains(told), "{told}: {body}");
    }
    Ok(())
}


/// Every page read by its address, in French, whatever the platform answers, the sign-in page included.
#[tokio::test]
async fn no_english_word_is_drawn_on_a_french_page() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    terminal_switched(&rig.state, true);
    let session = sign_in(&rig).await?;
    let mut drawn: Vec<(String, Reply)> = vec![("/login".to_owned(), fire(&rig, in_french(get("/login"))).await?)];
    for mode in [
        Mode::Normal,
        Mode::Hostile,
        Mode::Status(StatusCode::FORBIDDEN),
        Mode::Status(StatusCode::NOT_FOUND),
        Mode::Status(StatusCode::TOO_MANY_REQUESTS),
        Mode::Status(StatusCode::BAD_REQUEST),
        Mode::Status(StatusCode::SERVICE_UNAVAILABLE),
    ] {
        set_mode(&rig, mode)?;
        plant_deployments(&rig, StatusCode::OK)?;
        for (route, _) in routes()
            .into_iter()
            .filter(|(route, methods)| methods.starts_with("get(") && !methods.contains("show_parent") && !NOT_PAGES.contains(route))
        {
            let reply = fire(&rig, in_french(get_with(&sample(route), &session))).await?;
            drawn.push((route.to_owned(), reply));
        }
    }
    let pages: Vec<&(String, Reply)> = drawn.iter().filter(|(_, reply)| reply.body.contains("<html lang=\"fr\">")).collect();
    assert!(pages.len() > SWEPT_PAGES, "{}", pages.len());
    for (route, reply) in pages {
        let sent: Vec<&str> = SENT_WORDS.iter().filter(|(page, _)| page == route).map(|(_, word)| *word).collect();
        assert_eq!(english_nodes(&reply.body, &sent), Vec::<&str>::new(), "{route} {}", reply.status);
    }
    Ok(())
}


#[test]
fn no_failed_read_leaves_an_english_word_on_a_french_page() -> TestResult {
    for (word, _, french) in WORDS {
        for page in failed_pages(Language::French, word) {
            assert_eq!(english_nodes(&page, &[]), Vec::<&str>::new(), "{word}");
            assert!(page.contains(french), "{word}: {page}");
        }
    }
    let sentences: Vec<&str> = FRENCH.iter().map(|(_, sentence)| *sentence).collect();
    assert_eq!(
        english_nodes(&format!("<div>{}</div>", sentences.join("</div><div>")), &[]),
        Vec::<&str>::new()
    );
    Ok(())
}


/// A value of the platform that is one of the words is its own: it is drawn, escaped, and the sweep lets it pass only when it is named.
#[test]
fn a_word_the_platform_sent_is_drawn_escaped_and_let_through() -> TestResult {
    let page = |category: &str| -> Result<String, TestError> {
        let item: BackupItem = serde_json::from_value(crate::stub::backup_item("repo", "host", "run_error", Some(category)))?;
        let view = BackupListView {
            items: vec![item],
            truncated: false,
        };
        Ok(backup_page(Language::French, menu("tok"), &view).into_string())
    };
    let plain = page("timeout")?;
    assert_eq!(english_nodes(&plain, &["timeout"]), Vec::<&str>::new());
    assert_eq!(english_nodes(&plain, &[]), ["timeout"]);
    let hostile = page("<b>busy</b>")?;
    assert!(!hostile.contains("<b>"), "{hostile}");
    assert_eq!(english_nodes(&hostile, &[]), ["&lt;b&gt;busy&lt;/b&gt;"]);
    assert_eq!(english_nodes(&hostile, &["&lt;b&gt;busy&lt;/b&gt;"]), Vec::<&str>::new());
    Ok(())
}
