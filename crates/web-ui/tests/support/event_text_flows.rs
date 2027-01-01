use super::{assert_hardened, LogBuffer};
use crate::harness::{fire, get, get_with, harness, sign_in, without_tokens, Harness, Reply, Req};
use crate::logging::ANCHOR;
use crate::stub::{event_fields, event_item, Mode, EVENTS_BEFORE_MS, EVENTS_PAGE_ITEMS};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::sync::LazyLock;
use tracing::Dispatch;
use web_ui::api::MAX_BODY_BYTES;
use web_ui::pages::{EVENT_COLUMNS, EVENT_CUT_MESSAGE, STYLESHEET};


const API_CUT: usize = 512;


const COLUMNS: usize = 12;


const PAIR: usize = 2;


const LEFT_OUT: u64 = 3_584;


const TEXT_ROW: &str = "<tr><td class=\"log\" colspan=\"12\"><strong>Log text</strong><div class=\"comment\">";


const TEXT_RULE: &str = ".log,.log>div{overflow-wrap:anywhere;white-space:pre-wrap;overflow:hidden}";


const NOTICE: &str = "[3584 bytes omitted]";


const MARKER: &str = "LG1B-MARKER-7f3a";


const CAP_DIVISOR: usize = 4;


const WIDE: usize = 128;


const NARROW: usize = 64;


const CATEGORIES: usize = 8;


const RIGHT_TO_LEFT_LETTERS: usize = 200;


fn text_item(message: &str, omitted: u64) -> Result<Value, TestError> {
    let mut item = event_item(EVENTS_BEFORE_MS, &event_fields());
    let fields = item.as_object_mut().ok_or("no object")?;
    fields.insert("message".to_owned(), json!(message));
    fields.insert("message_omitted".to_owned(), json!(omitted));
    Ok(item)
}


async fn page_of(items: Vec<Value>, language: Option<&str>) -> Result<(Harness, Reply), TestError> {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    *rig.stub.state.events_items.lock().map_err(|_| "poisoned")? = Some(items);
    let request = Req {
        language: language.map(str::to_owned),
        ..get_with("/events", &session)
    };
    let reply = fire(&rig, request).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_hardened(&reply);
    Ok((rig, reply))
}


async fn body_of(items: Vec<Value>) -> Result<String, TestError> {
    Ok(page_of(items, None).await?.1.body)
}


fn text_row(shown: &str, after: &str) -> String {
    format!("{TEXT_ROW}{shown}</div>{after}</td></tr>")
}


#[tokio::test]
async fn hostile_text_is_inert_in_its_own_element() -> TestResult {
    let hostile = "</div></td></tr><script>alert(1)</script>\"'&\u{202e}\u{1b}[31m\nnext\tend";
    let body = body_of(vec![text_item(hostile, 0)?]).await?;
    let shown = "&lt;/div&gt;&lt;/td&gt;&lt;/tr&gt;&lt;script&gt;alert(1)&lt;/script&gt;&quot;'&amp;\u{fffd}\u{fffd}[31m\u{fffd}next\u{fffd}end";
    assert!(body.contains(&text_row(shown, "")), "{body}");
    assert!(!body.contains("<script>alert"));
    Ok(())
}


#[tokio::test]
async fn every_kind_of_invisible_character_is_shown_as_a_mark() -> TestResult {
    let hidden = [
        '\u{0}',
        '\u{7}',
        '\u{85}',
        '\u{ad}',
        '\u{61c}',
        '\u{200b}',
        '\u{200d}',
        '\u{200e}',
        '\u{200f}',
        '\u{2028}',
        '\u{2029}',
        '\u{202a}',
        '\u{202b}',
        '\u{202c}',
        '\u{202d}',
        '\u{202e}',
        '\u{2060}',
        '\u{2066}',
        '\u{2067}',
        '\u{2068}',
        '\u{2069}',
        '\u{feff}',
        '\u{fe0f}',
        '\u{3164}',
        '\u{115f}',
        '\u{2800}',
        '\u{e000}',
        '\u{e0041}',
    ];
    let items = hidden
        .iter()
        .map(|character| text_item(&format!("a{character}b"), 0))
        .collect::<Result<Vec<Value>, TestError>>()?;
    let body = body_of(items).await?;
    assert_eq!(body.matches(&text_row("a\u{fffd}b", "")).count(), hidden.len(), "{body}");
    assert!(!body.chars().any(|character| hidden.contains(&character)));
    Ok(())
}


#[tokio::test]
async fn the_count_left_out_is_shown_only_when_there_is_one() -> TestResult {
    let whole = body_of(vec![text_item("a  b ", 0)?]).await?;
    assert!(whole.contains(&text_row("a  b ", "")) && !whole.contains("omitted"), "{whole}");
    let cut = body_of(vec![text_item("a  b ", LEFT_OUT)?, text_item("c", 1)?]).await?;
    assert!(
        cut.contains(&text_row("a  b ", &format!("<span class=\"notice\">{NOTICE}</span>"))),
        "{cut}"
    );
    assert!(cut.contains(&text_row("c", "<span class=\"notice\">[1 byte omitted]</span>")), "{cut}");
    let (_rig, french) = page_of(vec![text_item("a  b ", LEFT_OUT)?], Some("fr")).await?;
    assert!(french.body.contains("<strong>Texte du journal</strong>") && french.body.contains("[3584 octets omis]"));
    Ok(())
}


#[tokio::test]
async fn a_line_that_reads_like_our_notice_stays_inside_the_text() -> TestResult {
    let body = body_of(vec![text_item(NOTICE, 0)?, text_item(&format!("Log text {NOTICE}"), LEFT_OUT)?]).await?;
    assert!(body.contains(&text_row(NOTICE, "")), "{body}");
    let real = format!("<span class=\"notice\">{NOTICE}</span>");
    assert!(body.contains(&text_row(&format!("Log text {NOTICE}"), &real)), "{body}");
    assert_eq!(body.matches(&real).count(), 1);
    Ok(())
}


#[tokio::test]
async fn an_event_without_text_or_from_an_older_api_has_no_second_row() -> TestResult {
    let old = event_item(EVENTS_BEFORE_MS, &event_fields());
    assert!(old.get("message").is_none());
    let body = body_of(vec![text_item("", 0)?, old]).await?;
    assert_eq!(body.matches("<td>srv-1</td>").count(), PAIR);
    assert!(!body.contains("class=\"log\"") && !body.contains("Log text"), "{body}");
    Ok(())
}


#[tokio::test]
async fn each_text_follows_its_own_event_and_makes_no_link_or_form() -> TestResult {
    let address = format!("https://evil.test/{MARKER} <form action=\"/logout\"><a href=\"//evil.test\">");
    let first = body_of(vec![event_item(EVENTS_BEFORE_MS, &event_fields())]).await?;
    let letters = "\u{5d0}".repeat(RIGHT_TO_LEFT_LETTERS);
    let body = body_of(vec![text_item(&address, 0)?, text_item(&letters, 0)?]).await?;
    assert_eq!(body.matches(MARKER).count(), 1);
    assert_eq!(body.matches("<form").count(), first.matches("<form").count());
    assert!(!body.contains("<a ") && !body.contains("action=\"/logout\"><a"));
    assert_eq!(body.matches(&format!("<td>sshd</td></tr>{TEXT_ROW}")).count(), PAIR);
    assert!(body.contains(&text_row(&letters, "")));
    Ok(())
}


#[tokio::test]
async fn the_text_cell_wraps_a_word_of_512_characters_and_clips_stacked_marks() -> TestResult {
    let word = "w".repeat(API_CUT);
    let stacked = "\u{301}".repeat(API_CUT);
    let longer = "x".repeat(API_CUT + 1);
    let body = body_of(vec![text_item(&word, 0)?, text_item(&stacked, 0)?, text_item(&longer, 0)?]).await?;
    assert_eq!((EVENT_CUT_MESSAGE, EVENT_COLUMNS.len()), (API_CUT, COLUMNS));
    assert!(body.contains(&text_row(&word, "")) && body.contains(&text_row(&stacked, "")));
    assert!(body.contains(&text_row(&format!("{}... [1 omitted]", "x".repeat(API_CUT)), "")));
    assert!(STYLESHEET.contains(TEXT_RULE));
    let served = fire(&harness(Mode::Normal).await?, get("/style.css")).await?;
    assert!(served.body.contains(TEXT_RULE));
    Ok(())
}


fn worst_item() -> Value {
    let wide = "\u{1}".repeat(WIDE);
    let narrow = "\u{1}".repeat(NARROW);
    json!({
        "time_ms": EVENTS_BEFORE_MS, "ingested_ms": EVENTS_BEFORE_MS, "host": wide, "host_omitted": u64::MAX, "kind": narrow, "kind_omitted": u64::MAX,
        "category": vec![narrow.clone(); CATEGORIES], "category_omitted": u64::MAX, "category_cut": u64::MAX,
        "action": wide, "action_omitted": u64::MAX, "outcome": narrow, "outcome_omitted": u64::MAX, "dataset": wide, "dataset_omitted": u64::MAX,
        "user": wide, "user_omitted": u64::MAX, "source_ip": narrow, "source_ip_omitted": u64::MAX,
        "destination_ip": narrow, "destination_ip_omitted": u64::MAX, "destination_port": u16::MAX, "process": wide, "process_omitted": u64::MAX,
        "message": "\u{1}".repeat(API_CUT), "message_omitted": u64::MAX
    })
}


#[tokio::test]
async fn fifty_worst_rows_of_about_640_kb_fit_the_cap_of_1_mib() -> TestResult {
    let items = vec![worst_item(); EVENTS_PAGE_ITEMS];
    let bytes = serde_json::to_vec(&items)?.len();
    assert!(bytes > MAX_BODY_BYTES / CAP_DIVISOR && bytes < MAX_BODY_BYTES, "{bytes}");
    let body = body_of(items).await?;
    let shown = text_row(
        &"\u{fffd}".repeat(API_CUT),
        &format!("<span class=\"notice\">[{} bytes omitted]</span>", u64::MAX),
    );
    assert_eq!(body.matches(&shown).count(), EVENTS_PAGE_ITEMS);
    Ok(())
}


fn trace_dispatch(buffer: &LogBuffer) -> Dispatch {
    LazyLock::force(&ANCHOR);
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    Dispatch::new(subscriber)
}


#[tokio::test]
async fn the_text_is_in_no_log_of_the_service_at_the_lowest_level_built() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    *rig.stub.state.events_items.lock().map_err(|_| "poisoned")? = Some(vec![text_item(MARKER, 0)?]);
    let buffer = LogBuffer::default();
    let guard = tracing::dispatcher::set_default(&trace_dispatch(&buffer));
    tracing::debug!("capture is on");
    let reply = fire(&rig, get_with("/events", &session)).await?;
    drop(guard);
    assert!(without_tokens(&reply.body).contains(&text_row(MARKER, "")));
    let logs = super::logged_text(&buffer);
    assert!(logs.contains("capture is on"), "{logs}");
    assert!(!logs.contains(MARKER), "{logs}");
    Ok(())
}
