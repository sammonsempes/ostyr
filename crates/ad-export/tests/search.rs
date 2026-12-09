#![cfg(target_os = "linux")]
#[path = "common/hostile.rs"]
mod hostile;
#[path = "common/peak.rs"]
mod peak;
#[path = "common/search_server.rs"]
mod search_server;
#[path = "common/search/types.rs"]
mod search_types;
#[path = "common/types.rs"]
mod types;


use ad_export::admit::{admit, lowered, observed_of, over_cap, with_observed, Totals, MAX_REFERENCES};
use ad_export::child::{act, child_main, search_reply, EXIT_FAILED, EXIT_OK};
use ad_export::collect::{collected, reply_cap, search_domain, search_domain_with, Collected};
use ad_export::directory::Deadlines;
use ad_export::entry::Counts;
use ad_export::error::ChildError;
use ad_export::frames::{
    decode_end, end_payload, parse_frames, split_frame, write_end, write_frame, Parsed, Tally, END_FRAME_BYTES, END_PAYLOAD_BYTES, FRAME_OVERHEAD,
    KIND_END, KIND_ENTRY,
};
use ad_export::isolate::{Isolation, PRLIMIT_PROGRAM};
use ad_export::outcome::{all_failures, bound_name, failure_code, failure_of_code, Bound, ConnectOutcome, SearchOutcome};
use ad_export::request::{
    encode_search_frame, limits_of, wire_limits, BindRequest, Caps, Request, SearchRequest, FRAME_PREFIX_BYTES, PASSWORD_MAX_BYTES,
};
use ad_export::search::{
    attribute_parts, cookie_of, default_caps, entry_parts, judge_page, page_deadline, paged_control, parse_cookie, range_of, search_in_child,
    transport, transport_of, Range, MAX_COOKIE_BYTES, MAX_PAGES, PAGE_SIZE,
};
use ad_export::settings::TenantEntry;
use ad_export::types::SerializeFn;
use ad_posture::limits::Limits;
use ad_posture::snapshot::read_snapshot;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core_config::secret::SecretRef;
use ldap3::asn1::{parse_tag, StructureTag};
use ldap3::controls::{Control, RawControl};
use ldap3::result::LdapError;
use ldap3::LdapResult;
use search_server::{
    done_message, done_paged, entry_message, integer, intermediate_message, loopback_pki, message, octets, paged_control as paged_bytes,
    parse_request, reference_message, serve, tlv, Directory, Pki, Query, Step, PAGED_OID, TAG_SEQUENCE,
};
use search_types::{Attributes, Handler};
use secrecy::SecretString;
use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use types::TestResult;


const PASSWORD: &str = "marker-password-7f3a";


const BIND_DN: &str = "CN=ostyr-ro,CN=Users,DC=lab,DC=test";


const BASE_DN: &str = "DC=lab,DC=test";


const GENEROUS_SECONDS: u64 = 60;


const HANG_GUARD_SECONDS: u64 = 120;


const SHORT_MILLIS: u64 = 300;


const FOREVER_SECONDS: u64 = 3_600;


const PRIVATE_MODE: u32 = 0o700;


const READABLE_MODE: u32 = 0o644;


const PEM_LINE_BYTES: usize = 64;


const FIRST_PAGE: usize = 500;


const LAST_PAGE: usize = 7;


const SMALL_CAP: usize = 3;


const VALUES_CAP: usize = 1_000;


const TEXT_CAP: usize = 1_024;


const CLASS_COUNT: usize = 3;


const OTHER_BYTE: u8 = 0xff;


const RANGE_STEP: usize = 5;


const RANGE_TOTAL: usize = 12;


const RANGE_SMALL_VALUES: usize = 4;


const REFERENCE_FLOOD: usize = 1_001;


const NEAR_LIMIT: usize = 1;


const OVERSIZED_COOKIE: usize = 4_097;


const BIG_NUMBER: u64 = 70_000;


const SHORT_PAGES: u64 = 3;


const SHORT_MESSAGES: u64 = 2;


const TWO_MESSAGES: usize = 2;


const COUNT_ENTRIES: u64 = 3;


const SAMPLE_COUNT: u64 = 7;


const COOKIE_BYTES: usize = 2;


const ZERO_STEP: usize = 0;


const TWO_PAGES: usize = 1_000;


const SECOND_USER: usize = 2;


const SUBTREE_SCOPE: u64 = 2;


const SIZE_LIMIT_CODE: u8 = 4;


const NO_SUCH_OBJECT_CODE: u8 = 32;


const ADMIN_LIMIT_CODE: u8 = 11;


const TIME_LIMIT_CODE: u8 = 3;


const RANGE_SHORT_TOTAL: usize = 8;


const TAG_HEADER_BYTES: usize = 2;


const FIRST_RANGE_TOP: u64 = 1_499;


const SECOND_RANGE_FROM: u64 = 1_500;


const ENTRY_OPERATION: u64 = 4;


pub fn text(value: &str) -> Vec<u8> {
    value.as_bytes().to_vec()
}


pub fn attributes(pairs: &[(&str, &[&str])]) -> Attributes {
    pairs
        .iter()
        .map(|(name, values)| (text(name), values.iter().map(|value| text(value)).collect()))
        .collect()
}


#[derive(Clone)]
pub enum Item {
    Entry(Vec<u8>, Attributes),
    Reference,
    Intermediate,
}


#[derive(Clone)]
pub struct Page {
    pub items: Vec<Item>,
    pub code: u8,
    pub controls: Option<Vec<u8>>,
    pub cookie: Option<Vec<u8>>,
}


pub fn page_of(items: Vec<Item>) -> Page {
    Page {
        items,
        code: 0,
        controls: None,
        cookie: None,
    }
}


pub fn domain() -> Item {
    Item::Entry(text(BASE_DN), attributes(&[("objectClass", &["top", "domain", "domainDNS"])]))
}


pub fn user(index: usize) -> Item {
    Item::Entry(
        text(&format!("CN=u{index},{BASE_DN}")),
        attributes(&[("objectClass", &["top", "person", "user"]), ("sAMAccountName", &[&format!("u{index}")])]),
    )
}


pub fn index_cookie(index: usize) -> Vec<u8> {
    u16::try_from(index).map_or_else(|_| Vec::new(), |number| number.to_be_bytes().to_vec())
}


pub fn cookie_index(cookie: &[u8]) -> usize {
    cookie
        .iter()
        .fold(0usize, |total, byte| total * (usize::from(u8::MAX) + 1) + usize::from(*byte))
}


pub fn page_steps(query: &Query, page: &Page, next: &[u8]) -> Vec<Step> {
    let mut steps: Vec<Step> = page
        .items
        .iter()
        .map(|item| match item {
            Item::Entry(dn, list) => Step::Send(entry_message(query.id, dn, list)),
            Item::Reference => Step::Send(reference_message(query.id, "ldap://other.test/DC=x")),
            Item::Intermediate => Step::Send(intermediate_message(query.id)),
        })
        .collect();
    let cookie = page.cookie.clone().unwrap_or_else(|| next.to_vec());
    let controls = page.controls.clone().unwrap_or_else(|| paged_bytes(0, &cookie));
    steps.push(Step::Send(done_message(query.id, page.code, &controls)));
    steps
}


/// The pages in order; the cookie of a page is its successor's index, empty after the last.
pub fn script(pages: Vec<Page>) -> Handler {
    Arc::new(move |query: &Query| {
        let index = query.cookie.as_deref().map_or(0, cookie_index);
        let next = if index + 1 < pages.len() { index_cookie(index + 1) } else { Vec::new() };
        let page = pages.get(index).cloned().unwrap_or_else(|| page_of(Vec::new()));
        page_steps(query, &page, &next)
    })
}


pub fn one_page(items: Vec<Item>) -> Handler {
    script(vec![page_of(items)])
}


pub fn deadlines() -> Deadlines {
    let long = Duration::from_secs(GENEROUS_SECONDS);
    Deadlines {
        connect: long,
        tls: long,
        bind: long,
        total: long,
    }
}


pub fn request_for(port: u16, pki: &Pki) -> SearchRequest {
    SearchRequest {
        bind: BindRequest {
            url: format!("ldaps://127.0.0.1:{port}"),
            dn: BIND_DN.to_owned(),
            ca: vec![STANDARD.encode(&pki.ca_der)],
            deadlines: deadlines(),
        },
        base_dn: BASE_DN.to_owned(),
        page_deadline: Duration::from_secs(GENEROUS_SECONDS),
        limits: wire_limits(&Limits::default()),
        caps: default_caps(),
    }
}


pub fn with_limits(mut request: SearchRequest, limits: &Limits) -> SearchRequest {
    request.limits = wire_limits(limits);
    request
}


/// The child's work run in this process against the double: the reply bytes it wrote.
pub async fn child_bytes(handler: Handler, edit: impl FnOnce(SearchRequest) -> SearchRequest) -> Result<(Vec<u8>, SearchRequest), Box<dyn Error>> {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), handler).await?;
    let request = edit(request_for(directory.port, &pki));
    let mut out = Vec::new();
    let held = search_in_child(&request, SecretString::from(PASSWORD), &mut out);
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), held).await??;
    drop(directory);
    Ok((out, request))
}


pub async fn child_result(
    handler: Handler,
    edit: impl FnOnce(SearchRequest) -> SearchRequest,
) -> Result<Result<Parsed, SearchOutcome>, Box<dyn Error>> {
    let (bytes, request) = child_bytes(handler, edit).await?;
    Ok(parse_frames(&bytes, &limits_of(&request.limits)))
}


pub fn failure(outcome: ConnectOutcome) -> SearchOutcome {
    SearchOutcome::Connect(outcome)
}


pub fn entries_of(parsed: &Parsed) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    Ok(parsed
        .entries
        .iter()
        .map(|bytes| serde_json::from_slice(bytes))
        .collect::<Result<_, _>>()?)
}


#[tokio::test(flavor = "current_thread")]
async fn three_pages_give_every_entry_in_order_and_the_pages_are_counted() -> TestResult {
    let first: Vec<Item> = std::iter::once(domain()).chain((1..FIRST_PAGE).map(user)).collect();
    let second: Vec<Item> = (FIRST_PAGE..TWO_PAGES).map(user).collect();
    let third: Vec<Item> = (TWO_PAGES..TWO_PAGES + LAST_PAGE).map(user).collect();
    let handler = script(vec![page_of(first), page_of(second), page_of(third)]);
    let parsed = child_result(handler, |request| request).await??;
    let entries = entries_of(&parsed)?;
    assert_eq!(entries.len(), TWO_PAGES + LAST_PAGE);
    assert_eq!(parsed.tally.pages, SHORT_PAGES);
    let names: Vec<String> = entries
        .iter()
        .map(|entry| entry["distinguishedName"].as_str().unwrap_or("").to_owned())
        .collect();
    let expected: Vec<String> = std::iter::once(BASE_DN.to_owned())
        .chain((1..TWO_PAGES + LAST_PAGE).map(|index| format!("CN=u{index},{BASE_DN}")))
        .collect();
    assert_eq!(names, expected);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_collected_entries_are_read_back_by_the_posture_reader_as_a_list() -> TestResult {
    let parsed = child_result(one_page(vec![domain(), user(1), user(SECOND_USER)]), |request| request).await??;
    let collected_entries = collected(parsed)?;
    let document = format!(
        "[{}]",
        collected_entries
            .entries
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes))
            .collect::<Vec<_>>()
            .join(",")
    );
    let snapshot = read_snapshot(document.as_bytes(), &Limits::default())?;
    assert_eq!(snapshot.entries.len(), usize::try_from(COUNT_ENTRIES)?);
    assert!(snapshot.unreadable.is_empty() && snapshot.bounds.is_empty());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_request_carries_a_critical_paged_control_the_filter_and_no_distinguished_name_attribute() -> TestResult {
    let seen: Arc<Mutex<Vec<Query>>> = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let inner = one_page(vec![domain()]);
    let handler: Handler = Arc::new(move |query: &Query| {
        if let Ok(mut held) = log.lock() {
            held.push(query.clone());
        }
        inner(query)
    });
    child_result(handler, |request| request).await??;
    let queries = seen.lock().map_err(|_| "poisoned")?.clone();
    let query = queries.first().ok_or("no query")?;
    assert!(query.critical);
    assert_eq!(query.cookie, Some(Vec::new()));
    assert_eq!(query.controls, NEAR_LIMIT);
    assert_eq!(query.base, BASE_DN);
    assert_eq!(query.scope, SUBTREE_SCOPE);
    assert!(!query.attributes.iter().any(|name| name.eq_ignore_ascii_case("distinguishedName")));
    assert!(query.attributes.iter().any(|name| name == "memberOf"));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn each_page_sends_the_previous_cookie() -> TestResult {
    let seen: Arc<Mutex<Vec<Query>>> = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let inner = script(vec![page_of(vec![domain()]), page_of(vec![user(1)])]);
    let handler: Handler = Arc::new(move |query: &Query| {
        if let Ok(mut held) = log.lock() {
            held.push(query.clone());
        }
        inner(query)
    });
    child_result(handler, |request| request).await??;
    let cookies: Vec<Option<Vec<u8>>> = seen.lock().map_err(|_| "poisoned")?.iter().map(|query| query.cookie.clone()).collect();
    assert_eq!(cookies, vec![Some(Vec::new()), Some(index_cookie(1))]);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_intermediate_page_with_a_failing_result_and_a_cookie_fails_the_search() -> TestResult {
    let mut failing = page_of(vec![domain()]);
    failing.code = SIZE_LIMIT_CODE;
    failing.cookie = Some(index_cookie(1));
    let handler = script(vec![failing, page_of(vec![user(1)])]);
    assert_eq!(child_result(handler, |request| request).await?, Err(SearchOutcome::ResultFailed));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_done_without_the_paged_control_or_with_it_twice_is_paging_missing() -> TestResult {
    let mut bare = page_of(vec![domain()]);
    bare.controls = Some(Vec::new());
    assert_eq!(
        child_result(script(vec![bare]), |request| request).await?,
        Err(SearchOutcome::PagingMissing)
    );
    let mut twice = page_of(vec![domain()]);
    let control = paged_bytes(0, b"");
    twice.controls = Some(tlv(
        search_server::TAG_CONTROLS,
        &[
            control.get(TAG_HEADER_BYTES..).unwrap_or(&[]),
            control.get(TAG_HEADER_BYTES..).unwrap_or(&[]),
        ]
        .concat(),
    ));
    assert_eq!(
        child_result(script(vec![twice]), |request| request).await?,
        Err(SearchOutcome::PagingMissing)
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_cookie_over_the_cap_is_a_protocol_failure_and_a_cookie_at_the_cap_is_followed() -> TestResult {
    let mut huge = page_of(vec![domain()]);
    huge.cookie = Some(vec![1; OVERSIZED_COOKIE]);
    assert_eq!(
        child_result(script(vec![huge]), |request| request).await?,
        Err(failure(ConnectOutcome::Protocol))
    );
    let mut cap = page_of(vec![domain()]);
    cap.cookie = Some(vec![1; MAX_COOKIE_BYTES]);
    let handler: Handler = Arc::new(move |query: &Query| match query.cookie.as_deref().map(<[u8]>::len) {
        Some(0) => page_steps(query, &cap, &[]),
        _ => page_steps(query, &page_of(vec![user(1)]), &[]),
    });
    let parsed = child_result(handler, |request| request).await??;
    assert_eq!(parsed.entries.len(), TWO_MESSAGES);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn pages_that_never_end_are_page_loop_at_the_page_cap_plus_one() -> TestResult {
    let endless: Handler = Arc::new(|query: &Query| page_steps(query, &page_of(Vec::new()), &[1]));
    let counter: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
    let count = counter.clone();
    let counting: Handler = Arc::new(move |query: &Query| {
        if let Ok(mut held) = count.lock() {
            *held += 1;
        }
        endless(query)
    });
    assert_eq!(child_result(counting, |request| request).await?, Err(SearchOutcome::PageLoop));
    assert_eq!(*counter.lock().map_err(|_| "poisoned")?, MAX_PAGES);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_same_cookie_on_every_page_through_the_real_child_is_page_loop() -> TestResult {
    let same: Handler = Arc::new(|query: &Query| page_steps(query, &page_of(vec![domain()]), &[1]));
    let outcome = real_search(same, Limits::default(), default_caps()).await?;
    assert_eq!(outcome.map(|found| found.entries.len()), Err(SearchOutcome::PageLoop));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_final_page_at_the_page_cap_still_succeeds() -> TestResult {
    let mut pages: Vec<Page> = (0..usize::try_from(SHORT_PAGES)? - 1).map(|_| page_of(Vec::new())).collect();
    pages.insert(0, page_of(vec![domain()]));
    let parsed = child_result(script(pages), |mut request| {
        request.caps = Caps {
            pages: SHORT_PAGES,
            messages: request.caps.messages,
        };
        request
    })
    .await??;
    assert_eq!(parsed.tally.pages, SHORT_PAGES);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn references_are_counted_not_followed_and_over_the_cap_the_export_is_refused() -> TestResult {
    let mut items = vec![domain(), user(1)];
    items.extend((0..SMALL_CAP).map(|_| Item::Reference));
    let parsed = child_result(one_page(items), |request| request).await??;
    assert_eq!(parsed.tally.references, u64::try_from(SMALL_CAP)?);
    let flood: Vec<Item> = std::iter::once(domain()).chain((0..REFERENCE_FLOOD).map(|_| Item::Reference)).collect();
    let refused = child_result(one_page(flood), |request| request).await?;
    assert_eq!(
        refused,
        Err(SearchOutcome::OverCap {
            bound: Bound::References,
            observed: u64::try_from(MAX_REFERENCES)? + 1
        })
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_intermediate_message_is_a_protocol_failure() -> TestResult {
    let handler = one_page(vec![domain(), Item::Intermediate]);
    assert_eq!(child_result(handler, |request| request).await?, Err(failure(ConnectOutcome::Protocol)));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_non_utf8_name_and_attribute_name_pass_without_a_panic() -> TestResult {
    let odd = Item::Entry(
        vec![b'C', b'N', b'=', OTHER_BYTE],
        vec![
            (vec![b'x', OTHER_BYTE], vec![vec![OTHER_BYTE]]),
            (text("objectClass"), vec![vec![OTHER_BYTE]]),
        ],
    );
    let parsed = child_result(one_page(vec![domain(), odd]), |request| request).await??;
    assert_eq!(parsed.entries.len(), TWO_MESSAGES);
    assert!(parsed.tally.counts.null_values > 0 && parsed.tally.counts.dropped_attributes > 0);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn zero_entries_is_empty_and_no_domain_object_is_named() -> TestResult {
    assert_eq!(child_result(one_page(Vec::new()), |request| request).await?, Err(SearchOutcome::Empty));
    assert_eq!(
        child_result(one_page(vec![user(1), user(SECOND_USER)]), |request| request).await?,
        Err(SearchOutcome::NoDomainObject)
    );
    let mixed = Item::Entry(text(BASE_DN), attributes(&[("objectClass", &["top", "DOMAINdns"])]));
    assert!(child_result(one_page(vec![mixed]), |request| request).await?.is_ok());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn exactly_the_entry_cap_is_accepted_and_one_more_is_refused_with_the_count() -> TestResult {
    let limits = Limits {
        max_entries: SMALL_CAP,
        ..Limits::default()
    };
    let at_cap = vec![domain(), user(1), user(SECOND_USER)];
    assert_eq!(
        child_result(one_page(at_cap), |request| with_limits(request, &limits))
            .await?
            .map(|parsed| parsed.entries.len()),
        Ok(SMALL_CAP)
    );
    let over = vec![domain(), user(1), user(SECOND_USER), user(SMALL_CAP)];
    assert_eq!(
        child_result(one_page(over), |request| with_limits(request, &limits))
            .await?
            .map(|parsed| parsed.entries.len()),
        Err(SearchOutcome::OverCap {
            bound: Bound::Entries,
            observed: u64::try_from(SMALL_CAP)? + 1
        })
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_byte_cap_is_checked_per_entry_with_one_comma_each() -> TestResult {
    let items = vec![domain(), user(1)];
    let (bytes, first_request) = child_bytes(one_page(items.clone()), |plain| plain).await?;
    let parsed = parse_frames(&bytes, &limits_of(&first_request.limits))?;
    let total: usize = parsed.entries.iter().map(|entry| entry.len() + 1).sum();
    let exact = Limits {
        max_bytes: u64::try_from(total)?,
        ..Limits::default()
    };
    assert!(child_result(one_page(items.clone()), |asked| with_limits(asked, &exact)).await?.is_ok());
    let short = Limits {
        max_bytes: u64::try_from(total)? - 1,
        ..Limits::default()
    };
    assert_eq!(
        child_result(one_page(items), |asked| with_limits(asked, &short))
            .await?
            .map(|read| read.entries.len()),
        Err(SearchOutcome::OverCap {
            bound: Bound::Bytes,
            observed: short.max_bytes + 1
        })
    );
    Ok(())
}


pub fn grouped(index: usize, count: usize) -> Item {
    let groups: Vec<String> = (0..count).map(|number| format!("CN=g{number},{BASE_DN}")).collect();
    let refs: Vec<&str> = groups.iter().map(String::as_str).collect();
    Item::Entry(
        text(&format!("CN=m{index},{BASE_DN}")),
        attributes(&[("objectClass", &["top", "user"]), ("memberOf", &refs)]),
    )
}


#[tokio::test(flavor = "current_thread")]
async fn the_total_value_cap_counts_what_the_posture_reader_counts() -> TestResult {
    let limits = Limits {
        max_total_values: CLASS_COUNT * SMALL_CAP,
        ..Limits::default()
    };
    let within = vec![domain(), user(1), user(SECOND_USER)];
    let items_total = child_result(one_page(within.clone()), |request| with_limits(request, &limits)).await?;
    assert!(items_total.is_ok());
    let over = vec![domain(), user(1), user(SECOND_USER), user(SMALL_CAP)];
    assert_eq!(
        child_result(one_page(over), |request| with_limits(request, &limits))
            .await?
            .map(|parsed| parsed.entries.len()),
        Err(SearchOutcome::OverCap {
            bound: Bound::Values,
            observed: u64::try_from(limits.max_total_values)? + 1
        })
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_list_over_the_value_cap_and_a_long_text_never_refuse_the_export() -> TestResult {
    let long = Item::Entry(
        text(&format!("CN={},{BASE_DN}", "x".repeat(TEXT_CAP + 1))),
        attributes(&[("objectClass", &["top", "user"])]),
    );
    let handler = one_page(vec![domain(), grouped(0, VALUES_CAP + 1), long]);
    let parsed = child_result(handler, |request| request).await??;
    assert_eq!(parsed.entries.len(), CLASS_COUNT);
    let document = format!(
        "[{}]",
        parsed
            .entries
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes))
            .collect::<Vec<_>>()
            .join(",")
    );
    let snapshot = read_snapshot(document.as_bytes(), &Limits::default())?;
    assert!(!snapshot.unreadable.is_empty() || !snapshot.entries.is_empty());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_oversized_page_in_one_message_stream_stops_at_the_message_cap() -> TestResult {
    let items: Vec<Item> = std::iter::once(domain()).chain((1..=SMALL_CAP).map(user)).collect();
    let outcome = child_result(one_page(items), |mut request| {
        request.caps = Caps {
            pages: request.caps.pages,
            messages: SHORT_MESSAGES,
        };
        request
    })
    .await?;
    assert_eq!(outcome.map(|parsed| parsed.entries.len()), Err(failure(ConnectOutcome::Protocol)));
    Ok(())
}


fn ranged_handler(total: usize, step: usize, first_top: usize) -> Handler {
    Arc::new(move |query: &Query| {
        let member_list = |from: usize, to: usize| -> Vec<String> { (from..to).map(|number| format!("CN=g{number},{BASE_DN}")).collect() };
        let steps = if query.scope == 0 {
            let wanted = query.attributes.first().cloned().unwrap_or(String::new());
            let from: usize = wanted.split(['=', '-']).nth(1).and_then(|number| number.parse().ok()).unwrap_or(0);
            let to = (from + step).min(total);
            let name = if to >= total {
                format!("memberOf;range={from}-*")
            } else {
                format!("memberOf;range={from}-{}", to - 1)
            };
            let values = member_list(from, to);
            let refs: Vec<&str> = values.iter().map(String::as_str).collect();
            vec![
                Step::Send(entry_message(
                    query.id,
                    text(&format!("CN=big,{BASE_DN}")).as_slice(),
                    &[(text(&name), refs.iter().map(|value| text(value)).collect())],
                )),
                Step::Send(done_message(query.id, 0, &[])),
            ]
        } else {
            let first = member_list(0, first_top);
            let refs: Vec<&str> = first.iter().map(String::as_str).collect();
            let name = format!("memberOf;range=0-{}", first_top - 1);
            let big = Item::Entry(
                text(&format!("CN=big,{BASE_DN}")),
                vec![
                    (text("objectClass"), vec![text("user")]),
                    (text(&name), refs.iter().map(|value| text(value)).collect()),
                ],
            );
            page_steps(query, &page_of(vec![domain(), big]), &[])
        };
        steps
    })
}


#[tokio::test(flavor = "current_thread")]
async fn a_ranged_member_of_is_followed_to_the_end_under_its_plain_name() -> TestResult {
    let parsed = child_result(ranged_handler(RANGE_TOTAL, RANGE_STEP, RANGE_STEP), |request| request).await??;
    let entries = entries_of(&parsed)?;
    let big = entries.get(1).ok_or("no entry")?;
    let members = big["memberOf"].as_array().ok_or("no memberOf")?;
    assert_eq!(members.len(), RANGE_TOTAL);
    assert_eq!(
        members.last().and_then(|value| value.as_str()),
        Some(format!("CN=g{},{BASE_DN}", RANGE_TOTAL - 1).as_str())
    );
    assert_eq!(parsed.tally.counts.option_attributes, ZERO_STEP);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_ranged_list_over_the_value_cap_stops_one_past_it_and_is_never_null() -> TestResult {
    let limits = Limits {
        max_values: RANGE_SMALL_VALUES,
        ..Limits::default()
    };
    let parsed = child_result(ranged_handler(RANGE_TOTAL, RANGE_STEP, RANGE_STEP), |request| {
        with_limits(request, &limits)
    })
    .await??;
    let entries = entries_of(&parsed)?;
    let members = entries.get(1).and_then(|big| big["memberOf"].as_array()).ok_or("no memberOf")?;
    assert!(members.len() > limits.max_values && members.len() < RANGE_TOTAL);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_range_step_that_fails_is_range_failed_not_a_null_entry() -> TestResult {
    let inner = ranged_handler(RANGE_TOTAL, RANGE_STEP, RANGE_STEP);
    let broken: Handler = Arc::new(move |query: &Query| {
        if query.scope == 0 {
            vec![Step::Send(done_message(query.id, NO_SUCH_OBJECT_CODE, &[]))]
        } else {
            inner(query)
        }
    });
    assert_eq!(
        child_result(broken, |request| request).await?.map(|parsed| parsed.entries.len()),
        Err(SearchOutcome::RangeFailed)
    );
    let empty: Handler = {
        let inner_again = ranged_handler(RANGE_TOTAL, RANGE_STEP, RANGE_STEP);
        Arc::new(move |query: &Query| {
            if query.scope == 0 {
                vec![Step::Send(done_message(query.id, 0, &[]))]
            } else {
                inner_again(query)
            }
        })
    };
    assert_eq!(
        child_result(empty, |request| request).await?.map(|parsed| parsed.entries.len()),
        Err(SearchOutcome::RangeFailed)
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_range_step_with_a_good_entry_then_a_failing_result_is_range_failed() -> TestResult {
    let outcomes = [ADMIN_LIMIT_CODE, TIME_LIMIT_CODE].map(|code| {
        let inner = ranged_handler(RANGE_SHORT_TOTAL, RANGE_STEP, RANGE_STEP);
        let failing: Handler = Arc::new(move |query: &Query| {
            let steps = inner(query);
            if query.scope == 0 {
                steps
                    .into_iter()
                    .take(1)
                    .chain(std::iter::once(Step::Send(done_message(query.id, code, &[]))))
                    .collect()
            } else {
                steps
            }
        });
        child_result(failing, |request| request)
    });
    for outcome in outcomes {
        assert_eq!(outcome.await?.map(|parsed| parsed.entries.len()), Err(SearchOutcome::RangeFailed));
    }
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_server_that_goes_silent_ends_at_the_page_deadline_and_the_total_deadline() -> TestResult {
    let silent: Handler = Arc::new(|_query: &Query| vec![Step::Sleep(Duration::from_secs(FOREVER_SECONDS))]);
    let by_page = child_result(silent.clone(), |mut request| {
        request.page_deadline = Duration::from_millis(SHORT_MILLIS);
        request
    })
    .await?;
    assert_eq!(by_page.map(|parsed| parsed.entries.len()), Err(failure(ConnectOutcome::Timeout)));
    let by_total = child_result(silent, |mut request| {
        request.bind.deadlines.total = Duration::from_millis(SHORT_MILLIS);
        request
    })
    .await?;
    assert_eq!(by_total.map(|parsed| parsed.entries.len()), Err(failure(ConnectOutcome::Timeout)));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_dc_that_closes_mid_search_is_a_protocol_failure() -> TestResult {
    let closing: Handler = Arc::new(|_query: &Query| vec![Step::Close]);
    assert_eq!(
        child_result(closing, |request| request).await?.map(|parsed| parsed.entries.len()),
        Err(failure(ConnectOutcome::Protocol))
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_bind_failure_is_reported_in_the_end_frame() -> TestResult {
    let handler = one_page(vec![domain()]);
    let outcome = child_result(handler, |mut request| {
        request.bind.dn = String::new();
        request
    })
    .await?;
    assert_eq!(outcome.map(|parsed| parsed.entries.len()), Err(failure(ConnectOutcome::BadCredential)));
    Ok(())
}


fn real_isolation() -> Isolation {
    Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: PathBuf::from(env!("CARGO_BIN_EXE_ad_export")),
    }
}


fn pem_of(der: &[u8]) -> Result<String, Box<dyn Error>> {
    let lines = STANDARD
        .encode(der)
        .as_bytes()
        .chunks(PEM_LINE_BYTES)
        .map(|chunk| String::from_utf8(chunk.to_vec()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n")))
}


fn work_dir() -> Result<TempDir, Box<dyn Error>> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_ad_export"));
    let parent = exe.parent().ok_or("no parent")?;
    Ok(tempfile::Builder::new()
        .permissions(PermissionsExt::from_mode(PRIVATE_MODE))
        .tempdir_in(parent)?)
}


fn entry_for(port: u16, ca_file: &Path) -> TenantEntry {
    TenantEntry {
        name: "lab".to_owned(),
        snapshot_file: "/var/lib/ostyr/lab.json".to_owned(),
        ldaps_url: format!("ldaps://127.0.0.1:{port}"),
        bind_dn: BIND_DN.to_owned(),
        base_dn: BASE_DN.to_owned(),
        ca_file: ca_file.display().to_string(),
        bind_password: SecretRef("sops:lab.yaml#bind".to_owned()),
    }
}


/// The real child through `search_domain_with`: what the parent returns.
pub async fn real_search(handler: Handler, limits: Limits, caps: Caps) -> Result<Result<Collected, SearchOutcome>, Box<dyn Error>> {
    let pki = loopback_pki()?;
    let directory: Directory = serve(pki.server.clone(), handler).await?;
    let dir = work_dir()?;
    let ca_file = dir.path().join("ca.pem");
    fs::write(&ca_file, pem_of(&pki.ca_der)?)?;
    fs::set_permissions(&ca_file, PermissionsExt::from_mode(READABLE_MODE))?;
    let entry = entry_for(directory.port, &ca_file);
    let held = tokio::task::spawn_blocking(move || {
        search_domain_with(
            &real_isolation(),
            &entry,
            &SecretString::from(PASSWORD),
            (&deadlines(), &limits, caps, Duration::from_secs(GENEROUS_SECONDS)),
        )
    });
    Ok(tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), held).await??)
}


#[tokio::test(flavor = "current_thread")]
async fn a_real_child_returns_the_whole_entry_list_and_its_counts() -> TestResult {
    let mut items = vec![domain(), user(1), user(SECOND_USER)];
    items.push(Item::Reference);
    let found = real_search(one_page(items), Limits::default(), default_caps()).await??;
    assert_eq!(found.entries.len(), usize::try_from(COUNT_ENTRIES)?);
    assert_eq!(found.counts.entries, COUNT_ENTRIES);
    assert_eq!(found.counts.references, 1);
    assert_eq!(found.counts.pages, 1);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_real_child_reports_each_named_failure() -> TestResult {
    let empty = real_search(one_page(Vec::new()), Limits::default(), default_caps()).await?;
    assert_eq!(empty.map(|found| found.entries.len()), Err(SearchOutcome::Empty));
    let small = Limits {
        max_entries: SMALL_CAP,
        ..Limits::default()
    };
    let over: Vec<Item> = std::iter::once(domain()).chain((1..=SMALL_CAP).map(user)).collect();
    let refused = real_search(one_page(over), small, default_caps()).await?;
    assert_eq!(
        refused.map(|found| found.entries.len()),
        Err(SearchOutcome::OverCap {
            bound: Bound::Entries,
            observed: u64::try_from(SMALL_CAP)? + 1
        })
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_child_double_that_sends_one_entry_too_many_is_refused_by_the_parent() -> TestResult {
    let limits = Limits {
        max_entries: SMALL_CAP,
        ..Limits::default()
    };
    let json = br#"{"distinguishedName":"CN=a"}"#;
    let mut bytes = Vec::new();
    (0..=SMALL_CAP).try_for_each(|_| write_frame(&mut bytes, KIND_ENTRY, json))?;
    write_end(&mut bytes, Ok(()), &Tally::default())?;
    assert_eq!(
        parse_frames(&bytes, &limits).map(|parsed| parsed.entries.len()),
        Err(SearchOutcome::OverCap {
            bound: Bound::Entries,
            observed: u64::try_from(SMALL_CAP)? + 1
        })
    );
    Ok(())
}


fn entry_frame(json: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    write_frame(&mut bytes, KIND_ENTRY, json)?;
    Ok(bytes)
}


fn end_frame(code: Result<(), SearchOutcome>) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    write_end(&mut bytes, code, &Tally::default())?;
    Ok(bytes)
}


#[test]
fn a_cut_frame_a_missing_end_and_other_framing_faults_are_child_failed() -> TestResult {
    let limits = Limits::default();
    let child_failed = Err(failure(ConnectOutcome::ChildFailed));
    let entry = entry_frame(b"{}")?;
    let end = end_frame(Ok(()))?;
    let cut_entry = entry.get(..entry.len() - 1).unwrap_or(&[]).to_vec();
    assert_eq!(parse_frames(&cut_entry, &limits).map(|parsed| parsed.entries.len()), child_failed);
    assert_eq!(parse_frames(&entry, &limits).map(|parsed| parsed.entries.len()), child_failed);
    assert_eq!(parse_frames(&[], &limits).map(|parsed| parsed.entries.len()), child_failed);
    let cut_end = end.get(..end.len() - 1).unwrap_or(&[]).to_vec();
    assert_eq!(parse_frames(&cut_end, &limits).map(|parsed| parsed.entries.len()), child_failed);
    let after_end = [end.clone(), entry.clone()].concat();
    assert_eq!(parse_frames(&after_end, &limits).map(|parsed| parsed.entries.len()), child_failed);
    let twice = [end.clone(), end.clone()].concat();
    assert_eq!(parse_frames(&twice, &limits).map(|parsed| parsed.entries.len()), child_failed);
    let mut unknown = Vec::new();
    write_frame(&mut unknown, OTHER_BYTE, b"x")?;
    assert_eq!(parse_frames(&unknown, &limits).map(|parsed| parsed.entries.len()), child_failed);
    let not_json = entry_frame(b"{not json")?;
    assert_eq!(
        parse_frames(&[not_json, end.clone()].concat(), &limits).map(|parsed| parsed.entries.len()),
        child_failed
    );
    let not_object = entry_frame(b"[1]")?;
    assert_eq!(
        parse_frames(&[not_object, end.clone()].concat(), &limits).map(|parsed| parsed.entries.len()),
        child_failed
    );
    let mut short_end = Vec::new();
    write_frame(&mut short_end, KIND_END, b"x")?;
    assert_eq!(parse_frames(&short_end, &limits).map(|parsed| parsed.entries.len()), child_failed);
    let good = parse_frames(&[entry, end].concat(), &limits)?;
    assert_eq!(good.entries.len(), 1);
    Ok(())
}


#[test]
fn a_frame_whose_length_runs_past_the_buffer_is_cut_and_a_huge_length_does_not_allocate() -> TestResult {
    let mut bytes = u32::MAX.to_be_bytes().to_vec();
    bytes.push(KIND_ENTRY);
    assert!(split_frame(&bytes).is_none());
    assert!(split_frame(&[0, 0]).is_none());
    assert!(split_frame(&[0, 0, 0, 0]).is_none());
    let framed = entry_frame(b"{}")?;
    let (kind, payload, rest) = split_frame(&framed).ok_or("no frame")?;
    assert_eq!((kind, payload, rest.len()), (KIND_ENTRY, b"{}".as_slice(), 0));
    Ok(())
}


#[test]
fn every_failure_has_its_own_code_that_round_trips_and_a_complete_search_is_code_zero() -> TestResult {
    let all = all_failures();
    let codes: Vec<u8> = all.iter().map(|outcome| failure_code(*outcome)).collect();
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len());
    assert!(!codes.contains(&0));
    all.iter()
        .zip(&codes)
        .for_each(|(outcome, code)| assert_eq!(failure_of_code(*code), Some(*outcome)));
    assert_eq!(failure_of_code(0), None);
    assert_eq!(failure_of_code(u8::MAX), None);
    let counted = SearchOutcome::OverCap {
        bound: Bound::Bytes,
        observed: BIG_NUMBER,
    };
    assert_eq!(failure_code(counted), failure_code(with_observed(counted, &Limits::default())));
    Ok(())
}


#[test]
fn outcome_labels_are_fixed_text() -> TestResult {
    let labels: Vec<String> = all_failures().iter().map(ToString::to_string).collect();
    assert!(labels.contains(&"over_cap".to_owned()) && labels.contains(&"page_loop".to_owned()));
    assert!(labels.contains(&"paging_missing".to_owned()) && labels.contains(&"no_domain_object".to_owned()));
    assert!(labels.contains(&"empty".to_owned()) && labels.contains(&"result_failed".to_owned()) && labels.contains(&"range_failed".to_owned()));
    assert!(labels.contains(&"protocol".to_owned()));
    let names: Vec<&str> = [Bound::Entries, Bound::Bytes, Bound::Values, Bound::References]
        .iter()
        .map(|bound| bound_name(*bound))
        .collect();
    assert_eq!(names, vec!["entries", "bytes", "values", "references"]);
    Ok(())
}


#[test]
fn the_end_frame_has_a_fixed_width_and_decodes_what_was_encoded() -> TestResult {
    let tally = Tally {
        pages: SAMPLE_COUNT,
        references: 1,
        counts: Counts {
            null_values: 1,
            extra_values: COOKIE_BYTES,
            option_attributes: SMALL_CAP,
            duplicate_attributes: RANGE_SMALL_VALUES,
            dropped_attributes: RANGE_STEP,
        },
        result_code: u64::from(SIZE_LIMIT_CODE),
        domain_object: true,
    };
    let payload = end_payload(0, &tally);
    assert_eq!(payload.len(), END_PAYLOAD_BYTES);
    assert_eq!(decode_end(&payload), Some((0, tally)));
    assert_eq!(decode_end(payload.get(..END_PAYLOAD_BYTES - 1).unwrap_or(&[])), None);
    let framed = end_frame(Ok(()))?;
    assert_eq!(framed.len(), END_FRAME_BYTES);
    let mut sink_too_small = [0u8; 1];
    assert!(write_frame(&mut sink_too_small.as_mut_slice(), KIND_END, b"abc").is_err());
    Ok(())
}


#[test]
fn the_reply_cap_is_the_bytes_plus_five_per_entry_plus_the_end_frame() -> TestResult {
    let limits = Limits {
        max_bytes: BIG_NUMBER,
        max_entries: SMALL_CAP,
        ..Limits::default()
    };
    assert_eq!(
        reply_cap(&limits),
        usize::try_from(BIG_NUMBER)? + FRAME_OVERHEAD * (SMALL_CAP + 1) + END_FRAME_BYTES
    );
    Ok(())
}


#[test]
fn a_tenant_may_lower_the_limits_never_raise_them() -> TestResult {
    let base = Limits::default();
    let tenant = Limits {
        max_entries: SMALL_CAP,
        max_bytes: base.max_bytes + 1,
        ..Limits::default()
    };
    let merged = lowered(&base, &tenant);
    assert_eq!(merged.max_entries, SMALL_CAP);
    assert_eq!(merged.max_bytes, base.max_bytes);
    assert_eq!(observed_of(Bound::Entries, &merged), u64::try_from(SMALL_CAP)? + 1);
    assert_eq!(observed_of(Bound::Values, &merged), u64::try_from(merged.max_total_values)? + 1);
    assert_eq!(
        over_cap(Bound::References, &merged),
        with_observed(over_cap(Bound::References, &base), &merged)
    );
    assert_eq!(with_observed(SearchOutcome::Empty, &merged), SearchOutcome::Empty);
    Ok(())
}


#[test]
fn admit_counts_values_as_the_posture_reader_does_and_refuses_what_is_not_json() -> TestResult {
    let limits = Limits {
        max_total_values: SMALL_CAP,
        max_values: RANGE_SMALL_VALUES,
        ..Limits::default()
    };
    let mut totals = Totals::default();
    assert_eq!(admit(br#"{"memberOf":["a","b","c"]}"#, &mut totals, &limits), Ok(()));
    assert_eq!(totals.values, u64::try_from(SMALL_CAP)?);
    assert_eq!(admit(br#"{"memberOf":["a"]}"#, &mut totals, &limits), Err(Bound::Values));
    assert_eq!(totals.entries, 1);
    let mut fresh = Totals::default();
    let over_list = format!(r#"{{"memberOf":[{}]}}"#, ["\"a\""; RANGE_SMALL_VALUES + 1].join(","));
    assert_eq!(admit(over_list.as_bytes(), &mut fresh, &limits), Ok(()));
    assert_eq!(fresh.values, 0);
    assert_eq!(admit(b"{oops", &mut fresh, &limits), Err(Bound::Bytes));
    Ok(())
}


#[test]
fn range_names_are_read_by_digits_only_on_the_three_multi_valued_attributes() -> TestResult {
    let ok = |name: &str| range_of(name.as_bytes());
    assert_eq!(
        ok("memberOf;range=0-1499"),
        Some(Range {
            field: "memberOf",
            lo: 0,
            hi: Some(FIRST_RANGE_TOP)
        })
    );
    assert_eq!(
        ok("MEMBEROF;RANGE=1500-*"),
        Some(Range {
            field: "memberOf",
            lo: SECOND_RANGE_FROM,
            hi: None
        })
    );
    assert!(ok("servicePrincipalName;range=0-4").is_some() && ok("objectClass;range=0-4").is_some());
    for refused in [
        "memberOf",
        "memberOf;binary",
        "sAMAccountName;range=0-4",
        "memberOf;range=+0-4",
        "memberOf;range=0-+4",
        "memberOf;range=5-4",
        "memberOf;range=a-4",
        "memberOf;range=0",
        "memberOf;range=0-4;binary",
        "memberOf;range=",
        "memberOf;ran",
        "memberOfX;range=0-4",
        ";range=0-4",
    ] {
        assert_eq!(ok(refused), None, "{refused}");
    }
    assert_eq!(range_of(&[b'm', b';', OTHER_BYTE]), None);
    Ok(())
}


fn tag_of(bytes: &[u8]) -> Result<StructureTag, Box<dyn Error>> {
    let (_, tag) = parse_tag(bytes).map_err(|_| "unparsable")?;
    Ok(tag)
}


fn control_value(cookie: &[u8]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &[integer(0), octets(cookie)].concat())
}


#[test]
fn the_paged_control_is_critical_and_carries_the_page_size_and_the_cookie() -> TestResult {
    let control: RawControl = paged_control(b"abc");
    assert!(control.crit);
    assert_eq!(control.ctype, PAGED_OID);
    let value = control.val.ok_or("no value")?;
    assert_eq!(parse_cookie(&value), Ok(b"abc".to_vec()));
    let text_of_value = value.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    assert!(text_of_value.contains(&format!("{:04x}", PAGE_SIZE)));
    Ok(())
}


#[test]
fn cookie_values_with_any_other_shape_are_protocol_failures() -> TestResult {
    let protocol = Err(failure(ConnectOutcome::Protocol));
    assert_eq!(parse_cookie(&control_value(b"")), Ok(Vec::new()));
    assert_eq!(
        parse_cookie(&control_value(&vec![0; MAX_COOKIE_BYTES])).map(|cookie| cookie.len()),
        Ok(MAX_COOKIE_BYTES)
    );
    assert_eq!(parse_cookie(&control_value(&vec![0; MAX_COOKIE_BYTES + 1])), protocol);
    assert_eq!(parse_cookie(&[]), protocol);
    assert_eq!(parse_cookie(&[control_value(b""), vec![0]].concat()), protocol);
    assert_eq!(parse_cookie(&octets(b"x")), protocol);
    assert_eq!(parse_cookie(&tlv(TAG_SEQUENCE, &octets(b"x"))), protocol);
    assert_eq!(parse_cookie(&tlv(TAG_SEQUENCE, &[octets(b"x"), octets(b"y")].concat())), protocol);
    assert_eq!(parse_cookie(&tlv(TAG_SEQUENCE, &[integer(0), integer(0)].concat())), protocol);
    assert_eq!(
        parse_cookie(&tlv(TAG_SEQUENCE, &[integer(0), octets(b"y"), octets(b"z")].concat())),
        protocol
    );
    Ok(())
}


fn control_of(oid: &str, value: Option<Vec<u8>>) -> Control {
    Control(
        None,
        RawControl {
            ctype: oid.to_owned(),
            crit: false,
            val: value,
        },
    )
}


#[test]
fn the_cookie_is_read_from_exactly_one_paged_control() -> TestResult {
    let paged = control_of(PAGED_OID, Some(control_value(b"k")));
    let other = control_of("1.2.3", Some(control_value(b"z")));
    assert_eq!(cookie_of(&[other.clone(), paged.clone()]), Ok(b"k".to_vec()));
    assert_eq!(cookie_of(std::slice::from_ref(&other)), Err(SearchOutcome::PagingMissing));
    assert_eq!(cookie_of(&[]), Err(SearchOutcome::PagingMissing));
    assert_eq!(cookie_of(&[paged.clone(), paged]), Err(SearchOutcome::PagingMissing));
    assert_eq!(cookie_of(&[control_of(PAGED_OID, None)]), Err(failure(ConnectOutcome::Protocol)));
    Ok(())
}


fn result_with(rc: u32, controls: Vec<Control>) -> LdapResult {
    LdapResult {
        rc,
        matched: String::new(),
        text: String::new(),
        refs: Vec::new(),
        ctrls: controls,
    }
}


#[test]
fn a_page_result_judges_the_code_before_the_cookie_and_an_empty_cookie_is_the_end() -> TestResult {
    let more = control_of(PAGED_OID, Some(control_value(b"k")));
    let last = control_of(PAGED_OID, Some(control_value(b"")));
    assert_eq!(judge_page(&result_with(0, vec![more.clone()])), Ok((b"k".to_vec(), false)));
    assert_eq!(judge_page(&result_with(0, vec![last.clone()])), Ok((Vec::new(), true)));
    assert_eq!(
        judge_page(&result_with(u32::from(SIZE_LIMIT_CODE), vec![more])),
        Err(SearchOutcome::ResultFailed)
    );
    assert_eq!(
        judge_page(&result_with(u32::from(SIZE_LIMIT_CODE), Vec::new())),
        Err(SearchOutcome::ResultFailed)
    );
    assert_eq!(judge_page(&result_with(0, Vec::new())), Err(SearchOutcome::PagingMissing));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_transport_error_is_a_timeout_or_a_protocol_failure_by_its_kind_only() -> TestResult {
    assert_eq!(transport(&LdapError::EndOfStream), failure(ConnectOutcome::Protocol));
    assert_eq!(transport_of(LdapError::EndOfStream), failure(ConnectOutcome::Protocol));
    let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
        .await
        .err()
        .ok_or("no timeout")?;
    assert_eq!(transport(&LdapError::Timeout { elapsed }), failure(ConnectOutcome::Timeout));
    Ok(())
}


#[test]
fn entry_and_attribute_shapes_are_checked_and_anything_else_is_protocol() -> TestResult {
    let protocol = Err(failure(ConnectOutcome::Protocol));
    let good = tag_of(&tlv(
        search_server::TAG_ENTRY,
        &[
            octets(b"CN=a"),
            tlv(
                TAG_SEQUENCE,
                &tlv(TAG_SEQUENCE, &[octets(b"cn"), tlv(search_server::TAG_SET, &octets(b"a"))].concat()),
            ),
        ]
        .concat(),
    ))?;
    let (dn, list) = entry_parts(good)?;
    assert_eq!((dn, list), (b"CN=a".to_vec(), vec![(b"cn".to_vec(), vec![b"a".to_vec()])]));
    let primitive_entry = tag_of(&tlv(search_server::TAG_ENTRY_PRIMITIVE, b"x"))?;
    assert_eq!(entry_parts(primitive_entry), protocol);
    let one_part = tag_of(&tlv(search_server::TAG_ENTRY, &octets(b"CN=a")))?;
    assert_eq!(entry_parts(one_part), protocol);
    let three_parts = tag_of(&tlv(
        search_server::TAG_ENTRY,
        &[octets(b"a"), tlv(TAG_SEQUENCE, &[]), octets(b"c")].concat(),
    ))?;
    assert_eq!(entry_parts(three_parts), protocol);
    let name_constructed = tag_of(&tlv(search_server::TAG_ENTRY, &[tlv(TAG_SEQUENCE, &[]), tlv(TAG_SEQUENCE, &[])].concat()))?;
    assert_eq!(entry_parts(name_constructed), protocol);
    let list_primitive = tag_of(&tlv(search_server::TAG_ENTRY, &[octets(b"a"), octets(b"b")].concat()))?;
    assert_eq!(entry_parts(list_primitive), protocol);
    let bad_attribute = tag_of(&tlv(search_server::TAG_ENTRY, &[octets(b"a"), tlv(TAG_SEQUENCE, &octets(b"b"))].concat()))?;
    assert_eq!(entry_parts(bad_attribute), protocol);
    let attribute_with = |name: Vec<u8>, values: Vec<u8>| tag_of(&tlv(TAG_SEQUENCE, &[name, values].concat()));
    let bad_attribute_result: Result<(Vec<u8>, Vec<Vec<u8>>), SearchOutcome> = Err(failure(ConnectOutcome::Protocol));
    assert_eq!(
        attribute_parts(attribute_with(integer(0), tlv(search_server::TAG_SET, &[]))?),
        bad_attribute_result
    );
    assert_eq!(attribute_parts(attribute_with(octets(b"n"), octets(b"v"))?), bad_attribute_result);
    assert_eq!(
        attribute_parts(attribute_with(octets(b"n"), tlv(search_server::TAG_SET, &integer(0)))?),
        bad_attribute_result
    );
    assert_eq!(
        attribute_parts(attribute_with(octets(b"n"), tlv(search_server::TAG_SET, &octets(b"v")))?),
        Ok((b"n".to_vec(), vec![b"v".to_vec()]))
    );
    assert_eq!(attribute_parts(tag_of(&octets(b"n"))?), bad_attribute_result);
    Ok(())
}


#[test]
fn the_test_server_reads_back_what_the_builders_write() -> TestResult {
    let request = message(
        search_server::OP_SEARCH + 1,
        &tlv(search_server::TAG_ENTRY, &[]),
        &paged_bytes(PAGE_SIZE.into(), b"c"),
    );
    let (id, operation, query) = parse_request(&request)?;
    assert_eq!((id, operation), (search_server::OP_SEARCH + 1, ENTRY_OPERATION));
    assert!(query.is_none());
    let done = done_paged(1, 0, b"");
    assert!(!done.is_empty());
    assert!(parse_request(&[]).is_err());
    Ok(())
}


#[test]
fn the_defaults_are_the_documented_constants() -> TestResult {
    let caps = default_caps();
    assert_eq!(caps.pages, MAX_PAGES);
    assert_eq!(page_deadline(), Duration::from_secs(ad_export::search::PAGE_DEADLINE_SECONDS));
    assert_eq!(PAGE_SIZE, i32::try_from(FIRST_PAGE)?);
    Ok(())
}


fn ranged_with(step_response: fn(&Query) -> Vec<Step>) -> Handler {
    let inner = ranged_handler(RANGE_TOTAL, RANGE_STEP, RANGE_STEP);
    Arc::new(move |query: &Query| if query.scope == 0 { step_response(query) } else { inner(query) })
}


fn range_entry(query: &Query, name: &str, values: &[&str]) -> Vec<u8> {
    entry_message(query.id, b"CN=big", &attributes(&[(name, values)]))
}


fn two_entries_step(query: &Query) -> Vec<Step> {
    let one = range_entry(query, "memberOf;range=5-9", &["a"]);
    vec![Step::Send(one.clone()), Step::Send(one), Step::Send(done_message(query.id, 0, &[]))]
}


fn wrong_kind_step(query: &Query) -> Vec<Step> {
    vec![Step::Send(intermediate_message(query.id)), Step::Send(done_message(query.id, 0, &[]))]
}


fn other_name_step(query: &Query) -> Vec<Step> {
    let one = entry_message(
        query.id,
        b"CN=big",
        &attributes(&[("memberOf;range=7-9", &["a"]), ("sAMAccountName", &["x"])]),
    );
    vec![Step::Send(one), Step::Send(done_message(query.id, 0, &[]))]
}


fn other_field_step(query: &Query) -> Vec<Step> {
    vec![
        Step::Send(range_entry(query, "servicePrincipalName;range=5-9", &["a"])),
        Step::Send(done_message(query.id, 0, &[])),
    ]
}


fn empty_not_last_step(query: &Query) -> Vec<Step> {
    vec![
        Step::Send(range_entry(query, "memberOf;range=5-9", &[])),
        Step::Send(done_message(query.id, 0, &[])),
    ]
}


fn empty_last_step(query: &Query) -> Vec<Step> {
    vec![
        Step::Send(range_entry(query, "memberOf;range=5-*", &[])),
        Step::Send(done_message(query.id, 0, &[])),
    ]
}


fn malformed_entry_step(query: &Query) -> Vec<Step> {
    let broken = message(query.id, &tlv(search_server::TAG_ENTRY, &octets(b"CN=big")), &[]);
    vec![Step::Send(broken), Step::Send(done_message(query.id, 0, &[]))]
}


#[tokio::test(flavor = "current_thread")]
async fn every_range_step_fault_is_range_failed() -> TestResult {
    for step in [
        two_entries_step,
        wrong_kind_step,
        other_name_step,
        other_field_step,
        empty_not_last_step,
        malformed_entry_step,
    ] {
        let outcome = child_result(ranged_with(step), |request| request).await?;
        assert_eq!(outcome.map(|parsed| parsed.entries.len()), Err(SearchOutcome::RangeFailed));
    }
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_empty_last_range_ends_the_list() -> TestResult {
    let parsed = child_result(ranged_with(empty_last_step), |request| request).await??;
    let entries = entries_of(&parsed)?;
    let members = entries.get(1).and_then(|big| big["memberOf"].as_array()).ok_or("no memberOf")?;
    assert_eq!(members.len(), RANGE_STEP);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_range_with_a_later_start_is_not_followed_and_a_non_utf8_name_is_range_failed() -> TestResult {
    let late = Item::Entry(text("CN=late"), attributes(&[("objectClass", &["user"]), ("memberOf;range=5-9", &["a"])]));
    let parsed = child_result(one_page(vec![domain(), late]), |request| request).await??;
    assert_eq!(parsed.tally.counts.option_attributes, 1);
    let odd = Item::Entry(
        vec![OTHER_BYTE],
        attributes(&[("objectClass", &["user"]), ("memberOf;range=0-4", &["a"])]),
    );
    let refused = child_result(one_page(vec![domain(), odd]), |request| request).await?;
    assert_eq!(refused.map(|read| read.entries.len()), Err(SearchOutcome::RangeFailed));
    Ok(())
}


pub struct FailingWriter {
    pub fail_after: usize,
    pub written: usize,
}


impl std::io::Write for FailingWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.written += 1;
        if self.written > self.fail_after {
            Err(std::io::Error::other("closed"))
        } else {
            Ok(buffer.len())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[tokio::test(flavor = "current_thread")]
async fn a_closed_output_is_an_io_error_never_a_panic() -> TestResult {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), one_page(vec![domain(), user(1)])).await?;
    let request = request_for(directory.port, &pki);
    let mut early = FailingWriter { fail_after: 0, written: 0 };
    assert!(search_in_child(&request, SecretString::from(PASSWORD), &mut early).await.is_err());
    let mut late = FailingWriter {
        fail_after: usize::try_from(COUNT_ENTRIES)? * COOKIE_BYTES,
        written: 0,
    };
    assert!(search_in_child(&request, SecretString::from(PASSWORD), &mut late).await.is_err());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_dc_that_drips_an_entry_at_a_time_ends_at_the_total_deadline() -> TestResult {
    let dripping: Handler = Arc::new(|query: &Query| {
        let mut steps = vec![Step::Send(entry_message(
            query.id,
            b"DC=lab",
            &attributes(&[("objectClass", &["domainDNS"])]),
        ))];
        (0..DRIP_ENTRIES).for_each(|number| {
            steps.push(Step::Send(entry_message(
                query.id,
                format!("CN=u{number}").as_bytes(),
                &attributes(&[("objectClass", &["user"])]),
            )));
            steps.push(Step::Sleep(Duration::from_millis(SHORT_MILLIS)));
        });
        steps
    });
    let outcome = child_result(dripping, |mut request| {
        request.bind.deadlines.total = Duration::from_secs(1);
        request
    })
    .await?;
    assert_eq!(outcome.map(|parsed| parsed.entries.len()), Err(failure(ConnectOutcome::Timeout)));
    Ok(())
}


const DRIP_ENTRIES: usize = 1_000;


#[tokio::test(flavor = "current_thread")]
async fn a_page_larger_than_asked_entries_outside_the_base_and_repeats_pass_through() -> TestResult {
    let outside = Item::Entry(text("CN=out,DC=other,DC=test"), attributes(&[("objectClass", &["user"])]));
    let mut items = vec![domain(), outside];
    items.extend((0..FIRST_PAGE + FIRST_PAGE / COOKIE_BYTES).map(|_| user(1)));
    let parsed = child_result(one_page(items), |request| request).await??;
    assert_eq!(parsed.entries.len(), FIRST_PAGE + FIRST_PAGE / COOKIE_BYTES + COOKIE_BYTES);
    Ok(())
}


const BIG_NUMBER_OF_ENTRIES: usize = 1_000_000;


#[tokio::test(flavor = "current_thread")]
async fn a_page_of_a_million_entries_ends_as_over_cap_or_child_failed_and_nothing_is_written() -> TestResult {
    let handler: Handler = Arc::new(move |query: &Query| {
        let one = entry_message(query.id, b"CN=a", &attributes(&[("objectClass", &["user"])]));
        let mut steps: Vec<Step> = vec![Step::Send(entry_message(
            query.id,
            b"DC=lab",
            &attributes(&[("objectClass", &["domainDNS"])]),
        ))];
        steps.extend((0..BIG_NUMBER_OF_ENTRIES).map(|_| Step::Send(one.clone())));
        steps
    });
    let outcome = real_search(handler, Limits::default(), default_caps()).await?;
    let verdict = outcome.map(|found| found.entries.len());
    assert!(
        matches!(
            verdict,
            Err(SearchOutcome::OverCap { bound: Bound::Entries, .. } | SearchOutcome::Connect(ConnectOutcome::ChildFailed | ConnectOutcome::Timeout))
        ),
        "{verdict:?}"
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_parent_wrappers_refuse_before_any_spawn_and_name_a_program_refusal() -> TestResult {
    let pki = loopback_pki()?;
    let dir = work_dir()?;
    let ca_file = dir.path().join("ca.pem");
    fs::write(&ca_file, pem_of(&pki.ca_der)?)?;
    fs::set_permissions(&ca_file, PermissionsExt::from_mode(READABLE_MODE))?;
    let mut entry = entry_for(1, &ca_file);
    entry.ldaps_url = "http://nowhere".to_owned();
    let refused = search_domain(&real_isolation(), &entry, &SecretString::from(PASSWORD), &deadlines(), &Limits::default());
    assert_eq!(refused.map(|found| found.entries.len()), Err(failure(ConnectOutcome::BadUrl)));
    let nowhere = Isolation {
        prlimit: PathBuf::from("/nonexistent/prlimit"),
        program: PathBuf::from("/nonexistent/program"),
    };
    let valid = entry_for(1, &ca_file);
    let program = search_domain(&nowhere, &valid, &SecretString::from(PASSWORD), &deadlines(), &Limits::default());
    assert_eq!(program.map(|found| found.entries.len()), Err(failure(ConnectOutcome::ProgramRefused)));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_production_entry_point_searches_with_the_default_caps() -> TestResult {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), one_page(vec![domain(), user(1)])).await?;
    let dir = work_dir()?;
    let ca_file = dir.path().join("ca.pem");
    fs::write(&ca_file, pem_of(&pki.ca_der)?)?;
    fs::set_permissions(&ca_file, PermissionsExt::from_mode(READABLE_MODE))?;
    let entry = entry_for(directory.port, &ca_file);
    let held = tokio::task::spawn_blocking(move || {
        search_domain(&real_isolation(), &entry, &SecretString::from(PASSWORD), &deadlines(), &Limits::default())
    });
    let found = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), held).await???;
    assert_eq!(found.counts.entries, COOKIE_BYTES as u64);
    Ok(())
}


#[test]
fn a_parsed_reply_with_no_entries_or_no_domain_object_is_not_a_collection() -> TestResult {
    let none = Parsed {
        entries: Vec::new(),
        tally: Tally {
            domain_object: true,
            ..Tally::default()
        },
    };
    assert_eq!(collected(none).map(|found| found.entries.len()), Err(SearchOutcome::Empty));
    let no_domain = Parsed {
        entries: vec![b"{}".to_vec()],
        tally: Tally::default(),
    };
    assert_eq!(collected(no_domain).map(|found| found.entries.len()), Err(SearchOutcome::NoDomainObject));
    Ok(())
}


fn search_input(request: &SearchRequest, password: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(encode_search_frame(request, password, serde_json::to_vec)
        .map_err(|error| error.to_string())?
        .to_vec())
}


#[tokio::test(flavor = "current_thread")]
async fn the_child_main_serves_a_search_request_and_writes_frames_not_json() -> TestResult {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), one_page(vec![domain(), user(1)])).await?;
    let request = request_for(directory.port, &pki);
    let input = search_input(&request, PASSWORD)?;
    let (code, output) = tokio::task::spawn_blocking(move || {
        let mut output = Vec::new();
        let code = child_main(&mut Cursor::new(input), &mut output);
        (code, output)
    })
    .await?;
    assert_eq!(code, EXIT_OK);
    let parsed = parse_frames(&output, &limits_of(&request.limits))?;
    assert_eq!(parsed.entries.len(), COOKIE_BYTES);
    Ok(())
}


#[test]
fn the_child_refuses_a_search_without_its_password_and_a_runtime_that_cannot_start() -> TestResult {
    let request = request_for(1, &loopback_pki()?);
    let mut input = search_input(&request, PASSWORD)?;
    input.truncate(input.len() - PASSWORD.len() - FRAME_PREFIX_BYTES);
    assert_eq!(child_main(&mut Cursor::new(input), &mut Vec::new()), EXIT_FAILED);
    let broken: fn() -> std::io::Result<tokio::runtime::Runtime> = || Err(std::io::Error::other("no runtime"));
    assert_eq!(
        search_reply(broken, &request, SecretString::from(PASSWORD), &mut Vec::new()),
        Err(EXIT_FAILED)
    );
    assert_eq!(act(Request::Search(request), &mut Vec::new()), Err(EXIT_FAILED));
    Ok(())
}


#[test]
fn the_search_frame_refuses_an_empty_or_oversized_password_and_a_serializer_that_fails() -> TestResult {
    let request = request_for(1, &loopback_pki()?);
    assert_eq!(
        encode_search_frame(&request, "", serde_json::to_vec).map(|frame| frame.len()),
        Err(ChildError::Failed)
    );
    let long = "x".repeat(PASSWORD_MAX_BYTES + 1);
    assert_eq!(
        encode_search_frame(&request, &long, serde_json::to_vec).map(|frame| frame.len()),
        Err(ChildError::Failed)
    );
    let failing: SerializeFn = |_request| Err(serde::ser::Error::custom("no"));
    assert_eq!(
        encode_search_frame(&request, PASSWORD, failing).map(|frame| frame.len()),
        Err(ChildError::Failed)
    );
    Ok(())
}
