//! The child's search: one subtree search paged by hand (critical Simple Paged Results), every entry mapped and written as it arrives.

use crate::admit::{admit, over_cap, Totals, MAX_REFERENCES};
use crate::directory::{bind_failure, open_session};
use crate::entry::{decimal_of, entry_json, write_entry, Counts, ATTRIBUTES, ATTRIBUTE_CLASSES, ATTRIBUTE_MEMBER_OF, ATTRIBUTE_SPNS};
use crate::frames::{write_end, write_frame, Tally, KIND_ENTRY};
use crate::outcome::{Bound, ConnectOutcome, SearchOutcome};
use crate::request::{limits_of, Caps, SearchRequest};
use crate::types::{Attribute, OwnedAttribute};
use ad_posture::limits::{Limits, DEFAULT_MAX_ENTRIES};
use ldap3::asn1::{parse_tag, StructureTag, TagClass, Types};
use ldap3::controls::{Control, PagedResults, RawControl};
use ldap3::result::LdapError;
use ldap3::{DerefAliases, Ldap, LdapResult, ResultEntry, Scope, SearchOptions};
use secrecy::SecretString;
use std::io::{self, Write};
use std::str::from_utf8;
use std::time::Duration;
use tokio::time::timeout;


pub const PAGED_OID: &str = "1.2.840.113556.1.4.319";


pub const PAGE_SIZE: i32 = 500;


pub const PAGE_MARGIN: u64 = 20;


pub const MAX_PAGES: u64 = DEFAULT_MAX_ENTRIES as u64 / PAGE_SIZE as u64 + PAGE_MARGIN;


pub const MAX_COOKIE_BYTES: usize = 4_096;


pub const SERVER_TIME_LIMIT: i32 = 60;


pub const PAGE_DEADLINE_SECONDS: u64 = 30;


pub const FILTER: &str = "(|(objectClass=user)(objectClass=group)(objectClass=domainDNS))";


pub const RANGE_FILTER: &str = "(objectClass=*)";


pub const ENTRY_TAG_ID: u64 = 4;


pub const REFERENCE_TAG_ID: u64 = 19;


pub const DOMAIN_CLASS: &str = "domainDNS";


pub const RANGE_PREFIX: &str = "range=";


pub const RANGE_MESSAGES: usize = 2;


pub const ELEMENTS_OF_PAIR: usize = 2;


pub const MULTI_VALUED: [&str; 3] = [ATTRIBUTE_CLASSES, ATTRIBUTE_SPNS, ATTRIBUTE_MEMBER_OF];


/// The caps production sends: the pages `MAX_PAGES`, the messages of one page the most the bounds can admit.
pub fn default_caps() -> Caps {
    Caps {
        pages: MAX_PAGES,
        messages: (DEFAULT_MAX_ENTRIES + MAX_REFERENCES) as u64 + 1,
    }
}


pub fn page_deadline() -> Duration {
    Duration::from_secs(PAGE_DEADLINE_SECONDS)
}


fn protocol() -> SearchOutcome {
    SearchOutcome::Connect(ConnectOutcome::Protocol)
}


/// One search: where the output goes, the bounds and the waits.
pub struct Run<'a> {
    pub base: &'a str,
    pub limits: &'a Limits,
    pub page_deadline: Duration,
    pub caps: Caps,
    pub out: &'a mut dyn Write,
}


#[derive(Debug, Default)]
pub struct Progress {
    pub totals: Totals,
    pub tally: Tally,
}


/// An attribute name with `;range=<lo>-<hi>` (`hi` is `None` for `*`, the last range).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub field: &'static str,
    pub lo: u64,
    pub hi: Option<u64>,
}


/// The `Ldap` error as an outcome: a deadline, else a protocol failure.
pub fn transport(error: &LdapError) -> SearchOutcome {
    SearchOutcome::Connect(bind_failure(error))
}


/// `transport` for a `map_err`: the error by value.
pub fn transport_of(error: LdapError) -> SearchOutcome {
    transport(&error)
}


fn octets(tag: StructureTag) -> Option<Vec<u8>> {
    tag.match_class(TagClass::Universal)
        .and_then(|inner| inner.match_id(Types::OctetString as u64))
        .and_then(StructureTag::expect_primitive)
}


fn constructed(tag: StructureTag, kind: Types) -> Option<Vec<StructureTag>> {
    tag.match_class(TagClass::Universal)
        .and_then(|inner| inner.match_id(kind as u64))
        .and_then(StructureTag::expect_constructed)
}


fn pair(tags: Vec<StructureTag>) -> Result<[StructureTag; ELEMENTS_OF_PAIR], SearchOutcome> {
    tags.try_into().or(Err(protocol()))
}


/// `{type, SET OF value}` as owned bytes; any other shape is `protocol`.
pub fn attribute_parts(tag: StructureTag) -> Result<OwnedAttribute, SearchOutcome> {
    let [name_tag, values_tag] = pair(constructed(tag, Types::Sequence).ok_or(protocol())?)?;
    let name = octets(name_tag).ok_or(protocol())?;
    let values = constructed(values_tag, Types::Set)
        .ok_or(protocol())?
        .into_iter()
        .map(octets)
        .collect::<Option<Vec<_>>>()
        .ok_or(protocol())?;
    Ok((name, values))
}


/// The object name and the attributes of an entry (`{objectName, SEQUENCE OF attribute}`) in wire order; any other shape is `protocol`.
pub fn entry_parts(tag: StructureTag) -> Result<(Vec<u8>, Vec<OwnedAttribute>), SearchOutcome> {
    let [name_tag, list_tag] = pair(tag.expect_constructed().ok_or(protocol())?)?;
    let name = octets(name_tag).ok_or(protocol())?;
    let attributes = constructed(list_tag, Types::Sequence)
        .ok_or(protocol())?
        .into_iter()
        .map(attribute_parts)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((name, attributes))
}


/// The Simple Paged Results request control, critical, with the previous cookie.
pub fn paged_control(cookie: &[u8]) -> RawControl {
    let mut control: RawControl = PagedResults {
        size: PAGE_SIZE,
        cookie: cookie.to_vec(),
    }
    .into();
    control.crit = true;
    control
}


/// The cookie of a paged control value `SEQUENCE { INTEGER, OCTET STRING }`; the size is never used, a cookie over `MAX_COOKIE_BYTES` is `protocol`.
pub fn parse_cookie(value: &[u8]) -> Result<Vec<u8>, SearchOutcome> {
    let (rest, tag) = parse_tag(value).or(Err(protocol()))?;
    rest.is_empty().then_some(()).ok_or(protocol())?;
    let [size_tag, cookie_tag] = pair(constructed(tag, Types::Sequence).ok_or(protocol())?)?;
    size_tag
        .match_class(TagClass::Universal)
        .and_then(|inner| inner.match_id(Types::Integer as u64))
        .ok_or(protocol())?;
    let cookie = octets(cookie_tag).ok_or(protocol())?;
    (cookie.len() <= MAX_COOKIE_BYTES).then_some(()).ok_or(protocol())?;
    Ok(cookie)
}


/// The one paged control of a Done message: absent or repeated is `paging_missing`.
pub fn cookie_of(controls: &[Control]) -> Result<Vec<u8>, SearchOutcome> {
    let mut found = controls.iter().filter(|control| control.1.ctype == PAGED_OID);
    let only = found.next().ok_or(SearchOutcome::PagingMissing)?;
    found.next().is_none().then_some(()).ok_or(SearchOutcome::PagingMissing)?;
    parse_cookie(only.1.val.as_deref().ok_or(protocol())?)
}


/// Puts a page's result code in the tally, the integer the end frame carries: a non-zero code ends the search, so it is the first and the last.
pub fn note_result_code(tally: &mut Tally, rc: u32) {
    tally.result_code = u64::from(rc);
}


/// The cookie to send next and whether this was the last page: a non-zero result code fails on every page.
pub fn judge_page(result: &LdapResult) -> Result<(Vec<u8>, bool), SearchOutcome> {
    (result.rc == 0).then_some(()).ok_or(SearchOutcome::ResultFailed)?;
    let cookie = cookie_of(&result.ctrls)?;
    let last = cookie.is_empty();
    Ok((cookie, last))
}


/// `range=<lo>-<hi|*>` on a multi-valued attribute name, digits only; any other option or shape is `None`.
pub fn range_of(name: &[u8]) -> Option<Range> {
    let position = name.iter().position(|byte| *byte == b';')?;
    let base = name.get(..position)?;
    let option = name.get(position + 1..)?;
    let field = MULTI_VALUED.iter().copied().find(|field| field.as_bytes().eq_ignore_ascii_case(base))?;
    let prefix = option.get(..RANGE_PREFIX.len())?;
    prefix.eq_ignore_ascii_case(RANGE_PREFIX.as_bytes()).then_some(())?;
    let text = from_utf8(option.get(RANGE_PREFIX.len()..)?).ok()?;
    let (low, high) = text.split_once('-')?;
    let lo = decimal_of(low.as_bytes())?;
    let hi = (high != "*")
        .then(|| decimal_of(high.as_bytes()))
        .map_or(Some(None), |parsed| parsed.map(Some))?;
    hi.is_none_or(|top| top >= lo).then_some(Range { field, lo, hi })
}


fn page_options() -> SearchOptions {
    SearchOptions::new()
        .deref(DerefAliases::Never)
        .sizelimit(0)
        .timelimit(SERVER_TIME_LIMIT)
        .typesonly(false)
}


/// One step of a ranged list: the values and the top of the range just read (`None` for the last).
#[derive(Debug, PartialEq, Eq)]
pub struct Step {
    pub values: Vec<Vec<u8>>,
    pub hi: Option<u64>,
}


/// Reads the range from `from` of one attribute by a base search of the entry; anything else than one entry carrying that range is `range_failed`.
pub async fn fetch_range(ldap: &mut Ldap, run: &Run<'_>, dn: &str, field: &'static str, from: u64) -> Result<Step, SearchOutcome> {
    let wanted = format!("{field};{RANGE_PREFIX}{from}-*");
    ldap.with_search_options(page_options()).with_timeout(run.page_deadline);
    let mut stream = ldap
        .streaming_search(dn, Scope::Base, RANGE_FILTER, vec![wanted.as_str()])
        .await
        .map_err(transport_of)?;
    let mut items: Vec<ResultEntry> = Vec::new();
    let mut open = true;
    for _ in 0..RANGE_MESSAGES {
        if open {
            match stream.next().await.map_err(transport_of)? {
                None => open = false,
                Some(item) => items.push(item),
            }
        }
    }
    let result = stream.finish().await;
    (!open && result.rc == 0).then_some(()).ok_or(SearchOutcome::RangeFailed)?;
    let [only]: [ResultEntry; 1] = items.try_into().or(Err(SearchOutcome::RangeFailed))?;
    (only.0.id == ENTRY_TAG_ID).then_some(()).ok_or(SearchOutcome::RangeFailed)?;
    let (_, attributes) = entry_parts(only.0).or(Err(SearchOutcome::RangeFailed))?;
    let (range, values) = attributes
        .into_iter()
        .find_map(|(name, values)| {
            range_of(&name)
                .filter(|range| range.field == field && range.lo == from)
                .map(|range| (range, values))
        })
        .ok_or(SearchOutcome::RangeFailed)?;
    (!values.is_empty() || range.hi.is_none())
        .then_some(())
        .ok_or(SearchOutcome::RangeFailed)?;
    Ok(Step { values, hi: range.hi })
}


/// Follows a ranged list to its end or to one value past `max_values` (the mapping and `ad-posture` then name the list as over its count).
pub async fn follow_range(ldap: &mut Ldap, run: &Run<'_>, dn: &[u8], first: (Range, Vec<Vec<u8>>)) -> Result<OwnedAttribute, SearchOutcome> {
    let (range, mut values) = first;
    let dn_text = from_utf8(dn).or(Err(SearchOutcome::RangeFailed))?;
    let mut hi = range.hi;
    let mut next = range.hi.map_or(0, |top| top + 1);
    for _ in 0..=run.limits.max_values {
        if hi.is_some() && values.len() <= run.limits.max_values {
            let step = fetch_range(ldap, run, dn_text, range.field, next).await?;
            values.extend(step.values);
            hi = step.hi;
            next = hi.map_or(0, |top| top + 1);
        }
    }
    Ok((range.field.as_bytes().to_vec(), values))
}


/// Every ranged multi-valued attribute of the entry replaced by its whole list under its plain name; the first range must start at 0.
pub async fn complete_ranges(
    ldap: &mut Ldap,
    run: &Run<'_>,
    dn: &[u8],
    attributes: Vec<OwnedAttribute>,
) -> Result<Vec<OwnedAttribute>, SearchOutcome> {
    let mut completed = Vec::with_capacity(attributes.len());
    for attribute in attributes {
        let ranged = range_of(&attribute.0).filter(|range| range.lo == 0);
        let done = match ranged {
            Some(range) => follow_range(ldap, run, dn, (range, attribute.1)).await?,
            None => attribute,
        };
        completed.push(done);
    }
    Ok(completed)
}


fn add_counts(left: Counts, right: Counts) -> Counts {
    Counts {
        null_values: left.null_values + right.null_values,
        extra_values: left.extra_values + right.extra_values,
        option_attributes: left.option_attributes + right.option_attributes,
        duplicate_attributes: left.duplicate_attributes + right.duplicate_attributes,
        dropped_attributes: left.dropped_attributes + right.dropped_attributes,
    }
}


/// Maps one entry, admits it against the global bounds and writes it as an entry frame.
pub fn emit_entry(run: &mut Run<'_>, progress: &mut Progress, dn: &[u8], attributes: &[OwnedAttribute]) -> Result<(), SearchOutcome> {
    let borrowed: Vec<Attribute<'_>> = attributes
        .iter()
        .map(|(name, values)| (name.as_slice(), values.iter().map(Vec::as_slice).collect()))
        .collect();
    let mapped = entry_json(dn, &borrowed);
    let mut json = Vec::new();
    write_entry(&mut json, &mapped.entry).or(Err(protocol()))?;
    admit(&json, &mut progress.totals, run.limits).map_err(|bound| over_cap(bound, run.limits))?;
    let is_domain = mapped
        .entry
        .classes
        .iter()
        .flatten()
        .flatten()
        .flatten()
        .any(|class| class.eq_ignore_ascii_case(DOMAIN_CLASS));
    progress.tally.domain_object |= is_domain;
    progress.tally.counts = add_counts(progress.tally.counts, mapped.counts);
    write_frame(run.out, KIND_ENTRY, &json).or(Err(SearchOutcome::Connect(ConnectOutcome::ChildFailed)))
}


/// An entry (id 4) is mapped and written, a reference (id 19) only counted, anything else (id 25) is `protocol`.
pub async fn take_item(ldap: &mut Ldap, run: &mut Run<'_>, progress: &mut Progress, item: ResultEntry) -> Result<(), SearchOutcome> {
    match item.0.id {
        ENTRY_TAG_ID => {
            let (dn, attributes) = entry_parts(item.0)?;
            let completed = complete_ranges(ldap, run, &dn, attributes).await?;
            emit_entry(run, progress, &dn, &completed)
        }
        REFERENCE_TAG_ID => {
            progress.tally.references += 1;
            (progress.tally.references <= MAX_REFERENCES as u64)
                .then_some(())
                .ok_or(over_cap(Bound::References, run.limits))
        }
        _ => Err(protocol()),
    }
}


/// Reads one page's messages to its Done (at most `caps.messages`), then its result.
pub async fn read_page(ldap: &mut Ldap, run: &mut Run<'_>, progress: &mut Progress, cookie: &[u8]) -> Result<(Vec<u8>, bool), SearchOutcome> {
    ldap.with_search_options(page_options())
        .with_controls(vec![paged_control(cookie)])
        .with_timeout(run.page_deadline);
    let mut stream = ldap
        .streaming_search(run.base, Scope::Subtree, FILTER, ATTRIBUTES.to_vec())
        .await
        .map_err(transport_of)?;
    let mut open = true;
    for _ in 0..run.caps.messages {
        if open {
            match stream.next().await.map_err(transport_of)? {
                None => open = false,
                Some(item) => take_item(ldap, run, progress, item).await?,
            }
        }
    }
    (!open).then_some(()).ok_or(protocol())?;
    let result = stream.finish().await;
    note_result_code(&mut progress.tally, result.rc);
    judge_page(&result)
}


/// Every page in turn: the search ends only on a final page (empty cookie, result 0); `caps.pages` pages without one is `page_loop`.
pub async fn search_pages(ldap: &mut Ldap, run: &mut Run<'_>, progress: &mut Progress) -> Result<(), SearchOutcome> {
    let mut cookie: Vec<u8> = Vec::new();
    let mut finished = false;
    for _ in 0..run.caps.pages {
        if !finished {
            progress.tally.pages += 1;
            let (next, last) = read_page(ldap, run, progress, &cookie).await?;
            cookie = next;
            finished = last;
        }
    }
    finished.then_some(()).ok_or(SearchOutcome::PageLoop)
}


/// Zero entries is `empty`; no `domainDNS` object (a base at an OU) is `no_domain_object`.
pub fn conclude(progress: &Progress) -> Result<(), SearchOutcome> {
    (progress.totals.entries > 0).then_some(()).ok_or(SearchOutcome::Empty)?;
    progress.tally.domain_object.then_some(()).ok_or(SearchOutcome::NoDomainObject)
}


/// The child's whole job: connect, bind, search under the total deadline, then one end frame with the verdict and the counts.
pub async fn search_in_child(request: &SearchRequest, password: SecretString, out: &mut dyn Write) -> io::Result<()> {
    let limits = limits_of(&request.limits);
    let mut progress = Progress::default();
    let work = async {
        let mut session = open_session(&request.bind, password).await.map_err(SearchOutcome::Connect)?;
        let mut run = Run {
            base: &request.base_dn,
            limits: &limits,
            page_deadline: request.page_deadline,
            caps: request.caps,
            out: &mut *out,
        };
        search_pages(&mut session.ldap, &mut run, &mut progress).await
    };
    let searched = timeout(request.bind.deadlines.total, work)
        .await
        .unwrap_or(Err(SearchOutcome::Connect(ConnectOutcome::Timeout)));
    let verdict = searched.and_then(|()| conclude(&progress));
    write_end(out, verdict, &progress.tally)?;
    out.flush()
}
