use crate::split::{has_bad, outcome, parse_when_bad, plain, rig, yaml, Rig, Verdict};
use siem_ingest::dead::{log_cut_senders, record_cut, MAX_DEAD_LETTER_GROUPS};
use siem_ingest::model::LoopReport;
use siem_ingest::pipeline::{allowance, run_loop_capped, CHUNK_INSERTS, GROUP_INSERTS, PARTITION_CHUNK, SPLIT_INSERTS};
use siem_ingest::settings::LIMIT_MAX_BATCH_MESSAGES;
use siem_ingest::types::CutSenders;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


const TENANT: &str = "tenant-a";


const CLAIMED: &str = "pc00";


const HONEST: usize = 10;


const HONEST_ROWS: usize = 950;


const EVIL_ROWS: usize = 50;


const FULL: usize = 1000;


const ODD: usize = 1023;


const MIDDLE: usize = 500;


const TEN: usize = 10;


const HUNDRED: usize = 100;


const EVILS: usize = 4;


const EVIL_TOTAL: usize = 250;


const HONEST_BESIDE: usize = 750;


const PAIR: usize = 2;


const THREE: usize = 3;


const FIVE: usize = 5;


const MANY_SENDERS: usize = 70;


const CUT_SENDERS: usize = 20;


const CUT_TENANTS: usize = 4;


const MANY_CYCLES: u64 = 60;


const FAIR_PASSES: u64 = 40;


const REFUSED_ONCE_AT: u64 = 5;


const FORTY: usize = 40;


const SIX: usize = 6;


const TWENTY_FIVE: usize = 25;


/// The oldest day of a row an attacker writes itself; its place in the stream is what counts.
const CLAIMED_DAY: &str = "2025-12-30";


const DAY: &str = "2026-01-01";


const GIVEN_SECONDS: i64 = 5;


const INTERVAL_SECONDS: i64 = 8;


const ACK_WAIT_MS: u64 = 20_000;


const MANY_CHUNKS: usize = 70;


const LONG_ID: usize = 64;


/// Inserts of the same spool on ClickHouse 26.8.46.6, its last row bad.
const MEASURED_SPOOL: usize = 43;


const LINE_CUT: &str = "rows of one sender given up after repeated refusals";


const LINE_OTHERS: &str = "more senders had rows given up in this cycle";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// Honest senders with rows each a pass, attackers with bad rows each a pass, and whether the last honest one is refused once.
struct Scene {
    honest: usize,
    honest_rows: usize,
    evils: usize,
    evil_rows: usize,
    refused_once: bool,
}


/// The passes an honest row waited at most, settled or not, and the inserts of the longest pass.
#[derive(Debug, PartialEq, Eq)]
struct Waits {
    passes: u64,
    inserts: usize,
}


#[derive(Clone)]
struct Row {
    tenant: String,
    agent: Option<String>,
    bad: bool,
}


fn row(agent: &str, bad: bool) -> Row {
    Row {
        tenant: TENANT.to_owned(),
        agent: Some(agent.to_owned()),
        bad,
    }
}


fn honest(count: usize) -> Vec<Row> {
    (0..count).map(|index| row(&format!("pc{:02}", index % HONEST), false)).collect()
}


fn all_bad(agent: &str, count: usize) -> Vec<Row> {
    vec![row(agent, true); count]
}


fn from_text(agent: Option<&str>) -> String {
    format!("from-{}-end", agent.unwrap_or("nobody"))
}


/// Puts the rows on the bus, numbered from 1; every payload claims the same `agent.id`, only the header tells the sender.
fn send(rig: &Rig, rows: &[Row]) -> Result<(), Box<dyn Error>> {
    let mut sent = rig.state.sent.lock().map_err(|_| "poisoned")?;
    let mut queue = rig.state.queue.lock().map_err(|_| "poisoned")?;
    for (id, item) in (1..).zip(rows) {
        let mark = if item.bad { "BAD" } else { "ok" };
        let from = from_text(item.agent.as_deref());
        let body = format!(
            r#"{{"@timestamp":"2026-01-01T00:00:00Z","ecs":{{"version":"8.11"}},"event":{{"kind":"event"}},"agent":{{"id":"{CLAIMED}"}},"message":"row-{id}-{mark} {from}"}}"#
        );
        let ids = item.agent.iter().map(|agent| format!("{}:{agent}:{id}:0", item.tenant)).collect();
        sent.insert(id, (format!("events.{}", item.tenant), body, ids));
        queue.push_back(id);
    }
    Ok(())
}


fn run(rig: &mut Rig, cycles: u64) -> LoopReport {
    run_loop_capped(&mut rig.pipeline, &|| false, cycles)
}


fn run_logged(rig: &mut Rig, cycles: u64) -> Result<(LoopReport, String), Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(siem_ingest::logging::build_subscriber(move || writer.clone(), None)?);
    let report = tracing::dispatcher::with_default(&dispatch, || run(rig, cycles));
    let bytes = capture.0.lock().map_err(|_| "poisoned")?.clone();
    Ok((report, String::from_utf8(bytes)?))
}


fn copied<Item: Clone>(cell: &Mutex<Vec<Item>>) -> Result<Vec<Item>, Box<dyn Error>> {
    Ok(cell.lock().map_err(|_| "poisoned")?.clone())
}


fn ids(rows: &[Row], wanted: impl Fn(&Row) -> bool) -> BTreeSet<u64> {
    (1..).zip(rows).filter(|(_, item)| wanted(item)).map(|(id, _)| id).collect()
}


fn set(values: &[u64]) -> BTreeSet<u64> {
    values.iter().copied().collect()
}


fn sizes(rig: &Rig) -> Result<Vec<usize>, Box<dyn Error>> {
    Ok(copied(&rig.state.calls)?.iter().map(Vec::len).collect())
}


fn senders_in(texts: &[String]) -> BTreeSet<String> {
    texts
        .iter()
        .filter_map(|text| text.split("from-").nth(1))
        .filter_map(|rest| rest.split("-end").next())
        .map(str::to_owned)
        .collect()
}


fn parts_over_chunk(texts: &[String], call: usize) -> Verdict {
    if texts.len() > PARTITION_CHUNK {
        Verdict::Parts
    } else {
        parse_when_bad(texts, call)
    }
}


fn lines_with<'a>(log: &'a str, text: &str) -> Vec<&'a str> {
    log.lines().filter(|line| line.contains(text)).collect()
}


#[test]
fn the_budgets_always_leave_room_to_finish_one_sender() -> Result<(), Box<dyn Error>> {
    const BUDGETS: (usize, usize, usize) = (64, 30, 20);
    const PINNED: [(usize, usize); 8] = [(1, 0), (2, 2), (3, 4), (100, 14), (1000, 20), (1023, 20), (1024, 20), (1025, 22)];
    PINNED.iter().for_each(|(rows, inserts)| assert_eq!(allowance(*rows), *inserts, "{rows}"));
    assert_eq!((SPLIT_INSERTS, GROUP_INSERTS, CHUNK_INSERTS), BUDGETS);
    assert!(GROUP_INSERTS + allowance(LIMIT_MAX_BATCH_MESSAGES) <= SPLIT_INSERTS);
    assert!(CHUNK_INSERTS + GROUP_INSERTS + allowance(PARTITION_CHUNK) <= SPLIT_INSERTS);
    Ok(())
}


#[test]
fn every_honest_row_is_stored_beside_one_sender_all_bad() -> Result<(), Box<dyn Error>> {
    let mut rows = honest(HONEST_ROWS);
    rows.extend(all_bad("evil", EVIL_ROWS));
    let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    let report = run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(set(&seen.stored), ids(&rows, |item| !item.bad));
    assert_eq!(seen.stored.len(), HONEST_ROWS);
    assert!(seen.naked.is_empty());
    assert_eq!(report.dead_lettered, EVIL_ROWS as u64);
    assert_eq!(seen.calls, 1 + HONEST + 1 + allowance(EVIL_ROWS));
    Ok(())
}


#[test]
fn one_bad_row_is_found_at_every_place() -> Result<(), Box<dyn Error>> {
    [FULL, ODD].iter().try_for_each(|count| -> Result<(), Box<dyn Error>> {
        [1, MIDDLE, *count].iter().try_for_each(|place| -> Result<(), Box<dyn Error>> {
            let rows: Vec<Row> = (1..=*count).map(|index| row("pc01", index == *place)).collect();
            let mut rig = rig(&plain(*count as u64), parse_when_bad)?;
            send(&rig, &rows)?;
            run(&mut rig, 1);
            let seen = outcome(&rig)?;
            assert_eq!(seen.dead, [*place as u64], "{count} {place}");
            assert!(copied(&rig.state.given)?.is_empty(), "{count} {place}");
            assert_eq!(seen.stored.len(), count - 1, "{count} {place}");
            assert!(seen.naked.is_empty(), "{count} {place}");
            assert!(seen.calls <= 1 + allowance(*count), "{count} {place}");
            Ok(())
        })
    })
}


#[test]
fn a_sender_with_one_bad_row_in_ten_is_given_up_with_the_exact_count() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..FULL).map(|index| row("evil", index % TEN == 0)).collect();
    let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    let (report, log) = run_logged(&mut rig, 1)?;
    let seen = outcome(&rig)?;
    let given = copied(&rig.state.given)?;
    assert_eq!(seen.calls, 1 + allowance(FULL));
    assert!(!given.is_empty());
    assert!(given.is_sorted(), "{given:?}");
    assert!(seen.naked.is_empty());
    assert_eq!(seen.stored.len() + seen.dead.len() + given.len(), FULL);
    assert_eq!(report.dead_lettered, (seen.dead.len() + given.len()) as u64);
    let cut = lines_with(&log, LINE_CUT);
    assert_eq!(cut.len(), 1, "{log}");
    let fields = format!(r#"tenant={TENANT} agent_id=Some("evil") rows={}"#, given.len());
    assert!(cut.iter().all(|line| line.contains(&fields) && line.contains(" WARN ")), "{cut:?}");
    let class = format!("{TENANT}/poison_group={}", given.len());
    assert!(
        lines_with(&log, "dead letters of this cycle").iter().any(|line| line.contains(&class)),
        "{log}"
    );
    assert!(lines_with(&log, LINE_OTHERS).is_empty());
    assert!(rig.pipeline.cut_senders.is_empty());
    Ok(())
}


#[test]
fn two_bad_senders_have_an_allowance_each() -> Result<(), Box<dyn Error>> {
    let mut rows = all_bad("evil1", HUNDRED);
    rows.extend(all_bad("evil2", HUNDRED));
    rows.extend(honest(HUNDRED));
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    let (_, log) = run_logged(&mut rig, 1)?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + PAIR + HONEST + PAIR * allowance(HUNDRED));
    assert_eq!(seen.stored.len(), HUNDRED);
    assert!(seen.naked.is_empty());
    assert_eq!(lines_with(&log, LINE_CUT).len(), PAIR);
    Ok(())
}


#[test]
fn seventy_bad_senders_meet_the_ceiling_and_nobody_is_given_up_for_it() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..MANY_SENDERS * THREE)
        .map(|index| row(&format!("evil{:02}", index % MANY_SENDERS), true))
        .collect();
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + SPLIT_INSERTS);
    let whole = sizes(&rig)?.iter().skip(1).take_while(|size| **size == THREE).count();
    assert_eq!(whole, GROUP_INSERTS);
    assert!(copied(&rig.state.given)?.is_empty());
    let finished = (SPLIT_INSERTS - GROUP_INSERTS) / allowance(THREE);
    assert_eq!(seen.dead.len(), finished * THREE + 1);
    assert_eq!(seen.naked.len(), rows.len() - seen.dead.len());
    Ok(())
}


#[test]
fn four_bad_senders_with_the_lowest_ids_do_not_hold_the_honest_ones_back() -> Result<(), Box<dyn Error>> {
    let mut rows: Vec<Row> = (0..EVIL_TOTAL).map(|index| row(&format!("evil{}", index % EVILS), true)).collect();
    rows.extend(honest(HONEST_BESIDE));
    let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(set(&seen.stored), ids(&rows, |item| !item.bad));
    assert_eq!(seen.calls, 1 + EVILS + HONEST + EVILS * allowance(EVIL_TOTAL / EVILS));
    let tried = copied(&rig.state.calls)?;
    assert!(tried.iter().skip(1).all(|texts| senders_in(texts).len() == 1));
    let order: Vec<String> = tried.iter().skip(1).take(EVILS + HONEST).flat_map(|texts| senders_in(texts)).collect();
    assert!(order.is_sorted());
    assert_eq!(order.iter().collect::<BTreeSet<_>>().len(), EVILS + HONEST);
    Ok(())
}


#[test]
fn rows_without_an_agent_id_are_a_group_of_their_own() -> Result<(), Box<dyn Error>> {
    let nobody = |bad: bool| Row {
        tenant: TENANT.to_owned(),
        agent: None,
        bad,
    };
    let mut rows = honest(HUNDRED);
    rows.extend(vec![nobody(false); TEN]);
    rows.extend(vec![nobody(true); HUNDRED]);
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    let (_, log) = run_logged(&mut rig, 1)?;
    let seen = outcome(&rig)?;
    let given = copied(&rig.state.given)?;
    assert!(ids(&rows, |item| item.agent.is_some()).is_subset(&set(&seen.stored)));
    assert_eq!(seen.stored.len() + seen.dead.len() + given.len(), rows.len());
    assert_eq!(seen.acked.len(), rows.len());
    assert!(copied(&rig.state.calls)?.iter().skip(1).all(|texts| senders_in(texts).len() == 1));
    let expected = format!("agent_id=None rows={}", given.len());
    assert!(lines_with(&log, LINE_CUT).iter().any(|line| line.contains(&expected)), "{log}");
    Ok(())
}


#[test]
fn a_refusal_that_says_nothing_of_the_rows_hands_everything_left_back() -> Result<(), Box<dyn Error>> {
    let mut rows = all_bad("evil1", HUNDRED);
    rows.extend(all_bad("evil2", HUNDRED));
    rows.extend(honest(HUNDRED));
    let first_whole = 1;
    let in_a_group = 1 + PAIR + HONEST + PAIR;
    [Verdict::Parts, Verdict::Fail].iter().try_for_each(|answer| {
        [first_whole, in_a_group].iter().try_for_each(|at| -> Result<(), Box<dyn Error>> {
            let (wanted, place) = (*answer, *at);
            let rule = move |texts: &[String], call: usize| if call == place { wanted } else { parse_when_bad(texts, call) };
            let mut rig = rig(&plain(rows.len() as u64), rule)?;
            send(&rig, &rows)?;
            let report = run(&mut rig, 1);
            let seen = outcome(&rig)?;
            assert_eq!(seen.calls, place + 1, "{wanted:?} {place}");
            assert_eq!(report.dead_lettered, 0, "{wanted:?} {place}");
            assert_eq!(seen.naked.len() + seen.stored.len(), rows.len(), "{wanted:?} {place}");
            assert!(ids(&rows, |item| item.bad).is_subset(&seen.naked), "{wanted:?} {place}");
            Ok(())
        })
    })
}


#[test]
fn an_honest_spool_of_a_thousand_days_loses_only_its_bad_row() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], call: usize| if call == 0 { Verdict::Parse } else { parts_over_chunk(texts, call) };
    [1, MIDDLE, FULL].iter().try_for_each(|place| -> Result<(), Box<dyn Error>> {
        let rows: Vec<Row> = (1..=FULL).map(|index| row("pc01", index == *place)).collect();
        let mut rig = rig(&plain(FULL as u64), rule)?;
        send(&rig, &rows)?;
        run(&mut rig, 1);
        let seen = outcome(&rig)?;
        assert!(*place < FULL || seen.calls == MEASURED_SPOOL, "{}", seen.calls);
        assert_eq!(seen.dead, [*place as u64]);
        assert_eq!(seen.stored.len(), FULL - 1);
        assert!(copied(&rig.state.given)?.is_empty());
        assert!(seen.naked.is_empty());
        Ok(())
    })
}


#[test]
fn a_252_on_the_first_insert_of_a_group_adds_two_to_its_allowance() -> Result<(), Box<dyn Error>> {
    let mut rows = all_bad("evil", EVIL_TOTAL);
    rows.extend(honest(HONEST));
    let whole = move |texts: &[String], call: usize| {
        if call > 0 && texts.len() == EVIL_TOTAL {
            Verdict::Parts
        } else {
            parse_when_bad(texts, call)
        }
    };
    let mut rig = rig(&plain(rows.len() as u64), whole)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + 1 + HONEST + allowance(EVIL_TOTAL) + PAIR);
    assert_eq!(seen.stored.len(), HONEST);
    assert!(seen.naked.is_empty());
    Ok(())
}


#[test]
fn days_without_end_still_stop_at_the_ceiling_and_lose_nothing() -> Result<(), Box<dyn Error>> {
    let rows = vec![row("pc01", false); FULL];
    let rule = |texts: &[String], call: usize| match call {
        0 => Verdict::Parse,
        _ if texts.len() > PARTITION_CHUNK => Verdict::Parts,
        _ => Verdict::Stored,
    };
    let mut rig = rig(&plain(FULL as u64), rule)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert!(seen.calls <= 1 + SPLIT_INSERTS);
    assert_eq!(seen.stored.len(), FULL);
    Ok(())
}


#[test]
fn a_refused_chunk_is_split_by_sender_and_every_group_is_tried_before_any_is_halved() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..EVIL_TOTAL)
        .map(|index| {
            if index % FIVE == 0 {
                row("evil", true)
            } else {
                row(&format!("pc{}", index % FIVE), false)
            }
        })
        .collect();
    let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, 1), parts_over_chunk)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(set(&seen.stored), ids(&rows, |item| !item.bad));
    assert_eq!(seen.stored.len(), ids(&rows, |item| !item.bad).len());
    assert!(seen.naked.is_empty());
    let calls = copied(&rig.state.calls)?;
    let chunks = THREE;
    let firsts = chunks * FIVE;
    assert!(calls.iter().skip(1 + chunks).all(|texts| senders_in(texts).len() == 1));
    let refused_groups = calls.iter().skip(1 + chunks).take(firsts).filter(|texts| has_bad(texts)).count();
    assert_eq!(refused_groups, chunks);
    let first_rows: BTreeSet<Option<u64>> = calls
        .iter()
        .skip(1 + chunks)
        .take(firsts)
        .map(|texts| texts.first().and_then(|text| crate::split::row_id(text)))
        .collect();
    assert_eq!(first_rows.len(), firsts);
    Ok(())
}


#[test]
fn a_batch_whose_every_chunk_is_refused_settles_in_the_end() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..MANY_CHUNKS * PARTITION_CHUNK)
        .map(|index| {
            let place = index % PARTITION_CHUNK;
            row(if place < TEN { "evil" } else { "pc01" }, place == 1)
        })
        .collect();
    let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, 1), parts_over_chunk)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let first = outcome(&rig)?;
    assert_eq!(first.calls, 1 + SPLIT_INSERTS);
    let chunks = sizes(&rig)?.iter().skip(1).take_while(|size| **size == PARTITION_CHUNK).count();
    assert_eq!(chunks, CHUNK_INSERTS);
    assert!(!first.stored.is_empty());
    run(&mut rig, MANY_CYCLES);
    let seen = outcome(&rig)?;
    assert_eq!(seen.acked.len(), rows.len());
    assert!(ids(&rows, |item| item.agent.as_deref() == Some("pc01")).is_subset(&set(&seen.stored)));
    Ok(())
}


#[test]
fn a_chunk_refused_at_the_ceiling_is_handed_back_whole() -> Result<(), Box<dyn Error>> {
    let last = SPLIT_INSERTS * PARTITION_CHUNK;
    [false, true].iter().try_for_each(|alone| -> Result<(), Box<dyn Error>> {
        let rows: Vec<Row> = (1..=last)
            .map(|index| row(if index % PAIR == 0 || *alone { "evil" } else { "pc01" }, index == last))
            .collect();
        let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, 1), parts_over_chunk)?;
        send(&rig, &rows)?;
        let report = run(&mut rig, 1);
        let seen = outcome(&rig)?;
        assert_eq!(seen.calls, 1 + SPLIT_INSERTS);
        assert_eq!(seen.naked.len(), PARTITION_CHUNK);
        assert_eq!(seen.stored.len(), last - PARTITION_CHUNK);
        assert_eq!(report.dead_lettered, 0);
        Ok(())
    })
}


#[test]
fn a_refusal_in_the_chunks_hands_the_refused_chunk_back_too() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..EVIL_TOTAL)
        .map(|index| row(if index % PAIR == 0 { "evil" } else { "pc01" }, index == 0))
        .collect();
    let rule = |texts: &[String], call: usize| if call == PAIR { Verdict::Fail } else { parts_over_chunk(texts, call) };
    let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, 1), rule)?;
    send(&rig, &rows)?;
    let report = run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + PAIR);
    assert_eq!(seen.naked.len(), rows.len());
    assert_eq!(report.dead_lettered, 0);
    Ok(())
}


#[test]
fn a_bad_batch_is_over_after_two_deliveries() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..FULL).map(|index| row(&format!("evil{}", index % EVILS), true)).collect();
    let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    let report = run(&mut rig, MANY_CYCLES);
    let seen = outcome(&rig)?;
    assert_eq!(seen.acked.len(), FULL);
    assert_eq!(report.dead_lettered, FULL as u64);
    assert!(!seen.naked.is_empty());
    let deliveries = rig.state.deliveries.lock().map_err(|_| "poisoned")?.clone();
    assert!(deliveries.values().all(|count| *count <= PAIR));
    assert!(rig.pipeline.pending.is_empty());
    Ok(())
}


#[test]
fn twenty_senders_cut_in_one_cycle_are_sixteen_lines_and_a_count() -> Result<(), Box<dyn Error>> {
    let mut rows: Vec<Row> = (0..CUT_SENDERS * FIVE)
        .map(|index| Row {
            tenant: format!("t{}", index / (CUT_SENDERS / CUT_TENANTS * FIVE)),
            agent: Some(format!("evil{:02}", index / FIVE)),
            bad: true,
        })
        .collect();
    rows.push(row("pc01", false));
    let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    let (_, log) = run_logged(&mut rig, 1)?;
    assert_eq!(lines_with(&log, LINE_CUT).len(), MAX_DEAD_LETTER_GROUPS, "{log}");
    let others = lines_with(&log, LINE_OTHERS);
    assert_eq!(others.len(), 1);
    let expected = format!("other_senders={}", CUT_SENDERS - MAX_DEAD_LETTER_GROUPS);
    assert!(others.iter().all(|line| line.contains(&expected)), "{others:?}");
    Ok(())
}


#[test]
fn sixteen_cut_senders_leave_no_count_and_the_longest_id_is_whole() -> Result<(), Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let long = "a".repeat(LONG_ID);
    let mut cut = CutSenders::default();
    record_cut(&mut cut, &(TENANT.to_owned(), Some(long.clone())), PAIR);
    record_cut(&mut cut, &(TENANT.to_owned(), Some(long.clone())), THREE);
    record_cut(&mut cut, &(TENANT.to_owned(), None), 0);
    assert_eq!(cut.len(), 1);
    (1..MAX_DEAD_LETTER_GROUPS).for_each(|index| record_cut(&mut cut, &(format!("u{index}"), None), 1));
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(siem_ingest::logging::build_subscriber(move || writer.clone(), None)?);
    tracing::dispatcher::with_default(&dispatch, || log_cut_senders(&mut cut));
    let log = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(cut.is_empty());
    assert_eq!(lines_with(&log, LINE_CUT).len(), MAX_DEAD_LETTER_GROUPS);
    assert!(lines_with(&log, LINE_OTHERS).is_empty());
    assert!(log.contains(&format!(r#"agent_id=Some("{long}") rows={}"#, PAIR + THREE)), "{log}");
    Ok(())
}


#[test]
fn a_dead_stream_that_is_down_is_tried_once_for_each_sender() -> Result<(), Box<dyn Error>> {
    let mut rows = all_bad("evil1", HUNDRED);
    rows.extend(all_bad("evil2", HUNDRED));
    rows.extend(honest(HUNDRED));
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    rig.state.given_fail_from.store(0, Ordering::SeqCst);
    send(&rig, &rows)?;
    let (report, log) = run_logged(&mut rig, 1)?;
    let seen = outcome(&rig)?;
    assert_eq!(rig.state.given_tries.load(Ordering::SeqCst), PAIR);
    assert_eq!(report.dead_letter_failed, PAIR as u64);
    assert_eq!(set(&seen.stored), ids(&rows, |item| !item.bad));
    let settled: BTreeSet<u64> = seen.stored.iter().chain(&seen.dead).copied().collect();
    assert_eq!(seen.acked, settled);
    assert_eq!(seen.naked.len(), rows.len() - settled.len());
    assert!(lines_with(&log, LINE_CUT).is_empty(), "{log}");
    assert!(rig.pipeline.pending.is_empty());
    Ok(())
}


#[test]
fn a_timeout_on_the_last_insert_of_the_allowance_gives_nobody_up() -> Result<(), Box<dyn Error>> {
    let rows = all_bad("evil", HUNDRED);
    let last = allowance(HUNDRED);
    let rule = move |texts: &[String], call: usize| if call == last { Verdict::Fail } else { parse_when_bad(texts, call) };
    let mut rig = rig(&plain(rows.len() as u64), rule)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + last);
    assert_eq!(rig.state.given_tries.load(Ordering::SeqCst), 0);
    assert_eq!(seen.acked, set(&seen.dead));
    assert_eq!(seen.naked.len(), rows.len() - seen.dead.len());
    Ok(())
}


#[test]
fn a_252_on_exactly_one_chunk_is_not_sent_again() -> Result<(), Box<dyn Error>> {
    let rows = honest(PARTITION_CHUNK);
    let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, 1), |_texts, _call| Verdict::Parts)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1);
    assert_eq!(seen.naked.len(), PARTITION_CHUNK);
    Ok(())
}


#[test]
fn a_dead_stream_that_goes_down_midway_counts_what_it_took() -> Result<(), Box<dyn Error>> {
    let rows = all_bad("evil", HUNDRED);
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    rig.state.given_fail_from.store(THREE, Ordering::SeqCst);
    send(&rig, &rows)?;
    let (_, log) = run_logged(&mut rig, 1)?;
    let seen = outcome(&rig)?;
    let given = copied(&rig.state.given)?;
    assert_eq!(given.len(), THREE);
    assert_eq!(rig.state.given_tries.load(Ordering::SeqCst), THREE + 1);
    let settled: BTreeSet<u64> = given.iter().chain(&seen.dead).copied().collect();
    assert_eq!(seen.acked, settled);
    assert_eq!(seen.naked.len(), rows.len() - settled.len());
    assert!(
        lines_with(&log, LINE_CUT).iter().all(|line| line.contains(&format!("rows={THREE}"))),
        "{log}"
    );
    assert_eq!(lines_with(&log, LINE_CUT).len(), 1);
    Ok(())
}


#[test]
fn a_slow_dead_stream_keeps_the_messages_in_progress() -> Result<(), Box<dyn Error>> {
    let rows = all_bad("evil", HUNDRED);
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    rig.state.given_seconds.store(GIVEN_SECONDS, Ordering::SeqCst);
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let progress = copied(&rig.state.progress_times)?;
    let given = copied(&rig.state.given_times)?;
    assert!(given.len() > HONEST);
    assert!(given.iter().all(|at| progress
        .iter()
        .filter(|sent| *sent <= at)
        .max()
        .is_some_and(|last| at - last < INTERVAL_SECONDS)));
    assert_eq!(outcome(&rig)?.acked.len(), rows.len());
    Ok(())
}


#[test]
fn a_refused_progress_between_two_letters_ends_the_whole_split() -> Result<(), Box<dyn Error>> {
    let mut rows = all_bad("evil1", HUNDRED);
    rows.extend(all_bad("evil2", HUNDRED));
    let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, ACK_WAIT_MS), parse_when_bad)?;
    let inserts = PAIR + allowance(HUNDRED);
    rig.state.progress_fail_at.store(inserts + PAIR, Ordering::SeqCst);
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + inserts);
    assert_eq!(copied(&rig.state.given)?.len(), PAIR);
    assert_eq!(rig.state.progress_calls.load(Ordering::SeqCst), inserts + PAIR + 1);
    assert_eq!(seen.acked.len(), seen.dead.len() + PAIR);
    assert_eq!(seen.naked.len(), rows.len() - seen.acked.len());
    Ok(())
}


#[test]
fn the_inserts_are_those_measured_on_the_real_store() -> Result<(), Box<dyn Error>> {
    const MEASURED: [(usize, usize, usize, usize); 4] = [(1000, 1000, 19, 999), (50, 1, 24, 950), (500, 10, 30, 513), (1000, 1, 21, 0)];
    MEASURED
        .iter()
        .try_for_each(|(evil, one_in, inserts, stored)| -> Result<(), Box<dyn Error>> {
            let mut rows = honest(FULL - evil);
            rows.extend((0..*evil).map(|index| row("evil", index % one_in == 0)));
            let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
            send(&rig, &rows)?;
            run(&mut rig, 1);
            let seen = outcome(&rig)?;
            assert_eq!((seen.calls, seen.stored.len()), (*inserts, *stored), "{evil} {one_in}");
            assert!(seen.naked.is_empty());
            Ok(())
        })
}


/// One pass of a scene's senders: honest rows first, then the attackers', whose ids sort before every honest one.
fn arrivals(scene: &Scene, pass: u64) -> Vec<Row> {
    let honest = (0..scene.honest_rows * scene.honest).map(|index| {
        let bad = scene.refused_once && pass == REFUSED_ONCE_AT && index + 1 == scene.honest;
        row(&format!("pc{:03}", index % scene.honest), bad)
    });
    let evils = (0..scene.evil_rows * scene.evils).map(|index| row(&format!("a-evil{:02}", index % scene.evils), true));
    honest.chain(evils).collect()
}


/// New rows go behind the ones handed back, as the bus delivers them; returns the numbers of the honest ones.
fn send_more(rig: &Rig, rows: &[Row], first: u64) -> Result<Vec<u64>, Box<dyn Error>> {
    let mut sent = rig.state.sent.lock().map_err(|_| "poisoned")?;
    let mut queue = rig.state.queue.lock().map_err(|_| "poisoned")?;
    let mut honest_ids = Vec::new();
    for (id, item) in (first..).zip(rows) {
        let mark = if item.bad { "BAD" } else { "ok" };
        let agent = item.agent.as_deref().unwrap_or("nobody");
        let evil = agent.starts_with("a-evil");
        let day = if evil { CLAIMED_DAY } else { DAY };
        let body = format!(
            r#"{{"@timestamp":"{day}T00:00:00Z","ecs":{{"version":"8.11"}},"event":{{"kind":"event"}},"message":"row-{id}-{mark} {}"}}"#,
            from_text(item.agent.as_deref())
        );
        sent.insert(id, (format!("events.{TENANT}"), body, vec![format!("{TENANT}:{agent}:{id}:0")]));
        queue.push_back(id);
        if !evil {
            honest_ids.push(id);
        }
    }
    Ok(honest_ids)
}


fn waits(scene: &Scene) -> Result<Waits, Box<dyn Error>> {
    let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
    let mut born: BTreeMap<u64, u64> = BTreeMap::new();
    let mut seen = Waits { passes: 0, inserts: 0 };
    let mut first = 1;
    for pass in 0..FAIR_PASSES {
        let rows = arrivals(scene, pass);
        born.extend(send_more(&rig, &rows, first)?.into_iter().map(|id| (id, pass)));
        first += rows.len() as u64;
        let before = outcome(&rig)?.calls;
        run(&mut rig, 1);
        let after = outcome(&rig)?;
        seen.inserts = seen.inserts.max(after.calls - before);
        born.retain(|id, _| !after.acked.contains(id));
        let oldest = born.values().min().map_or(0, |at| pass + 1 - at);
        seen.passes = seen.passes.max(oldest);
    }
    Ok(seen)
}


#[test]
fn an_honest_row_waits_a_few_passes_whatever_the_ids() -> Result<(), Box<dyn Error>> {
    const SCENES: [(usize, usize, usize, usize, bool, u64); 6] = [
        (FORTY, TEN, 1, 1, false, 3),
        (FORTY, 1, 1, 1, false, 3),
        (HUNDRED, 1, 1, 1, false, 7),
        (TEN, TEN, SIX, TWENTY_FIVE, true, 1),
        (TEN, TEN, TEN, TEN, true, 3),
        (TEN, TEN, GROUP_INSERTS, PAIR, false, 3),
    ];
    SCENES.iter().try_for_each(
        |(honest, honest_rows, evils, evil_rows, refused_once, bound)| -> Result<(), Box<dyn Error>> {
            let scene = Scene {
                honest: *honest,
                honest_rows: *honest_rows,
                evils: *evils,
                evil_rows: *evil_rows,
                refused_once: *refused_once,
            };
            let seen = waits(&scene)?;
            assert!(seen.passes <= *bound, "{honest} honest, {evils} bad of {evil_rows}: {seen:?}");
            assert!(seen.inserts <= 1 + SPLIT_INSERTS, "{seen:?}");
            Ok(())
        },
    )
}


#[test]
fn the_thirty_senders_with_the_oldest_rows_are_tried_first_whatever_the_order_of_arrival() -> Result<(), Box<dyn Error>> {
    let mut rows: Vec<Row> = (0..FORTY).rev().map(|index| row(&format!("pc{index:02}"), false)).collect();
    rows.extend(all_bad("a-evil", PAIR));
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    rig.state.queue.lock().map_err(|_| "poisoned")?.make_contiguous().reverse();
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    let tried: Vec<u64> = (1..=GROUP_INSERTS as u64).collect();
    assert_eq!(seen.stored, tried);
    assert_eq!(seen.calls, 1 + GROUP_INSERTS);
    assert_eq!(seen.naked.len(), rows.len() - GROUP_INSERTS);
    Ok(())
}


#[test]
fn a_stored_group_counts_among_the_thirty() -> Result<(), Box<dyn Error>> {
    let mut rows = all_bad("evil", PAIR);
    rows.extend((0..FORTY).map(|index| row(&format!("pc{index:02}"), false)));
    let mut rig = rig(&plain(rows.len() as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + GROUP_INSERTS + allowance(PAIR));
    assert_eq!(seen.stored.len(), GROUP_INSERTS - 1);
    assert_eq!(seen.dead.len(), PAIR);
    Ok(())
}


#[test]
fn the_chunks_of_a_batch_share_the_thirty_groups() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..FULL).map(|index| row(&format!("evil{}", index % SIX), true)).collect();
    let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, 1), parts_over_chunk)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    let least = PARTITION_CHUNK / SIX;
    let whole = sizes(&rig)?.iter().skip(1 + TEN).filter(|size| **size >= least).count();
    assert_eq!(whole, GROUP_INSERTS);
    assert_eq!(seen.calls, 1 + SPLIT_INSERTS);
    assert!(seen.acked.len() >= least, "{}", seen.acked.len());
    Ok(())
}


#[test]
fn a_refused_chunk_of_one_sender_is_not_sent_again() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Row> = (0..EVIL_TOTAL).map(|index| row("pc01", index == 0)).collect();
    let mut rig = rig(&yaml(rows.len() as u64, 1, ACK_WAIT_MS, 1), parts_over_chunk)?;
    send(&rig, &rows)?;
    run(&mut rig, 1);
    let seen = outcome(&rig)?;
    let tried = sizes(&rig)?;
    assert_eq!(tried.iter().filter(|size| **size == PARTITION_CHUNK).count(), PAIR, "{tried:?}");
    assert_eq!(seen.dead, [1]);
    assert_eq!(seen.stored.len(), rows.len() - 1);
    Ok(())
}


/// Two tenants cut in one pass, one from the carried messages and one by the age check, share the sixteen lines.
#[test]
fn the_senders_cut_before_and_at_the_age_check_are_one_report() -> Result<(), Box<dyn Error>> {
    let of = |tenant: &str, agent: String, bad: bool| Row {
        tenant: tenant.to_owned(),
        agent: Some(agent),
        bad,
    };
    let bad_rows = CUT_SENDERS / PAIR * PAIR * PAIR;
    let evil = |tenant: &str, index: usize| of(tenant, format!("evil{:02}", index % (CUT_SENDERS / PAIR)), true);
    let mut rows = vec![of("t1", "pc01".to_owned(), false), of("t2", "pc01".to_owned(), false)];
    rows.extend((0..bad_rows).flat_map(|index| [of("t1", "pc01".to_owned(), false), evil("t2", index)]));
    rows.extend((0..bad_rows).map(|index| evil("t1", index)));
    let mut rig = rig(&plain(FULL as u64), parse_when_bad)?;
    send(&rig, &rows)?;
    let (_, before) = run_logged(&mut rig, 1)?;
    assert!(lines_with(&before, LINE_CUT).is_empty(), "{before}");
    let (_, log) = run_logged(&mut rig, 1)?;
    assert_eq!(lines_with(&log, LINE_CUT).len(), MAX_DEAD_LETTER_GROUPS, "{log}");
    let others = lines_with(&log, LINE_OTHERS);
    let expected = format!("other_senders={}", CUT_SENDERS - MAX_DEAD_LETTER_GROUPS);
    assert_eq!(others.len(), 1, "{log}");
    assert!(others.iter().all(|line| line.contains(&expected)), "{others:?}");
    Ok(())
}
