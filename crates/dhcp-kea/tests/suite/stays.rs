use crate::history::{executor, Store};
use crate::history_types::{Failure, Holder, Span};
use crate::types::TestResult;
use alerts::types::Executor;
use core_pg::scope::tenant_scope;
use dhcp_kea::cursor::MIGRATIONS;
use dhcp_kea::header::parse_header;
use dhcp_kea::history::{
    lease_at, lease_doc, store_history, stored_leases, HistoryCounts, HistorySettings, LOCAL_SOURCE, MAX_LOOKUP_ROWS, MAX_MERGED_LEASE_SECONDS,
};
use dhcp_kea::row::{convert_row, Converted};
use serde_json::Value;
use std::collections::BTreeSet;


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const HEADER_V6: &str =
    "address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state";


const NOW: i64 = 1_700_000_000;


const ADDRESS: &str = "10.0.0.5";


const OTHER_ADDRESS: &str = "10.0.0.6";


const MAC_A: &str = "AA-BB-CC-DD-EE-01";


const MAC_B: &str = "AA-BB-CC-DD-EE-02";


const RENEWALS: i64 = 1_440;


const LEASE: i64 = 120;


const HALF: i64 = 60;


const LATER: i64 = 2;


const HOUR: i64 = 3_600;


const TEN_YEARS: i64 = 315_360_000;


const STATE_ASSIGNED: u32 = 0;


const OTHER_STATES: [u32; 3] = [1, 2, 3];


const PAIR: usize = 2;


const TWO: u64 = 2;


const THREE_LEASES: u64 = 3;


const GUEST_SUBNET: i64 = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const FIVE: usize = 5;


const SMALL_CAP: u64 = 3;


/// The generator of the shared histories: `tests/history-live.sh` draws the same numbers in SQL.
const LCG_FACTOR: i64 = 1_103_515_245;


const LCG_STEP: i64 = 12_345;


const LCG_MODULUS: i64 = 2_147_483_648;


const LCG_SHIFT: u32 = 8;


const SEEDS: i64 = 12;


const HISTORY: i64 = 60;


const CALL: usize = 7;


const START_STEP: i64 = 20;


/// Six draws for each lease: start, MAC, subnet, length, place, address.
const DRAWS: usize = 6;


const DRAWN: i64 = 6;


const LENGTHS: i64 = 16;


const RELEASED: i64 = 2;


const ONE_SECOND: i64 = 3;


const LENGTH_STEP: i64 = 10;


const ONE_IN_FOUR: i64 = 4;


const ONE_IN_FIVE: i64 = 5;


const ONE_IN_EIGHT: i64 = 8;


/// A device changes its name every so many seconds.
const NAME_SPAN: i64 = 200;


/// What the SQL function gives for the same twelve histories, sent in the order of their starts then shuffled: rows, extensions, sum of the ends less `NOW`.
const ORDERED_TOTALS: (usize, u64, i64) = (900, 267, 30_961_346_811);


const SHUFFLED_TOTALS: (usize, u64, i64) = (1_025, 178, 30_961_415_137);


#[derive(Clone, Copy)]
struct Spec<'a> {
    address: &'a str,
    mac: &'a str,
    subnet: i64,
    host: &'a str,
    state: u32,
}


const HOLDER: Spec = Spec {
    address: ADDRESS,
    mac: MAC_A,
    subnet: 1,
    host: "pc",
    state: STATE_ASSIGNED,
};


/// One lease of the holder, `start` and `end` in seconds after `NOW`.
fn lease(spec: Spec, start: i64, end: i64) -> Result<Converted, Failure> {
    let Spec {
        address,
        mac,
        subnet,
        host,
        state,
    } = spec;
    let row = format!("{address},{mac},,{},{},{subnet},0,0,{host},{state},", end - start, NOW + end);
    Ok(convert_row(&parse_header(HEADER)?, &row)?)
}


fn settings(max_rows: u64) -> HistorySettings {
    HistorySettings {
        max_rows,
        ..HistorySettings::default()
    }
}


fn taken(counts: &HistoryCounts) -> u64 {
    stored_leases(counts) + counts.duplicate + counts.stale + counts.refused_full + counts.refused + counts.refused_source
}


/// Stores for a tenant and a source, and checks that every lease is in exactly one count.
async fn send(store: &Store, (tenant, source): (&str, &str), max_rows: u64, batch: &[Converted]) -> Result<HistoryCounts, Failure> {
    let exec: Executor = &executor(store);
    let counts = store_history(exec, &tenant_scope(tenant)?, source, &settings(max_rows), NOW, batch).await?;
    assert_eq!(taken(&counts), u64::try_from(batch.len())?, "{counts:?}");
    Ok(counts)
}


async fn keep(store: &Store, batch: &[Converted]) -> Result<HistoryCounts, Failure> {
    send(store, ("home", LOCAL_SOURCE), HistorySettings::default().max_rows, batch).await
}


fn span_of(doc: &Value) -> Option<Span> {
    let number = |name: &str| doc.get(name).and_then(Value::as_i64);
    let mac = doc.get("mac").and_then(Value::as_str).unwrap_or("").to_owned();
    let address = doc.get("address").and_then(Value::as_str)?.to_owned();
    (doc.get("action") == Some(&Value::from("lease-assigned"))).then_some(()).and(Some((
        number("starts")? - NOW,
        number("ends")? - NOW,
        address,
        (mac, number("subnet_id")?),
    )))
}


/// The stored assigned rows, oldest start first.
fn spans(store: &Store) -> Result<Vec<Span>, Failure> {
    let rows = store.rows.lock().map_err(|_poisoned| "poisoned")?;
    let mut found: Vec<Span> = rows.iter().filter_map(|(_tenant, doc)| span_of(doc)).collect();
    found.sort();
    Ok(found)
}


fn times(store: &Store) -> Result<Vec<(i64, i64)>, Failure> {
    Ok(spans(store)?
        .into_iter()
        .map(|(starts, ends, _address, _holder)| (starts, ends))
        .collect())
}


#[tokio::test]
async fn a_day_of_renewals_is_one_row_in_one_batch_or_one_by_one() -> TestResult {
    let renewals: Vec<Converted> = (0..RENEWALS)
        .map(|index| lease(HOLDER, index * HALF, index * HALF + LEASE))
        .collect::<Result<_, _>>()?;
    let whole = Store::default();
    let batch = keep(&whole, &renewals).await?;
    let single = Store::default();
    let mut total = (0, 0);
    for renewal in &renewals {
        let counts = keep(&single, std::slice::from_ref(renewal)).await?;
        total = (total.0 + counts.inserted, total.1 + counts.extended);
    }
    let stay = vec![(0, (RENEWALS - 1) * HALF + LEASE)];
    let expected = (1, u64::try_from(RENEWALS - 1)?);
    assert_eq!((batch.inserted, batch.extended), expected);
    assert_eq!(total, expected);
    assert_eq!((times(&whole)?, times(&single)?), (stay.clone(), stay));
    Ok(())
}


#[tokio::test]
async fn another_holder_in_between_opens_a_row_and_the_return_is_listed_first() -> TestResult {
    let store = Store::default();
    let other = Spec { mac: MAC_B, ..HOLDER };
    let batch = [
        lease(HOLDER, 0, HOUR)?,
        lease(other, LEASE, LEASE + HALF)?,
        lease(HOLDER, LEASE + LEASE, HOUR + LEASE)?,
    ];
    let counts = keep(&store, &batch).await?;
    let exec: Executor = &executor(&store);
    let found = lease_at(exec, &tenant_scope("home")?, ADDRESS, NOW + LEASE + LEASE).await?;
    let first = found.intervals.first().map(|interval| (interval.mac.clone(), interval.starts - NOW));
    assert_eq!((counts.inserted, counts.extended), (THREE_LEASES, 0));
    assert_eq!(first, Some((Some(MAC_A.to_owned()), LEASE + LEASE)));
    Ok(())
}


#[tokio::test]
async fn a_start_at_the_end_of_the_row_extends_it_and_one_second_later_opens_a_row() -> TestResult {
    let touching = Store::default();
    keep(&touching, &[lease(HOLDER, 0, LEASE)?, lease(HOLDER, LEASE, LEASE + LEASE)?]).await?;
    let gap = Store::default();
    keep(&gap, &[lease(HOLDER, 0, LEASE)?, lease(HOLDER, LEASE + 1, LEASE + LEASE)?]).await?;
    assert_eq!(times(&touching)?, vec![(0, LEASE + LEASE)]);
    assert_eq!(times(&gap)?, vec![(0, LEASE), (LEASE + 1, LEASE + LEASE)]);
    Ok(())
}


#[tokio::test]
async fn another_mac_subnet_name_refused_name_address_source_or_tenant_opens_a_row() -> TestResult {
    let changed = [
        Spec { mac: MAC_B, ..HOLDER },
        Spec {
            subnet: GUEST_SUBNET,
            ..HOLDER
        },
        Spec { host: "tablet", ..HOLDER },
        Spec { host: "bad name", ..HOLDER },
        Spec {
            address: OTHER_ADDRESS,
            ..HOLDER
        },
    ];
    for spec in changed {
        let store = Store::default();
        let counts = keep(&store, &[lease(HOLDER, 0, LEASE)?, lease(spec, HALF, HALF + LEASE)?]).await?;
        assert_eq!((counts.inserted, counts.extended, times(&store)?.len()), (TWO, 0, PAIR));
    }
    let store = Store::default();
    keep(&store, &[lease(HOLDER, 0, LEASE)?]).await?;
    let renewal = [lease(HOLDER, HALF, HALF + LEASE)?];
    let max_rows = HistorySettings::default().max_rows;
    let source = send(&store, ("home", "site-1"), max_rows, &renewal).await?;
    let tenant = send(&store, ("work", LOCAL_SOURCE), max_rows, &renewal).await?;
    assert_eq!((source.inserted, tenant.inserted), (1, 1));
    assert_eq!(times(&store)?, vec![(0, LEASE), (HALF, HALF + LEASE), (HALF, HALF + LEASE)]);
    Ok(())
}


#[tokio::test]
async fn a_renewal_without_a_name_extends_and_a_first_name_opens_a_row() -> TestResult {
    let nameless = Spec { host: "", ..HOLDER };
    let refused = Spec { host: "bad name", ..HOLDER };
    let named = Store::default();
    let kept = keep(&named, &[lease(HOLDER, 0, LEASE)?, lease(nameless, HALF, HALF + LEASE)?]).await?;
    let marked = Store::default();
    let kept_mark = keep(&marked, &[lease(refused, 0, LEASE)?, lease(nameless, HALF, HALF + LEASE)?]).await?;
    let late_name = Store::default();
    let opened = keep(&late_name, &[lease(nameless, 0, LEASE)?, lease(HOLDER, HALF, HALF + LEASE)?]).await?;
    let late_mark = Store::default();
    let opened_mark = keep(&late_mark, &[lease(nameless, 0, LEASE)?, lease(refused, HALF, HALF + LEASE)?]).await?;
    let exec: Executor = &executor(&named);
    let found = lease_at(exec, &tenant_scope("home")?, ADDRESS, NOW + LEASE).await?;
    assert_eq!((kept.extended, kept_mark.extended), (1, 1));
    assert_eq!((opened.inserted, opened_mark.inserted), (TWO, TWO));
    assert_eq!(found.intervals.first().and_then(|interval| interval.hostname.as_deref()), Some("pc"));
    Ok(())
}


#[tokio::test]
async fn every_other_action_and_a_lease_without_a_mac_stay_one_row_each() -> TestResult {
    let store = Store::default();
    let mut batch = vec![lease(HOLDER, 0, HOUR)?];
    for state in OTHER_STATES {
        let spec = Spec { state, ..HOLDER };
        batch.extend([lease(spec, LEASE, HOUR)?, lease(spec, LEASE + LEASE, HOUR + LEASE)?]);
    }
    batch.extend([lease(HOLDER, HALF, HALF)?, lease(HOLDER, LEASE, LEASE)?]);
    let counts = keep(&store, &batch).await?;
    let columns = parse_header(HEADER_V6)?;
    let without_mac = [0, HALF].map(|start| format!("fd00::5,00:01,{LEASE},{},1,60,0,1,128,0,0,,,0", NOW + start + LEASE));
    let bare: Vec<Converted> = without_mac.iter().map(|row| convert_row(&columns, row)).collect::<Result<_, _>>()?;
    let v6 = keep(&store, &bare).await?;
    let after = keep(&store, &[lease(HOLDER, HOUR, HOUR + LEASE)?]).await?;
    assert_eq!((counts.inserted, counts.extended), (u64::try_from(batch.len())?, 0));
    assert_eq!((v6.inserted, v6.extended), (TWO, 0));
    assert_eq!((after.inserted, after.extended), (0, 1));
    Ok(())
}


#[tokio::test]
async fn a_contained_lease_changes_nothing() -> TestResult {
    let store = Store::default();
    keep(&store, &[lease(HOLDER, 0, HOUR)?]).await?;
    let inside = keep(&store, &[lease(HOLDER, HALF, LEASE)?, lease(HOLDER, LEASE, HOUR)?]).await?;
    assert_eq!((inside.duplicate, stored_leases(&inside)), (TWO, 0));
    assert_eq!(times(&store)?, vec![(0, HOUR)]);
    Ok(())
}


#[tokio::test]
async fn a_long_lease_is_never_extended_absorbs_nothing_and_never_extends() -> TestResult {
    let week = MAX_MERGED_LEASE_SECONDS;
    let at_limit = Store::default();
    let merged = keep(&at_limit, &[lease(HOLDER, 0, week)?, lease(HOLDER, HALF, HALF + week)?]).await?;
    let above = Store::default();
    let apart = keep(&above, &[lease(HOLDER, 0, week + 1)?, lease(HOLDER, HALF, HALF + week + 1)?]).await?;
    let forged_first = Store::default();
    let real = [
        lease(HOLDER, 0, TEN_YEARS)?,
        lease(HOLDER, HALF, HALF + LEASE)?,
        lease(HOLDER, LEASE, LEASE + LEASE)?,
    ];
    let grows = keep(&forged_first, &real).await?;
    let forged_between = Store::default();
    let around = [
        lease(HOLDER, 0, LEASE)?,
        lease(HOLDER, HALF, HALF + TEN_YEARS)?,
        lease(HOLDER, LEASE, LEASE + LEASE)?,
        lease(HOLDER, LEASE + HALF, HOUR)?,
    ];
    let own_rows = keep(&forged_between, &around).await?;
    assert_eq!((merged.inserted, merged.extended), (1, 1));
    assert_eq!((apart.inserted, apart.extended), (TWO, 0));
    assert_eq!((grows.inserted, grows.extended, grows.duplicate), (TWO, 1, 0));
    assert_eq!(times(&forged_first)?, vec![(0, TEN_YEARS), (HALF, LEASE + LEASE)]);
    assert_eq!((own_rows.inserted, own_rows.extended, own_rows.duplicate), (THREE_LEASES, 1, 0));
    assert_eq!(times(&forged_between)?, vec![(0, LEASE), (HALF, TEN_YEARS), (LEASE, HOUR)]);
    Ok(())
}


#[tokio::test]
async fn an_extended_row_outlives_an_older_one_at_the_cap() -> TestResult {
    let store = Store::default();
    let host = |address| Spec { address, ..HOLDER };
    let home = ("home", LOCAL_SOURCE);
    send(&store, home, SMALL_CAP, &[lease(HOLDER, 0, LEASE)?]).await?;
    send(&store, home, SMALL_CAP, &[lease(host(OTHER_ADDRESS), 1, LEASE + 1)?]).await?;
    send(&store, home, SMALL_CAP, &[lease(host("10.0.0.7"), LATER, LEASE + LATER)?]).await?;
    let counts = send(
        &store,
        home,
        SMALL_CAP,
        &[lease(HOLDER, HALF, HOUR)?, lease(host("10.0.0.8"), HALF, HOUR)?],
    )
    .await?;
    assert_eq!((counts.inserted, counts.extended, counts.evicted, counts.refused_full), (1, 1, 1, 0));
    assert_eq!(times(&store)?, vec![(0, HOUR), (LATER, LEASE + LATER), (HALF, HOUR)]);
    Ok(())
}


#[tokio::test]
async fn leases_whose_row_leaves_in_the_same_call_are_refused_never_stored() -> TestResult {
    let store = Store::default();
    let home = ("home", LOCAL_SOURCE);
    let recent = ["10.0.1.1", "10.0.1.2", "10.0.1.3"].map(|address| lease(Spec { address, ..HOLDER }, HOUR, HOUR + HOUR));
    let full = recent.into_iter().collect::<Result<Vec<Converted>, Failure>>()?;
    send(&store, home, SMALL_CAP, &full).await?;
    let old = [
        lease(HOLDER, 0, LEASE)?,
        lease(HOLDER, HALF, HALF + LEASE)?,
        lease(HOLDER, LEASE, LEASE + LEASE)?,
    ];
    let counts = send(&store, home, SMALL_CAP, &old).await?;
    let tenant_full = HistorySettings {
        max_rows: 1,
        max_tenant_rows: 1,
        max_sources: 1,
        ..HistorySettings::default()
    };
    let exec: Executor = &executor(&store);
    let refused_source = store_history(exec, &tenant_scope("home")?, "site-1", &tenant_full, NOW, &old).await?;
    assert_eq!((stored_leases(&counts), counts.refused_full, counts.evicted), (0, THREE_LEASES, 0));
    assert_eq!((refused_source.refused_source, stored_leases(&refused_source)), (THREE_LEASES, 0));
    assert_eq!(times(&store)?, vec![(HOUR, HOUR + HOUR); THREE]);
    Ok(())
}


/// The numbers of one history: six draws for each lease.
fn draws(seed: i64) -> Vec<i64> {
    let mut last = seed;
    let mut found = Vec::new();
    for _index in 0..HISTORY * DRAWN {
        last = (last * LCG_FACTOR + LCG_STEP) % LCG_MODULUS;
        found.push(last >> LCG_SHIFT);
    }
    found
}


/// The history of a seed in the order of its starts, each lease with its place in the shuffled order. With `ties` two leases share each start.
fn history(seed: i64, ties: bool) -> Result<Vec<(i64, Converted)>, Failure> {
    let numbers = draws(seed);
    numbers
        .chunks(DRAWS)
        .zip(0..)
        .map(|(chunk, index): (&[i64], i64)| {
            let &[offset, who, subnet, length, place, address] = <&[i64; DRAWS]>::try_from(chunk)?;
            let start = if ties {
                index / LATER * START_STEP
            } else {
                index * START_STEP + offset % START_STEP
            };
            let life = match length % LENGTHS {
                0 => TEN_YEARS,
                1 => MAX_MERGED_LEASE_SECONDS + 1,
                RELEASED => 0,
                ONE_SECOND => 1,
                other => LENGTH_STEP * other,
            };
            let spec = Spec {
                address: if address % ONE_IN_FOUR == 0 { OTHER_ADDRESS } else { ADDRESS },
                mac: if who % ONE_IN_FIVE == 0 { MAC_B } else { MAC_A },
                subnet: if subnet % ONE_IN_EIGHT == 0 { GUEST_SUBNET } else { 1 },
                host: match start / NAME_SPAN % ONE_IN_FOUR {
                    0 => "",
                    1 => "bad name",
                    _ => "pc",
                },
                state: STATE_ASSIGNED,
            };
            Ok((place, lease(spec, start, start + life)?))
        })
        .collect()
}


/// One row for each lease, as before: what the stays are compared with.
fn reference(leases: &[Converted]) -> Vec<Span> {
    leases
        .iter()
        .filter_map(lease_doc)
        .filter_map(|doc| span_of(&doc))
        .map(|(starts, ends, address, holder)| (starts, ends.min(TEN_YEARS), address, holder))
        .collect()
}


fn covering<'a>(rows: &'a [Span], address: &'a str, at: i64) -> impl Iterator<Item = &'a Span> + 'a {
    rows.iter()
        .filter(move |(starts, ends, found, _holder)| found == address && *starts <= at && *ends > at)
}


fn holders(rows: &[Span], address: &str, at: i64) -> BTreeSet<Holder> {
    covering(rows, address, at)
        .map(|(_starts, _ends, _address, holder)| holder.clone())
        .collect()
}


fn newest(rows: &[Span], address: &str, at: i64) -> BTreeSet<Holder> {
    let last = covering(rows, address, at).map(|(starts, ..)| *starts).max();
    covering(rows, address, at)
        .filter(|(starts, ..)| Some(*starts) == last)
        .map(|(_starts, _ends, _address, holder)| holder.clone())
        .collect()
}


/// The table names the holders that one row for each lease names, at every second where a lease starts or ends.
fn check_holders(store: &Store, leases: &[Converted], in_order: bool) -> TestResult {
    let rows = spans(store)?;
    let expected = reference(leases);
    let moments: BTreeSet<i64> = expected.iter().flat_map(|(starts, ends, ..)| [*starts, *ends]).collect();
    for at in moments {
        for address in [ADDRESS, OTHER_ADDRESS] {
            assert_eq!(holders(&rows, address, at), holders(&expected, address, at), "at {at} {address}");
            if in_order {
                assert!(newest(&rows, address, at).is_subset(&newest(&expected, address, at)), "first at {at}");
            }
        }
    }
    Ok(())
}


async fn send_in_calls(store: &Store, leases: &[Converted]) -> Result<u64, Failure> {
    let mut extended = 0;
    for call in leases.chunks(CALL) {
        extended += keep(store, call).await?.extended;
    }
    Ok(extended)
}


fn shuffled(drawn: &[(i64, Converted)]) -> Vec<Converted> {
    let mut mixed = drawn.to_vec();
    mixed.sort_by_key(|(place, _lease)| *place);
    mixed.into_iter().map(|(_place, found)| found).collect()
}


fn totals(store: &Store, extended: u64, sum: (usize, u64, i64)) -> Result<(usize, u64, i64), Failure> {
    let rows = spans(store)?;
    let ends: i64 = rows.iter().map(|(_starts, ends, ..)| ends).sum();
    Ok((sum.0 + rows.len(), sum.1 + extended, sum.2 + ends))
}


#[tokio::test]
async fn random_histories_name_the_holders_of_one_row_per_lease() -> TestResult {
    let mut ordered_totals = (0, 0, 0);
    let mut shuffled_totals = (0, 0, 0);
    for seed in 1..=SEEDS {
        for ties in [false, true] {
            let drawn = history(seed, ties)?;
            let ordered: Vec<Converted> = drawn.iter().map(|(_place, found)| found.clone()).collect();
            let mixed = shuffled(&drawn);
            let store = Store::default();
            let extended = send_in_calls(&store, &ordered).await?;
            check_holders(&store, &ordered, !ties)?;
            ordered_totals = totals(&store, extended, ordered_totals)?;
            let late = Store::default();
            let late_extended = send_in_calls(&late, &mixed).await?;
            check_holders(&late, &ordered, false)?;
            shuffled_totals = totals(&late, late_extended, shuffled_totals)?;
        }
    }
    assert_eq!((ordered_totals, shuffled_totals), (ORDERED_TOTALS, SHUFFLED_TOTALS));
    Ok(())
}


#[tokio::test]
async fn a_history_replayed_whole_then_shuffled_adds_and_extends_nothing() -> TestResult {
    for seed in 1..=SEEDS {
        let drawn = history(seed, false)?;
        let ordered: Vec<Converted> = drawn.iter().map(|(_place, found)| found.clone()).collect();
        let mixed = shuffled(&drawn);
        let store = Store::default();
        send_in_calls(&store, &ordered).await?;
        let before = spans(&store)?;
        for replay in [&ordered, &mixed, &mixed] {
            let counts = keep(&store, replay).await?;
            let extended = send_in_calls(&store, replay).await?;
            assert_eq!((stored_leases(&counts), extended), (0, 0), "seed {seed}");
        }
        assert_eq!(spans(&store)?, before);
    }
    Ok(())
}


#[tokio::test]
async fn a_long_stay_behind_a_hundred_later_rows_of_others_is_truncated_never_silent() -> TestResult {
    let store = Store::default();
    keep(&store, &[lease(HOLDER, 0, HOUR)?, lease(HOLDER, HOUR, HOUR + HOUR)?]).await?;
    let other = Spec { mac: MAC_B, ..HOLDER };
    let flood: Vec<Converted> = (1..=i64::try_from(MAX_LOOKUP_ROWS)? + 1)
        .map(|index| lease(other, index * LATER, index * LATER + 1))
        .collect::<Result<_, _>>()?;
    keep(&store, &flood).await?;
    let exec: Executor = &executor(&store);
    let found = lease_at(exec, &tenant_scope("home")?, ADDRESS, NOW + HOUR).await?;
    assert_eq!((found.intervals.len(), found.truncated), (0, true));
    Ok(())
}


#[test]
fn the_ninth_migration_pins_the_merge_bound_and_the_twelfth_count() -> TestResult {
    let ninth = MIGRATIONS.last().ok_or("ninth migration")?;
    let bound = MAX_MERGED_LEASE_SECONDS;
    assert_eq!(ninth.version, "009_dhcp_history_extend");
    assert!(ninth.sql.contains(&format!("max_merged_seconds constant bigint := {bound};")));
    assert!(ninth.sql.contains(&format!("WHERE ends - starts > interval '{bound} seconds'")));
    assert!(ninth.sql.contains("ALTER COLUMN mergeable DROP DEFAULT;"));
    assert!(!ninth.sql.contains("ANY(ARRAY(") && !ninth.sql.contains("ctid"));
    assert!(ninth.sql.contains("SET search_path = pg_catalog, public, pg_temp"));
    let expiry = |sql: &str| -> Option<String> {
        let from = sql.find("    FOR known_source IN")?;
        let text = sql.get(from..)?;
        text.get(..text.find("    n_inserted := 0;")?).map(str::to_owned)
    };
    let eighth = MIGRATIONS.get(FOUR + THREE).ok_or("eighth migration")?;
    assert!(expiry(eighth.sql).is_some_and(|text| !text.is_empty()));
    assert_eq!(expiry(ninth.sql), expiry(eighth.sql));
    assert_eq!(MIGRATIONS.len(), FIVE + FOUR);
    Ok(())
}
