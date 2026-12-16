use crate::types::{Octets, TestResult};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use sys_windows::relay_table::*;
use sys_windows::types::{RelayRows, TableCap, TableError};


const RELAY_PORT: u16 = 21_117;


const ENDPOINT_PID: u32 = 4_104;


const OTHER_PID: u32 = 4_108;


const CLIENT_PORT: u16 = 50_321;


const LOOPBACK: Octets = [127, 0, 0, 1];


const RELAY: Octets = [203, 0, 113, 9];


const SMALL_CAP: usize = 1_024;


const NEEDED: usize = 600;


const MANY_ROWS: u32 = 1_000_000;


const FIXTURE_WORDS: usize = 3;


const FLOOD_ROWS: usize = 5_000;


const FLOOD_PID: u32 = 8_000;


const RELAY_V6_OCTETS: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];


const FOUR_ROWS: usize = 4;


const TWO_ROWS: usize = 2;


const TWO_ROWS_HEADER: u32 = 2;


const HEADER: usize = 4;


const PORT_ABCD: u16 = 0x1234;


const V4_ROW_BYTES: usize = 24;


const V6_ROW_BYTES: usize = 56;


const SIXTEEN_MEBIBYTES: usize = 16_777_216;


const ODD_BYTES: usize = 3;


const ROUNDS: usize = 3;


const GROWTH: usize = 2;


const FAKE_CODE: u32 = 5;


const PORT_SPAN: usize = 60_000;


fn dword_port(port: u16) -> Octets {
    let [high, low] = port.to_be_bytes();
    [high, low, 0, 0]
}


fn v4_row(state: u32, local_port: u16, remote: Octets, remote_port: u16, pid: u32) -> Vec<u8> {
    [
        state.to_le_bytes().to_vec(),
        LOOPBACK.to_vec(),
        dword_port(local_port).to_vec(),
        remote.to_vec(),
        dword_port(remote_port).to_vec(),
        pid.to_le_bytes().to_vec(),
    ]
    .concat()
}


fn v6_row(state: u32, local_port: u16, remote: Ipv6Addr, remote_port: u16, pid: u32) -> Vec<u8> {
    [
        Ipv6Addr::LOCALHOST.octets().to_vec(),
        0u32.to_le_bytes().to_vec(),
        dword_port(local_port).to_vec(),
        remote.octets().to_vec(),
        0u32.to_le_bytes().to_vec(),
        dword_port(remote_port).to_vec(),
        state.to_le_bytes().to_vec(),
        pid.to_le_bytes().to_vec(),
    ]
    .concat()
}


fn table(rows: &[Vec<u8>]) -> Vec<u8> {
    let count = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    [count.to_le_bytes().to_vec(), rows.concat()].concat()
}


fn relay_v6() -> Ipv6Addr {
    Ipv6Addr::from(RELAY_V6_OCTETS)
}


#[test]
fn a_row_of_another_pid_or_another_port_is_ignored_and_the_scan_counts_every_row() -> TestResult {
    let bytes = table(&[
        v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, ENDPOINT_PID),
        v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, OTHER_PID),
        v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT + 1, ENDPOINT_PID),
        v4_row(CLOSE_WAIT, CLIENT_PORT + 1, RELAY, RELAY_PORT, ENDPOINT_PID),
    ]);
    let rows = parse_table(&LAYOUT_V4, &bytes, &[ENDPOINT_PID], RELAY_PORT)?;
    assert_eq!(rows.scanned, FOUR_ROWS);
    assert_eq!(rows.rows.len(), TWO_ROWS);
    let first = rows.rows.first().ok_or("first row")?;
    assert_eq!(first.pid, ENDPOINT_PID);
    assert_eq!(first.state, ESTABLISHED);
    assert_eq!(first.local, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT));
    assert_eq!(first.remote, SocketAddr::new(IpAddr::V4(Ipv4Addr::from(RELAY)), RELAY_PORT));
    let second = rows.rows.get(1).ok_or("second row")?;
    assert_eq!(second.state, CLOSE_WAIT);
    Ok(())
}


#[test]
fn an_empty_pid_list_keeps_nothing() -> TestResult {
    let bytes = table(&[v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, ENDPOINT_PID)]);
    let rows = parse_table(&LAYOUT_V4, &bytes, &[], RELAY_PORT)?;
    assert!(rows.rows.is_empty());
    assert_eq!(rows.scanned, 1);
    Ok(())
}


#[test]
fn an_ipv6_row_is_read_with_its_state_address_and_ports() -> TestResult {
    let bytes = table(&[
        v6_row(ESTABLISHED, CLIENT_PORT, relay_v6(), RELAY_PORT, ENDPOINT_PID),
        v6_row(ESTABLISHED, CLIENT_PORT, relay_v6(), RELAY_PORT, OTHER_PID),
    ]);
    let rows = parse_table(&LAYOUT_V6, &bytes, &[ENDPOINT_PID], RELAY_PORT)?;
    assert_eq!(rows.scanned, TWO_ROWS);
    let row = rows.rows.first().ok_or("row")?;
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(row.pid, ENDPOINT_PID);
    assert_eq!(row.state, ESTABLISHED);
    assert_eq!(row.local, SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), CLIENT_PORT));
    assert_eq!(row.remote, SocketAddr::new(IpAddr::V6(relay_v6()), RELAY_PORT));
    Ok(())
}


#[test]
fn the_port_is_read_in_network_order() -> TestResult {
    let bytes = table(&[v4_row(ESTABLISHED, 1, RELAY, PORT_ABCD, ENDPOINT_PID)]);
    let rows = parse_table(&LAYOUT_V4, &bytes, &[ENDPOINT_PID], PORT_ABCD)?;
    assert_eq!(rows.rows.len(), 1);
    let swapped = parse_table(&LAYOUT_V4, &bytes, &[ENDPOINT_PID], PORT_ABCD.swap_bytes())?;
    assert!(swapped.rows.is_empty());
    Ok(())
}


#[test]
fn a_header_or_an_entry_count_the_bytes_cannot_hold_is_malformed() -> TestResult {
    assert!(matches!(parse_table(&LAYOUT_V4, &[], &[1], 1), Err(TableError::Malformed { .. })));
    assert!(matches!(parse_table(&LAYOUT_V4, &[1, 0, 0], &[1], 1), Err(TableError::Malformed { .. })));
    let mut claims_more = table(&[v4_row(ESTABLISHED, 1, RELAY, 1, 1)]);
    claims_more.splice(0..HEADER, TWO_ROWS_HEADER.to_le_bytes());
    assert!(matches!(
        parse_table(&LAYOUT_V4, &claims_more, &[1], 1),
        Err(TableError::Malformed { .. })
    ));
    let huge = MANY_ROWS.to_le_bytes();
    assert!(matches!(parse_table(&LAYOUT_V6, &huge, &[1], 1), Err(TableError::Malformed { .. })));
    assert!(matches!(
        parse_table(&LAYOUT_V4, &u32::MAX.to_le_bytes(), &[1], 1),
        Err(TableError::Malformed { .. })
    ));
    Ok(())
}


#[test]
fn a_count_below_the_bytes_ignores_the_trailing_bytes() -> TestResult {
    let mut bytes = table(&[v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, ENDPOINT_PID)]);
    bytes.extend(v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, ENDPOINT_PID));
    let rows = parse_table(&LAYOUT_V4, &bytes, &[ENDPOINT_PID], RELAY_PORT)?;
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(rows.scanned, 1);
    Ok(())
}


fn broken_layouts(layout: &RowLayout) -> Vec<RowLayout> {
    let outside = layout.row_bytes;
    vec![
        RowLayout { pid: outside, ..*layout },
        RowLayout { state: outside, ..*layout },
        RowLayout {
            local_address: outside,
            ..*layout
        },
        RowLayout {
            local_port: outside,
            ..*layout
        },
        RowLayout {
            remote_address: outside,
            ..*layout
        },
        RowLayout {
            remote_port: outside,
            ..*layout
        },
    ]
}


#[test]
fn a_field_outside_the_row_is_malformed_for_each_field_in_both_families() -> TestResult {
    let v4 = v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, ENDPOINT_PID);
    let v6 = v6_row(ESTABLISHED, CLIENT_PORT, relay_v6(), RELAY_PORT, ENDPOINT_PID);
    [(LAYOUT_V4, v4), (LAYOUT_V6, v6)].iter().try_for_each(|(layout, row)| -> TestResult {
        assert!(parse_row(layout, row).is_ok());
        broken_layouts(layout).iter().for_each(|broken| {
            assert!(matches!(parse_row(broken, row), Err(TableError::Malformed { .. })));
            let bytes = table(std::slice::from_ref(row));
            assert!(matches!(
                parse_table(broken, &bytes, &[ENDPOINT_PID], RELAY_PORT),
                Err(TableError::Malformed { .. })
            ));
        });
        assert!(matches!(
            parse_row(layout, row.get(..layout.row_bytes - 1).ok_or("short")?),
            Err(TableError::Malformed { .. })
        ));
        Ok(())
    })
}


#[test]
fn the_layouts_are_the_windows_row_sizes() -> TestResult {
    assert_eq!(LAYOUT_V4.row_bytes, V4_ROW_BYTES);
    assert_eq!(LAYOUT_V6.row_bytes, V6_ROW_BYTES);
    Ok(())
}


#[test]
fn another_users_flood_is_scanned_but_never_returned() -> TestResult {
    let mut rows: Vec<Vec<u8>> = (0..FLOOD_ROWS)
        .map(|index| {
            v4_row(
                ESTABLISHED,
                u16::try_from(index % PORT_SPAN).unwrap_or(1),
                LOOPBACK,
                RELAY_PORT,
                FLOOD_PID,
            )
        })
        .collect();
    rows.push(v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, ENDPOINT_PID));
    let parsed = parse_table(&LAYOUT_V4, &table(&rows), &[ENDPOINT_PID], RELAY_PORT)?;
    assert_eq!(parsed.scanned, FLOOD_ROWS + 1);
    assert_eq!(parsed.rows.len(), 1);
    Ok(())
}


#[test]
fn the_two_tables_merge_with_their_scan_counts() -> TestResult {
    let first = parse_table(
        &LAYOUT_V4,
        &table(&[v4_row(ESTABLISHED, CLIENT_PORT, RELAY, RELAY_PORT, ENDPOINT_PID)]),
        &[ENDPOINT_PID],
        RELAY_PORT,
    )?;
    let second = parse_table(
        &LAYOUT_V6,
        &table(&[v6_row(CLOSE_WAIT, CLIENT_PORT, relay_v6(), RELAY_PORT, ENDPOINT_PID)]),
        &[ENDPOINT_PID],
        RELAY_PORT,
    )?;
    let merged = merge_rows(first, second);
    assert_eq!(merged.rows.len(), TWO_ROWS);
    assert_eq!(merged.scanned, TWO_ROWS);
    assert_eq!(merge_rows(RelayRows::default(), RelayRows::default()), RelayRows::default());
    Ok(())
}


#[test]
fn the_default_cap_is_sixteen_mebibytes() -> TestResult {
    assert_eq!(TableCap::default().max_bytes, SIXTEEN_MEBIBYTES);
    Ok(())
}


#[test]
fn a_size_at_the_cap_is_allocated_and_one_word_more_is_too_large() -> TestResult {
    let cap = TableCap { max_bytes: SMALL_CAP };
    assert_eq!(buffer_words(SMALL_CAP, &cap)?, SMALL_CAP / WORD_BYTES);
    assert!(matches!(
        buffer_words(SMALL_CAP + 1, &cap),
        Err(TableError::TooLarge { bytes, max }) if bytes == SMALL_CAP + 1 && max == SMALL_CAP
    ));
    assert!(matches!(buffer_words(usize::MAX, &cap), Err(TableError::TooLarge { .. })));
    Ok(())
}


#[test]
fn the_slack_is_added_below_the_cap_and_never_past_it() -> TestResult {
    let roomy = TableCap {
        max_bytes: DEFAULT_TABLE_CAP_BYTES,
    };
    assert_eq!(buffer_words(NEEDED, &roomy)?, NEEDED.div_ceil(WORD_BYTES) + SLACK_BYTES / WORD_BYTES);
    assert_eq!(buffer_words(0, &roomy)?, SLACK_BYTES / WORD_BYTES);
    let tight = TableCap { max_bytes: NEEDED };
    assert_eq!(buffer_words(NEEDED, &tight)?, NEEDED / WORD_BYTES);
    let odd = TableCap {
        max_bytes: NEEDED + ODD_BYTES,
    };
    assert_eq!(buffer_words(NEEDED, &odd)?, (NEEDED + ODD_BYTES) / WORD_BYTES);
    Ok(())
}


#[test]
fn a_cap_above_the_api_limit_is_clamped_to_it() -> TestResult {
    let unbounded = TableCap { max_bytes: usize::MAX };
    assert!(matches!(buffer_words(API_LIMIT_BYTES + 1, &unbounded), Err(TableError::TooLarge { .. })));
    assert_eq!(buffer_words(API_LIMIT_BYTES, &unbounded)?, API_LIMIT_BYTES / WORD_BYTES);
    Ok(())
}


fn fill(words: &mut [u64], value: u64) {
    words.iter_mut().for_each(|word| *word = value);
}


#[test]
fn a_read_that_grows_between_the_calls_is_retried_and_returns_the_last_buffer() -> TestResult {
    let mut calls = 0usize;
    let mut sizes: Vec<usize> = Vec::new();
    let cap = TableCap::default();
    let bytes = read_table(&cap, &mut |words| {
        calls += 1;
        sizes.push(words.len());
        if calls < ROUNDS {
            Ok(Some(NEEDED * calls))
        } else {
            fill(words, u64::MAX);
            Ok(None)
        }
    })?;
    assert_eq!(calls, ROUNDS);
    assert_eq!(sizes.first(), Some(&0));
    assert_eq!(sizes.get(1), Some(&buffer_words(NEEDED, &cap)?));
    assert_eq!(bytes.len(), buffer_words(NEEDED * GROWTH, &cap)? * WORD_BYTES);
    assert!(bytes.iter().all(|byte| *byte == u8::MAX));
    Ok(())
}


#[test]
fn a_table_that_keeps_changing_stops_after_the_attempt_cap_and_is_named_changing() -> TestResult {
    let mut calls = 0usize;
    let result = read_table(&TableCap::default(), &mut |_words| {
        calls += 1;
        if calls > MAX_TABLE_ATTEMPTS {
            Err(TableError::Malformed {
                what: "fake called past the attempt cap",
            })
        } else {
            Ok(Some(NEEDED))
        }
    });
    assert!(matches!(result, Err(TableError::Changing)));
    assert_eq!(calls, MAX_TABLE_ATTEMPTS);
    Ok(())
}


#[test]
fn a_table_over_the_cap_is_refused_at_the_first_answer_and_no_buffer_is_made() -> TestResult {
    let mut calls = 0usize;
    let result = read_table(&TableCap { max_bytes: SMALL_CAP }, &mut |words| {
        calls += 1;
        assert!(words.is_empty());
        Ok(Some(SMALL_CAP + 1))
    });
    assert!(matches!(result, Err(TableError::TooLarge { .. })));
    assert_eq!(calls, 1);
    Ok(())
}


#[test]
fn a_failing_call_ends_the_read_with_its_error() -> TestResult {
    let result = read_table(&TableCap::default(), &mut |_words| {
        Err(TableError::Windows {
            operation: "fake",
            code: FAKE_CODE,
        })
    });
    assert!(matches!(result, Err(TableError::Windows { code: FAKE_CODE, .. })));
    Ok(())
}


#[test]
fn a_fixture_buffer_round_trips_through_the_word_copy() -> TestResult {
    let bytes = read_table(&TableCap::default(), &mut |words| {
        if words.is_empty() {
            Ok(Some(FIXTURE_WORDS * WORD_BYTES))
        } else {
            words
                .iter_mut()
                .enumerate()
                .for_each(|(index, word)| *word = u64::try_from(index).unwrap_or(0));
            Ok(None)
        }
    })?;
    assert_eq!(bytes.get(WORD_BYTES), Some(&1));
    Ok(())
}
