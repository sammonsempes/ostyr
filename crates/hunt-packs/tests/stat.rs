mod common;
#[path = "common/sample.rs"]
mod sample;
#[path = "common/stub.rs"]
mod stub;


use alerts::entity::MAX_ENTITY_SOURCE_CHARS;
use common::types::TestResult;
use hunt_packs::model::EntityKind;
use hunt_packs::run::{Entities, HuntOutcome, PackRefusal, RunError, WideText};
use hunt_packs::stat_model::{
    bound_id, finding_of, invalid_field, kind_name, merge_stat_packs, parameter_ok, reserved_id, stat_pack, stat_pack_id, validate_stat_hunts,
    StatHunt, Statistic, BOUND_SUFFIX, MAX_ENTITIES_CEILING, MAX_STAT_HUNTS, MAX_STAT_ID_CHARS, MAX_STAT_ROWS, PPM_CEILING,
};
use hunt_packs::stat_run::{
    count_matches, execute_stat_timed, outcome_of, parse_line, parse_rows, read_rows, rows_statement, run_stat, timestamps_by_entity, unescape_tsv,
    MAX_FIELD_CHARS, MAX_LINE_BYTES,
};
use hunt_packs::types::StatRow;
use metric_alerts::fetch::{agent_for, escape_param};
use sample::{pack, param, settings, NOW, PASSWORD};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::TcpListener;
use std::time::Duration;
use stub::{accept_guarded, reply, serve, CLEAN_NAMES};


const MAX_ROWS: u32 = 10;


const LONG: Duration = Duration::from_secs(60);


const OK: &str = "200 OK";


const REGULAR_EVENTS: i64 = 12;


const STEP: i64 = 60;


const HALF_WIDTH: usize = 2;


const OVER_FIELD: usize = 300;


const HEAD: i64 = 1_000;


const JITTER: [i64; 9] = [0, 7, 15, 160, 161, 400, 405, 900, 1_300];


const BEACON_ROWS: u32 = 30;


const HOSTILE_BODIES: usize = 6;


const SLACK_BYTES: u64 = 8_192;


const FOUR_MATCHES: u64 = 4;


const CUT_ROWS: u32 = 3;


fn rarity() -> StatHunt {
    StatHunt {
        id: "rare-process".to_owned(),
        statistic: Statistic::Rarity { max_entities: 1 },
        entity_kind: EntityKind::Host,
        query: sample::QUERY.to_owned(),
        schedule_seconds: sample::WINDOW,
        window_seconds: sample::WINDOW,
        cost: pack().cost,
        max_rows: MAX_ROWS,
        max_matches: 0,
    }
}


fn beacon() -> StatHunt {
    StatHunt {
        id: "beacon".to_owned(),
        statistic: Statistic::Beaconing {
            min_regularity_ppm: PPM_CEILING - 1,
        },
        ..rarity()
    }
}


fn wide_of(names: &[&str]) -> BTreeMap<String, WideText> {
    names
        .iter()
        .map(|name| ((*name).to_owned(), WideText::Text((*name).to_owned())))
        .collect()
}


fn rows(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(entity, key)| ((*entity).to_owned(), (*key).to_owned())).collect()
}


fn regular(entity: &str, events: i64, step: i64) -> Vec<(String, String)> {
    (0..events).map(|index| (entity.to_owned(), (HEAD + index * step).to_string())).collect()
}


struct Endless {
    served: u64,
}


impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        buffer.fill(b'a');
        self.served += buffer.len() as u64;
        Ok(buffer.len())
    }
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken"))
    }
}


fn run_against(hunt: &StatHunt, body: Vec<u8>) -> Result<(Result<HuntOutcome, RunError>, String), Box<dyn std::error::Error>> {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let port = bound.local_addr()?.port();
    let server = reply(bound, OK, "", body);
    let config = settings(port);
    let agent = agent_for(&config)?;
    let outcome = run_stat(&agent, &config, PASSWORD, hunt, "acme", NOW, LONG);
    let seen = server.join().map_err(|_| "server thread")??;
    Ok((outcome, seen))
}


#[test]
fn rarity_counts_keys_seen_on_few_entities_and_stores_a_finding_over_the_baseline() -> TestResult {
    let body = b"h1\tbash\nh2\tbash\nh1\twinword\nh3\twinword\nh2\tmimikatz\n".to_vec();
    let (outcome, seen) = run_against(&rarity(), body)?;
    assert_eq!(
        outcome?,
        HuntOutcome {
            matches: 1,
            finding: true,
            bound: None,
            entities: Some(Entities {
                kind: EntityKind::Host,
                names: vec!["h2".to_owned()],
                wide: wide_of(&["h2"]),
            })
        }
    );
    assert!(seen.contains("SELECT * FROM ("), "{seen}");
    assert!(
        seen.contains(") LIMIT 11 SETTINGS max_execution_time = 10, max_rows_to_read = 1000, max_bytes_to_read = 1000000, max_result_rows = 11,"),
        "{seen}"
    );
    assert_eq!(param(&seen, "param_tenant")?, "acme");
    let quiet = StatHunt { max_matches: 1, ..rarity() };
    let (none, _) = run_against(&quiet, b"h1\tbash\nh2\tbash\nh2\trare\n".to_vec())?;
    assert_eq!(
        none?,
        HuntOutcome {
            matches: 1,
            finding: false,
            bound: None,
            entities: Some(Entities {
                kind: EntityKind::Host,
                names: vec!["h2".to_owned()],
                wide: wide_of(&["h2"]),
            })
        }
    );
    Ok(())
}


#[test]
fn beaconing_counts_the_entities_with_a_regular_rhythm_only() -> TestResult {
    let mut lines = regular("steady", REGULAR_EVENTS, STEP);
    lines.extend(JITTER.iter().map(|offset| ("jitter".to_owned(), (HEAD + offset).to_string())));
    let body: String = lines.iter().map(|(entity, seconds)| format!("{entity}\t{seconds}\n")).collect();
    let hunt = StatHunt {
        max_rows: BEACON_ROWS,
        ..beacon()
    };
    let (outcome, _) = run_against(&hunt, body.into_bytes())?;
    assert_eq!(
        outcome?,
        HuntOutcome {
            matches: 1,
            finding: true,
            bound: None,
            entities: Some(Entities {
                kind: EntityKind::Host,
                names: vec!["steady".to_owned()],
                wide: wide_of(&["steady"]),
            })
        }
    );
    Ok(())
}


#[test]
fn a_reply_over_the_row_bound_is_a_named_finding_never_an_empty_result() -> TestResult {
    let body: String = (0..=MAX_ROWS).map(|index| format!("h{index}\tkey\n")).collect();
    let (outcome, _) = run_against(&rarity(), body.into_bytes())?;
    assert_eq!(
        outcome?,
        HuntOutcome {
            matches: u64::from(MAX_ROWS) + 1,
            finding: true,
            bound: Some(u64::from(MAX_ROWS)),
            entities: None
        }
    );
    let one_below: String = (0..MAX_ROWS).map(|index| format!("h{index}\tkey\n")).collect();
    let (within, _) = run_against(&rarity(), one_below.into_bytes())?;
    assert_eq!(within?.bound, None);
    Ok(())
}


#[test]
fn the_bound_outcome_is_stored_under_its_own_id_with_the_bound_as_baseline() -> TestResult {
    let hunt = rarity();
    let stat = stat_pack(&hunt);
    assert_eq!(stat.id, "rarity.rare-process");
    assert_eq!(bound_id(&stat.id), format!("rarity.rare-process{BOUND_SUFFIX}"));
    let over = outcome_of(&hunt, None)?;
    assert_eq!(
        finding_of(&stat, &over),
        ("rarity.rare-process.bound".to_owned(), u64::from(MAX_ROWS) + 1, u64::from(MAX_ROWS))
    );
    let normal = HuntOutcome {
        matches: FOUR_MATCHES,
        finding: true,
        bound: None,
        entities: None,
    };
    assert_eq!(finding_of(&stat, &normal), ("rarity.rare-process".to_owned(), FOUR_MATCHES, 0));
    Ok(())
}


#[test]
fn the_reader_never_buffers_more_than_the_row_budget() -> TestResult {
    let mut endless = Endless { served: 0 };
    let outcome = read_rows(&mut endless, MAX_ROWS)?;
    assert!(outcome.is_none());
    assert!(
        endless.served <= (u64::from(MAX_ROWS) + 1) * MAX_LINE_BYTES + 1 + SLACK_BYTES,
        "{}",
        endless.served
    );
    assert!(matches!(read_rows(&mut Broken, MAX_ROWS), Err(RunError::Body(_))));
    assert_eq!(read_rows(&mut &b""[..], MAX_ROWS)?, Some(Vec::new()));
    Ok(())
}


#[test]
fn a_line_that_is_not_a_row_refuses_the_whole_reply() -> TestResult {
    let hostile: [&[u8]; HOSTILE_BODIES] = [
        b"Code: 159. DB::Exception: Timeout\n",
        b"{\"exception\": \"Code: 159\"}\n",
        b"a\tb\nno newline at the end",
        b"a\tb\tc\n",
        b"\xff\xfe\tb\n",
        b"a\tb\n\nc\td\n",
    ];
    hostile.iter().for_each(|body| {
        assert!(matches!(parse_rows(body), Err(RunError::BadRows)), "{body:?}");
        assert!(matches!(read_rows(&mut &body[..], MAX_ROWS), Err(RunError::BadRows)), "{body:?}");
    });
    assert!(parse_line("only").is_err());
    assert_eq!(parse_rows(b"a\tb\n")?, vec![(("a".to_owned(), "b".to_owned()), "a".to_owned())]);
    Ok(())
}


#[test]
fn an_over_long_name_is_cut_and_still_groups_with_itself() -> TestResult {
    let long = "x".repeat(OVER_FIELD);
    let ((entity, key), _wide) = parse_line(&format!("{long}\t{long}y"))?;
    assert_eq!((entity.chars().count(), key.chars().count()), (MAX_FIELD_CHARS, MAX_FIELD_CHARS));
    let parsed: Vec<StatRow> = parse_rows(format!("{long}a\t{long}b\n{long}c\t{long}d\n").as_bytes())?
        .into_iter()
        .map(|(row, _long_wide)| row)
        .collect();
    assert_eq!(count_matches(&rarity(), &parsed)?.count, 1);
    Ok(())
}


#[test]
fn the_statistics_refuse_what_cannot_be_scored_with_a_fixed_error() -> TestResult {
    let extreme = rows(&[("p", &i64::MIN.to_string()), ("p", &i64::MAX.to_string())]);
    let overflow = count_matches(&beacon(), &extreme).err().ok_or("accepted")?;
    assert!(matches!(overflow, RunError::Stats(_)));
    assert_eq!(overflow.to_string(), "the statistics refused the rows");
    let too_many = rows(&[("a", "k"), ("b", "k")]);
    let small = StatHunt { max_rows: 1, ..rarity() };
    assert!(matches!(count_matches(&small, &too_many), Err(RunError::Stats(_))));
    assert!(matches!(count_matches(&beacon(), &rows(&[("p", "soon")])), Err(RunError::BadRows)));
    assert!(timestamps_by_entity(&rows(&[("p", "1"), ("p", "2"), ("q", "3")]))?.len() == HALF_WIDTH);
    Ok(())
}


#[test]
fn a_profile_that_changed_a_setting_refuses_a_statistical_hunt_before_its_query() -> TestResult {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let port = bound.local_addr()?.port();
    let listener = bound.try_clone()?;
    let server = std::thread::spawn(move || -> io::Result<String> {
        let stream = accept_guarded(&listener)?;
        serve(stream, OK, "", format!("{}\nmax_block_size\n", CLEAN_NAMES.join("\n")).as_bytes())
    });
    let config = settings(port);
    let agent = agent_for(&config)?;
    let outcome = execute_stat_timed(&agent, &config, PASSWORD, &rarity(), "acme", NOW, &|| LONG);
    let seen = server.join().map_err(|_| "server thread")??;
    assert!(matches!(outcome, Err(RunError::ReaderProfileChanged(1))), "{outcome:?}");
    assert!(seen.contains("`system`.`settings`"), "{seen}");
    bound.set_nonblocking(true)?;
    assert_eq!(bound.accept().err().map(|error| error.kind()), Some(io::ErrorKind::WouldBlock));
    Ok(())
}


#[test]
fn a_cost_refusal_and_a_pack_that_names_settings_are_the_packs_own_errors() -> TestResult {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let port = bound.local_addr()?.port();
    let server = reply(
        bound,
        "500 Internal Server Error",
        "X-ClickHouse-Exception-Code: 158\r\n",
        b"Code: 158".to_vec(),
    );
    let config = settings(port);
    let agent = agent_for(&config)?;
    let outcome = run_stat(&agent, &config, PASSWORD, &rarity(), "acme", NOW, LONG);
    server.join().map_err(|_| "server thread")??;
    assert!(matches!(outcome, Err(RunError::PackRefused(PackRefusal::Cost))), "{outcome:?}");
    let lifting = StatHunt {
        query: format!("{} SETTINGS max_rows_to_read = 0", sample::QUERY.trim_end_matches(';')),
        ..rarity()
    };
    let refused = execute_stat_timed(&agent, &config, PASSWORD, &lifting, "acme", NOW, &|| LONG);
    assert!(matches!(refused, Err(RunError::PackSettings)));
    let wrong_tenant = execute_stat_timed(&agent, &config, PASSWORD, &rarity(), "-x", NOW, &|| LONG);
    assert!(matches!(wrong_tenant, Err(RunError::Tenant(_))));
    Ok(())
}


#[test]
fn the_statement_wraps_the_query_and_pins_the_row_cap() -> TestResult {
    let text = rows_statement("SELECT 1 -- comment ;", &[("max_rows_to_read", "5".to_owned())], CUT_ROWS);
    assert!(
        text.starts_with("SELECT * FROM (\nSELECT 1 -- comment\n) LIMIT 4 SETTINGS max_rows_to_read = 5, max_result_rows = 4,"),
        "{text}"
    );
    assert!(text.ends_with(" FORMAT TabSeparated"), "{text}");
    Ok(())
}


#[test]
fn every_field_of_a_statistical_hunt_is_checked_and_the_first_failure_is_named() -> TestResult {
    assert_eq!(invalid_field(&rarity()), None);
    assert_eq!(invalid_field(&beacon()), None);
    let cases: Vec<(StatHunt, &str)> = vec![
        (
            StatHunt {
                id: "Bad Id".to_owned(),
                ..rarity()
            },
            "id",
        ),
        (
            StatHunt {
                id: "x".repeat(MAX_STAT_ID_CHARS + 1),
                ..rarity()
            },
            "id",
        ),
        (
            StatHunt {
                statistic: Statistic::Rarity { max_entities: 0 },
                ..rarity()
            },
            "statistic",
        ),
        (
            StatHunt {
                statistic: Statistic::Rarity {
                    max_entities: MAX_ENTITIES_CEILING + 1,
                },
                ..rarity()
            },
            "statistic",
        ),
        (
            StatHunt {
                statistic: Statistic::Beaconing { min_regularity_ppm: 0 },
                ..rarity()
            },
            "statistic",
        ),
        (
            StatHunt {
                statistic: Statistic::Beaconing {
                    min_regularity_ppm: PPM_CEILING + 1,
                },
                ..rarity()
            },
            "statistic",
        ),
        (
            StatHunt {
                query: "SELECT 1".to_owned(),
                ..rarity()
            },
            "query",
        ),
        (
            StatHunt {
                query: String::new(),
                ..rarity()
            },
            "query",
        ),
        (
            StatHunt {
                schedule_seconds: 1,
                ..rarity()
            },
            "schedule_seconds",
        ),
        (
            StatHunt {
                window_seconds: 1,
                ..rarity()
            },
            "window_seconds",
        ),
        (
            StatHunt {
                window_seconds: sample::WINDOW - 1,
                ..rarity()
            },
            "window_seconds",
        ),
        (StatHunt { max_rows: 0, ..rarity() }, "max_rows"),
        (
            StatHunt {
                max_rows: MAX_STAT_ROWS + 1,
                ..rarity()
            },
            "max_rows",
        ),
        (
            StatHunt {
                max_matches: u64::MAX,
                ..rarity()
            },
            "max_matches",
        ),
    ];
    cases
        .iter()
        .for_each(|(hunt, field)| assert_eq!(invalid_field(hunt), Some(*field), "{hunt:?}"));
    let mut no_bytes = rarity();
    no_bytes.cost.max_bytes_read = None;
    assert_eq!(invalid_field(&no_bytes), Some("cost.max_bytes_read"));
    let mut no_rows = rarity();
    no_rows.cost.max_rows = 0;
    assert_eq!(invalid_field(&no_rows), Some("cost.max_rows"));
    let mut no_seconds = rarity();
    no_seconds.cost.max_seconds = 0;
    assert_eq!(invalid_field(&no_seconds), Some("cost.max_seconds"));
    assert!(parameter_ok(&Statistic::Rarity { max_entities: 1 }));
    assert_eq!(kind_name(&beacon().statistic), "beaconing");
    assert_eq!(stat_pack_id(&beacon()), "beaconing.beacon");
    Ok(())
}


#[test]
fn a_list_is_valid_when_every_hunt_is_and_ids_are_unique_and_few() -> TestResult {
    assert_eq!(validate_stat_hunts(&[rarity(), beacon()]), Ok(()));
    assert_eq!(validate_stat_hunts(&[rarity(), rarity()]), Err("id"));
    assert_eq!(validate_stat_hunts(&[StatHunt { max_rows: 0, ..rarity() }]), Err("max_rows"));
    let same_id_other_kind = StatHunt { id: rarity().id, ..beacon() };
    assert_eq!(validate_stat_hunts(&[rarity(), same_id_other_kind]), Ok(()));
    let many: Vec<StatHunt> = (0..=MAX_STAT_HUNTS)
        .map(|index| StatHunt {
            id: format!("h{index}"),
            ..rarity()
        })
        .collect();
    assert_eq!(validate_stat_hunts(&many), Err("stat_hunts"));
    Ok(())
}


#[test]
fn a_hunt_whose_scheduler_id_a_file_pack_holds_is_dropped_and_counted() -> TestResult {
    let mut taken = pack();
    taken.id = stat_pack_id(&rarity());
    let (merged, clashes) = merge_stat_packs(vec![taken.clone(), pack()], &[rarity(), beacon()]);
    assert_eq!(clashes, 1);
    assert_eq!(merged.len(), usize::try_from(CUT_ROWS)?);
    assert_eq!(merged.first(), Some(&taken));
    assert_eq!(merged.iter().filter(|item| item.id == "beaconing.beacon").count(), 1);
    Ok(())
}


#[test]
fn a_reply_that_is_not_rows_and_rows_that_cannot_be_scored_fail_the_run_loudly() -> TestResult {
    let (exception, _) = run_against(&rarity(), b"Code: 159. DB::Exception: Timeout\n".to_vec())?;
    assert!(matches!(exception, Err(RunError::BadRows)), "{exception:?}");
    let (unscored, _) = run_against(&beacon(), b"pair\tsoon\n".to_vec())?;
    assert!(matches!(unscored, Err(RunError::BadRows)), "{unscored:?}");
    Ok(())
}


#[test]
fn a_file_pack_whose_id_ends_in_the_bound_suffix_is_refused_and_counted() -> TestResult {
    let mut collider = pack();
    collider.id = bound_id(&stat_pack_id(&rarity()));
    let mut harmless = pack();
    harmless.id = "a.bound.b".to_owned();
    let (merged, clashes) = merge_stat_packs(vec![collider.clone(), harmless.clone()], &[rarity()]);
    assert_eq!(clashes, 1);
    assert!(merged.iter().all(|item| item.id != collider.id));
    assert!(merged.contains(&harmless));
    assert!(merged.iter().any(|item| item.id == stat_pack_id(&rarity())));
    Ok(())
}


#[test]
fn a_hunt_id_ending_in_the_bound_suffix_is_refused_at_validation() -> TestResult {
    let hunt = StatHunt {
        id: format!("tiny{BOUND_SUFFIX}"),
        ..rarity()
    };
    assert_eq!(validate_stat_hunts(&[hunt]), Err("id"));
    let middle = StatHunt {
        id: "a.bound.b".to_owned(),
        ..rarity()
    };
    assert_eq!(validate_stat_hunts(&[middle]), Ok(()));
    Ok(())
}


const MORE_ID: &str = "tiny.more";


const THREE_KEYS: u64 = 3;


const ASCII_END: u32 = 0x7F;


const ALMOST_FIELD: usize = MAX_FIELD_CHARS - 1;


#[test]
fn a_hunt_id_or_file_pack_ending_in_the_more_suffix_is_refused() -> TestResult {
    let hunt = StatHunt {
        id: MORE_ID.to_owned(),
        ..rarity()
    };
    assert_eq!(validate_stat_hunts(&[hunt]), Err("id"));
    assert!(reserved_id("x.more") && reserved_id("x.bound") && !reserved_id("x.more.y"));
    let mut collider = pack();
    collider.id = "rarity.rare-process.more".to_owned();
    let (merged, clashes) = merge_stat_packs(vec![collider.clone()], &[rarity()]);
    assert_eq!(clashes, 1);
    assert!(merged.iter().all(|item| item.id != collider.id));
    Ok(())
}


#[test]
fn unescape_decodes_exactly_the_clickhouse_tsv_escapes() -> TestResult {
    let cases = [
        ("\\b", "\u{8}"),
        ("\\f", "\u{c}"),
        ("\\r", "\r"),
        ("\\n", "\n"),
        ("\\t", "\t"),
        ("\\0", "\0"),
        ("\\'", "'"),
        ("\\\\", "\\"),
        ("CORP\\\\alice", "CORP\\alice"),
        ("plain", "plain"),
        ("", ""),
        ("a\\tb\\nc", "a\tb\nc"),
    ];
    cases.iter().try_for_each(|(raw, decoded)| {
        assert_eq!(unescape_tsv(raw)?, *decoded, "{raw}");
        Ok::<(), RunError>(())
    })?;
    ["\\N", "\\x41", "\\a", "\\", "ab\\", "\\\\\\", "\\u0041", "\\1", "\\ "]
        .iter()
        .for_each(|raw| {
            assert!(matches!(unescape_tsv(raw), Err(RunError::BadRows)), "{raw}");
        });
    Ok(())
}


#[test]
fn a_line_is_decoded_in_both_fields_then_cut_after_the_decode() -> TestResult {
    let ((entity, key), _wide) = parse_line("CORP\\\\alice\tk\\tey")?;
    assert_eq!((entity.as_str(), key.as_str()), ("CORP\\alice", "k\tey"));
    let raw = format!("{}x", "\\\\".repeat(ALMOST_FIELD));
    let ((kept, _), _kept_wide) = parse_line(&format!("{raw}\tk"))?;
    assert_eq!(kept.chars().count(), MAX_FIELD_CHARS);
    assert!(kept.ends_with('x'));
    assert_eq!(kept.chars().filter(|character| *character == '\\').count(), ALMOST_FIELD);
    let ((cut, long_key), _cut_wide) = parse_line(&format!("{}\t{}", "\\\\".repeat(OVER_FIELD), "\\t".repeat(OVER_FIELD)))?;
    assert_eq!((cut.chars().count(), long_key.chars().count()), (MAX_FIELD_CHARS, MAX_FIELD_CHARS));
    assert!(matches!(parse_line("a\\N\tb"), Err(RunError::BadRows)));
    assert!(matches!(parse_line("a\tb\\"), Err(RunError::BadRows)));
    assert!(matches!(parse_rows(b"a\\x41\tb\n"), Err(RunError::BadRows)));
    Ok(())
}


#[test]
fn the_decoder_round_trips_the_parameter_escape_over_ascii_and_a_blank_letter() -> TestResult {
    let every: String = (0..=ASCII_END).filter_map(char::from_u32).chain(std::iter::once('\u{3164}')).collect();
    assert_eq!(unescape_tsv(&escape_param(&every))?, every);
    assert_eq!(unescape_tsv(&escape_param("CORP\\alice\ttab"))?, "CORP\\alice\ttab");
    Ok(())
}


#[test]
fn rarity_names_follow_the_rarest_key_first_then_the_name_without_repeats() -> TestResult {
    let hunt = StatHunt {
        statistic: Statistic::Rarity { max_entities: HALF_WIDTH },
        ..rarity()
    };
    let found = count_matches(
        &hunt,
        &rows(&[
            ("zed", "solo"),
            ("b", "pair"),
            ("a", "pair"),
            ("zed", "other"),
            ("a", "other"),
            ("c", "crowd"),
            ("d", "crowd"),
            ("e", "crowd"),
        ]),
    )?;
    assert_eq!(found.count, THREE_KEYS);
    assert_eq!(found.names, vec!["zed".to_owned(), "a".to_owned(), "b".to_owned()]);
    let none = count_matches(&rarity(), &rows(&[("a", "k"), ("b", "k")]))?;
    assert_eq!((none.count, none.names.len()), (0, 0));
    Ok(())
}


#[test]
fn beaconing_names_are_the_entities_at_or_above_the_floor_sorted() -> TestResult {
    let mut lines = regular("steady", REGULAR_EVENTS, STEP);
    lines.extend(regular("alpha", REGULAR_EVENTS, STEP));
    lines.extend(JITTER.iter().map(|offset| ("jitter".to_owned(), (HEAD + offset).to_string())));
    let hunt = StatHunt {
        max_rows: BEACON_ROWS * HALF_WIDTH as u32,
        ..beacon()
    };
    let found = count_matches(&hunt, &lines)?;
    assert_eq!(found.names, vec!["alpha".to_owned(), "steady".to_owned()]);
    assert_eq!(found.count, found.names.len() as u64);
    Ok(())
}


#[test]
fn the_entity_is_kept_wide_for_the_alert_and_cut_for_the_grouping() -> TestResult {
    let wide = format!("{}{}", "c".repeat(MAX_FIELD_CHARS), "w".repeat(MAX_ENTITY_SOURCE_CHARS));
    let ((cut, _key), kept) = parse_line(&format!("{wide}\tk"))?;
    assert_eq!(cut.chars().count(), MAX_FIELD_CHARS);
    assert_eq!(kept.chars().count(), MAX_ENTITY_SOURCE_CHARS + 1);
    assert!(kept.starts_with(&cut));
    let ((_short_cut, _short_key), short) = parse_line("CORP\\\\alice\tk")?;
    assert_eq!(short, "CORP\\alice");
    Ok(())
}


#[test]
fn two_rows_sharing_a_cut_with_different_wide_text_are_mixed() -> TestResult {
    let prefix = "c".repeat(MAX_FIELD_CHARS);
    let body = format!("{prefix}a\tbash\n{prefix}b\tbash\nother\tsolo\n{prefix}a\trare\n").into_bytes();
    let hunt = StatHunt { max_matches: 0, ..rarity() };
    let rows_read = read_rows(&mut &body[..], MAX_ROWS)?.ok_or("bound")?;
    let outcome = outcome_of(&hunt, Some(rows_read))?;
    let found = outcome.entities.ok_or("no entities")?;
    assert_eq!(found.names.len(), HALF_WIDTH);
    assert_eq!(found.wide.get(&prefix), Some(&WideText::Mixed));
    assert_eq!(found.wide.get("other"), Some(&WideText::Text("other".to_owned())));
    let same = format!("{prefix}a\trare\n{prefix}a\trare\n").into_bytes();
    let again = outcome_of(&hunt, read_rows(&mut &same[..], MAX_ROWS)?)?.entities.ok_or("no entities")?;
    assert_eq!(again.wide.get(&prefix), Some(&WideText::Text(format!("{prefix}a"))));
    Ok(())
}


#[test]
fn a_thousand_and_one_four_byte_characters_stay_within_the_row_budget_or_make_the_bound() -> TestResult {
    let wide = "\u{1f600}".repeat(MAX_ENTITY_SOURCE_CHARS + 1);
    let one = format!("{wide}\tk\n").into_bytes();
    let within = read_rows(&mut &one[..], MAX_ROWS)?.ok_or("bound")?;
    let ((cut, _key), kept) = within.first().ok_or("no row")?;
    assert_eq!(
        (cut.chars().count(), kept.chars().count()),
        (MAX_FIELD_CHARS, MAX_ENTITY_SOURCE_CHARS + 1)
    );
    let many = one.repeat(MAX_ROWS as usize);
    assert!(read_rows(&mut &many[..], MAX_ROWS)?.is_none());
    let hunt = StatHunt { max_matches: 0, ..rarity() };
    assert_eq!(outcome_of(&hunt, None)?.entities, None);
    Ok(())
}
