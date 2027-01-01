use siem_schema::error::{SchemaError, TtlArgsError};
use siem_schema::migrate::{render_materialize_ttl, render_modify_ttl, render_recalculate_only, render_ttl_readback};
use siem_schema::ttl::{render_delete, TierRetention, TtlSettings, MAX_RETENTION_DAYS, MAX_TIERS};
use siem_schema::ttl_args::{
    parse_ttl_args, render_upgrade, run, BAD_TIER, MAX_ARGS, MISSING_DAYS, MISSING_VALUE, NOT_DECIMAL, REPEATED_COLD_VOLUME, REPEATED_DAYS,
    REPEATED_MOVE_AFTER, REPEATED_TIER, TOO_MANY_ARGS, UNKNOWN_OPTION, UNUSED_COLD_VOLUME,
};
use std::ffi::OsString;
use std::io::{Error, ErrorKind, Write};


const YEAR_DAYS: u32 = 365;


const QUARTER_DAYS: u32 = 90;


const MONTH_DAYS: u32 = 30;


const WEEK_DAYS: u32 = 7;


const EXPECTED_MAX_ARGS: usize = 38;


const DELETE_365: &str = "toDateTime(least(greatest(if(`event.ingested` = toDateTime64(0, 3, 'UTC'), `@timestamp`, `event.ingested`), toDateTime64('1970-01-01 00:00:00.001', 3, 'UTC')), toDateTime64('2096-02-09 00:00:00', 3, 'UTC'))) + toIntervalDay(365)";


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(Error::from(ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn words(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_string).collect()
}


fn os_words(line: &str) -> Vec<OsString> {
    line.split(' ').map(OsString::from).collect()
}


fn days_only(days: u32) -> TtlSettings {
    TtlSettings {
        default_days: days,
        default_move_after_days: None,
        tiers: vec![],
        storage_policy: None,
        cold_volume: None,
    }
}


fn tier(name: &str, days: u32, move_after_days: Option<u32>) -> TierRetention {
    TierRetention {
        tier: name.to_string(),
        hot_days: days,
        move_after_days,
    }
}


fn printed(line: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    run(&os_words(line), &mut out)?;
    Ok(String::from_utf8(out)?)
}


fn check_accepted(line: &str, expected: &TtlSettings) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(expected, &parse_ttl_args(&words(line))?);
    let statements = [
        render_recalculate_only("events")?,
        render_modify_ttl("events", expected)?,
        render_materialize_ttl("events")?,
        render_ttl_readback("events", expected)?,
    ]
    .concat();
    assert_eq!(statements, printed(line)?);
    assert_eq!(statements, render_upgrade(expected)?);
    Ok(())
}


fn check_refused(args: &[String], text: &'static str) {
    assert_eq!(Err(SchemaError::InvalidArgument(text)), parse_ttl_args(args), "{args:?}");
}


fn check_run_refused(line: &str, expected: &SchemaError) {
    let mut out = Vec::new();
    let refused = run(&os_words(line), &mut out);
    assert!(
        matches!(&refused, Err(TtlArgsError::Schema(error)) if error == expected),
        "{line}: {refused:?}"
    );
    assert!(out.is_empty(), "{line}");
}


#[test]
fn args_days_only() -> Result<(), Box<dyn std::error::Error>> {
    check_accepted("--days 365", &days_only(YEAR_DAYS))?;
    check_accepted("--days 90", &days_only(QUARTER_DAYS))?;
    let upgrade = printed("--days 365")?;
    assert!(!upgrade.contains(';') && !upgrade.contains("toIntervalDay(90)"));
    Ok(())
}


#[test]
fn the_upgrade_prints_three_statements_and_the_read_back_in_order() -> Result<(), Box<dyn std::error::Error>> {
    let expected = [
        "ALTER TABLE `events` MODIFY SETTING materialize_ttl_recalculate_only = 1".to_string(),
        format!("ALTER TABLE `events` MODIFY TTL {DELETE_365} SETTINGS materialize_ttl_after_modify = 0"),
        "ALTER TABLE `events` MATERIALIZE TTL SETTINGS mutations_sync = 1".to_string(),
        format!(
            "SELECT count() FROM system.parts p INNER JOIN (SELECT _part AS part, min({DELETE_365}) AS low, max({DELETE_365}) AS high \
             FROM `events` GROUP BY _part) e ON p.name = e.part WHERE p.database = currentDatabase() AND p.table = 'events' AND p.active \
             AND (p.delete_ttl_info_min != e.low OR p.delete_ttl_info_max != e.high)"
        ),
    ];
    let upgrade = printed("--days 365")?;
    assert!(upgrade.ends_with('\n'));
    assert_eq!(expected.to_vec(), upgrade.lines().collect::<Vec<_>>());
    Ok(())
}


#[test]
fn the_read_back_uses_the_delete_dates_of_the_printed_ttl() -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_ttl_args(&words("--days 90 --move-after 30 --tier gold=365:7 --cold-volume cold"))?;
    let delete = render_delete(&settings)?;
    let readback = render_ttl_readback("events", &settings)?;
    assert!(delete.ends_with(" + multiIf(`tenant_tier` = 'gold', toIntervalDay(365), toIntervalDay(90))"));
    assert!(render_modify_ttl("events", &settings)?.contains(&format!(" TO VOLUME 'cold', {delete} DELETE SETTINGS ")));
    assert!(readback.contains(&format!("min({delete}) AS low, max({delete}) AS high")));
    assert!(!readback.contains("TO VOLUME"));
    Ok(())
}


#[test]
fn a_hostile_table_name_is_refused_by_every_statement() -> Result<(), SchemaError> {
    let hostile = "x' OR 1";
    [
        render_recalculate_only(hostile),
        render_materialize_ttl(hostile),
        render_ttl_readback(hostile, &days_only(YEAR_DAYS)),
    ]
    .iter()
    .for_each(|rendered| assert_eq!(&Err(SchemaError::InvalidIdentifier(hostile.to_string())), rendered));
    assert_eq!(
        Err(SchemaError::InvalidDays(0, MAX_RETENTION_DAYS)),
        render_ttl_readback("events", &days_only(0))
    );
    Ok(())
}


#[test]
fn args_days_with_tiers() -> Result<(), Box<dyn std::error::Error>> {
    let mut expected = days_only(QUARTER_DAYS);
    expected.tiers = vec![tier("gold", YEAR_DAYS, None), tier("basic", MONTH_DAYS, None)];
    check_accepted("--tier gold=365 --days 90 --tier basic=30", &expected)
}


#[test]
fn args_with_move_and_cold_volume() -> Result<(), Box<dyn std::error::Error>> {
    let mut expected = days_only(YEAR_DAYS);
    expected.default_move_after_days = Some(MONTH_DAYS);
    expected.cold_volume = Some("cold".to_string());
    check_accepted("--cold-volume cold --move-after 30 --days 365", &expected)
}


#[test]
fn args_tier_with_move() -> Result<(), Box<dyn std::error::Error>> {
    let mut expected = days_only(QUARTER_DAYS);
    expected.tiers = vec![tier("gold", YEAR_DAYS, Some(WEEK_DAYS))];
    expected.cold_volume = Some("cold".to_string());
    check_accepted("--days 90 --tier gold=365:7 --cold-volume cold", &expected)
}


#[test]
fn every_option_and_every_tier_fit_the_argument_cap() -> Result<(), Box<dyn std::error::Error>> {
    let tiers: Vec<String> = (0..MAX_TIERS).map(|index| format!("--tier t{index}=30:7")).collect();
    let line = format!("--days 365 --move-after 30 --cold-volume cold {}", tiers.join(" "));
    assert_eq!(EXPECTED_MAX_ARGS, MAX_ARGS);
    assert_eq!(MAX_ARGS, words(&line).len());
    assert_eq!(MAX_TIERS, parse_ttl_args(&words(&line))?.tiers.len());
    assert!(printed(&line)?.contains("'t15', toIntervalDay(7)"));
    Ok(())
}


#[test]
fn the_retention_is_never_defaulted() -> Result<(), SchemaError> {
    check_refused(&[], MISSING_DAYS);
    check_refused(&words("--tier gold=365"), MISSING_DAYS);
    check_refused(&words("--move-after 30 --cold-volume cold"), MISSING_DAYS);
    assert!(MISSING_DAYS.contains("SHOW CREATE TABLE events"));
    assert_eq!(MISSING_DAYS, SchemaError::InvalidArgument(MISSING_DAYS).to_string());
    Ok(())
}


#[test]
fn an_unknown_option_is_refused() -> Result<(), SchemaError> {
    ["--day 90", "days 90", "--Days 90", "--days=90 x", "--storage-policy hot_cold"]
        .iter()
        .for_each(|line| check_refused(&words(line), UNKNOWN_OPTION));
    Ok(())
}


#[test]
fn a_repeated_single_option_is_refused() -> Result<(), SchemaError> {
    check_refused(&words("--days 90 --days 90"), REPEATED_DAYS);
    check_refused(&words("--days 90 --move-after 7 --move-after 7"), REPEATED_MOVE_AFTER);
    check_refused(&words("--days 90 --cold-volume cold --cold-volume cold"), REPEATED_COLD_VOLUME);
    Ok(())
}


#[test]
fn a_repeated_tier_is_refused() -> Result<(), SchemaError> {
    check_refused(&words("--days 90 --tier gold=30 --tier gold=365"), REPEATED_TIER);
    Ok(())
}


#[test]
fn an_option_without_a_value_is_refused() -> Result<(), SchemaError> {
    ["--days", "--days 90 --move-after", "--days 90 --cold-volume", "--days 90 --tier"]
        .iter()
        .for_each(|line| check_refused(&words(line), MISSING_VALUE));
    Ok(())
}


#[test]
fn a_number_is_plain_ascii_decimal_within_u32() -> Result<(), SchemaError> {
    ["-1", "+1", " 1", "1 ", "1e3", "", "4294967296", "\u{663}", "\u{ff19}\u{ff10}"]
        .iter()
        .for_each(|value| {
            check_refused(&["--days".to_string(), value.to_string()], NOT_DECIMAL);
            check_refused(&["--move-after".to_string(), value.to_string()], NOT_DECIMAL);
            check_refused(&["--tier".to_string(), format!("gold={value}")], NOT_DECIMAL);
            check_refused(&["--tier".to_string(), format!("gold=30:{value}")], NOT_DECIMAL);
        });
    Ok(())
}


#[test]
fn a_malformed_tier_is_refused() -> Result<(), SchemaError> {
    check_refused(&words("--days 90 --tier gold"), BAD_TIER);
    check_refused(&words("--days 90 --tier =30"), BAD_TIER);
    check_refused(&words("--days 90 --tier gold="), NOT_DECIMAL);
    check_refused(&words("--days 90 --tier gold=30:7:1"), NOT_DECIMAL);
    check_refused(&words("--days 90 --tier gold=30=7"), NOT_DECIMAL);
    Ok(())
}


#[test]
fn a_cold_volume_without_a_move_is_refused() -> Result<(), SchemaError> {
    check_refused(&words("--days 90 --cold-volume cold"), UNUSED_COLD_VOLUME);
    check_refused(&words("--days 90 --cold-volume cold --tier gold=365"), UNUSED_COLD_VOLUME);
    Ok(())
}


#[test]
fn the_argument_count_is_refused_before_any_word_is_read() -> Result<(), SchemaError> {
    check_refused(&vec!["bogus".to_string(); MAX_ARGS + 1], TOO_MANY_ARGS);
    check_refused(&vec!["bogus".to_string(); MAX_ARGS], UNKNOWN_OPTION);
    Ok(())
}


#[test]
fn the_other_rules_stay_with_the_renderer() -> Result<(), SchemaError> {
    check_run_refused("--days 90 --tier -x=30", &SchemaError::InvalidIdentifier("-x".to_string()));
    check_run_refused("--days 90 --tier a'b=30", &SchemaError::InvalidIdentifier("a'b".to_string()));
    check_run_refused(
        "--days 90 --move-after 7 --cold-volume x;DROP",
        &SchemaError::InvalidIdentifier("x;DROP".to_string()),
    );
    check_run_refused(
        "--move-after 90 --days 90 --cold-volume cold",
        &SchemaError::MoveNotBeforeRetention(QUARTER_DAYS, QUARTER_DAYS),
    );
    check_run_refused("--days 90 --move-after 30", &SchemaError::MissingColdVolume);
    check_run_refused("--days 0", &SchemaError::InvalidDays(0, MAX_RETENTION_DAYS));
    check_run_refused("--days 3651", &SchemaError::InvalidDays(MAX_RETENTION_DAYS + 1, MAX_RETENTION_DAYS));
    let tiers: Vec<String> = (0..=MAX_TIERS).map(|index| format!("--tier t{index}=30")).collect();
    check_run_refused(
        &format!("--days 90 {}", tiers.join(" ")),
        &SchemaError::TooManyTiers(MAX_TIERS + 1, MAX_TIERS),
    );
    Ok(())
}


#[test]
fn run_refuses_before_it_writes() -> Result<(), SchemaError> {
    let mut out = Vec::new();
    assert!(matches!(
        run(&[], &mut out),
        Err(TtlArgsError::Schema(SchemaError::InvalidArgument(MISSING_DAYS)))
    ));
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn a_failed_write_is_reported() -> Result<(), std::io::Error> {
    let mut writer = FailingWriter;
    writer.flush()?;
    let failed = run(&os_words("--days 365"), &mut writer);
    assert!(matches!(&failed, Err(TtlArgsError::Write(error)) if error.kind() == ErrorKind::BrokenPipe));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_word_that_is_not_utf8_is_refused_after_the_count() -> Result<(), SchemaError> {
    use siem_schema::ttl_args::NOT_UTF8;
    use std::os::unix::ffi::OsStringExt;
    const RAW: [u8; 2] = [0x66, 0xff];
    let mut out = Vec::new();
    let refused = run(&[OsString::from("--days"), OsString::from_vec(RAW.to_vec())], &mut out);
    assert!(matches!(refused, Err(TtlArgsError::Schema(SchemaError::InvalidArgument(NOT_UTF8)))));
    let many = run(&vec![OsString::from_vec(RAW.to_vec()); MAX_ARGS + 1], &mut out);
    assert!(matches!(many, Err(TtlArgsError::Schema(SchemaError::InvalidArgument(TOO_MANY_ARGS)))));
    assert!(out.is_empty());
    Ok(())
}
