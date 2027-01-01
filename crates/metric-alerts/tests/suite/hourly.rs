use crate::common::types::TestResult;
use core_pg::scope::tenant_scope;
use metric_alerts::alerting::{Detail, Firing};
use metric_alerts::hourly::{told_in_hour, Hour, Told, MAX_ALERTS_PER_HOST_HOUR, REPEAT_AFTER_SECONDS};
use metric_alerts::model::Severity;
use metric_alerts::types::{Labels, SeriesFirings, ToldSeries};
use std::error::Error;


const NOW: u64 = 1_700_000_000;


/// The start of the UTC day of `NOW`.
const TODAY: u64 = 1_699_920_000;


const HOUR: u64 = 3_600;


const MINUTE: u64 = 60;


const THIRTY_TWO: usize = 32;


const TWO: usize = 2;


fn firing(rule: &str, host: Option<&str>, since: u64) -> Result<Firing, Box<dyn Error>> {
    let labels: Labels = host.map(|name| ("host.id".to_owned(), name.to_owned())).into_iter().collect();
    Ok(Firing {
        tenant: tenant_scope("a")?,
        rule_id: rule.to_owned(),
        labels,
        severity: Severity::High,
        since,
        detail: Detail::Plain,
    })
}


/// `count` series of one machine under one rule, keyed from `first`.
fn series(rule: &str, host: &str, (first, count): (usize, usize), since: u64) -> Result<SeriesFirings, Box<dyn Error>> {
    (first..first + count)
        .map(|index| Ok((format!("{rule}/{host}/{index}"), firing(rule, Some(host), since)?)))
        .collect()
}


fn passed(hour: &Hour) -> usize {
    hour.firings.iter().filter(|firing| !firing.labels.contains_key("not_watched")).count()
}


fn limits(hour: &Hour) -> Vec<(&str, &str, u64)> {
    let told = hour.firings.iter().filter(|firing| firing.labels.contains_key("not_watched"));
    told.map(|firing| {
        let host = firing.labels.get("host.id").map_or("", String::as_str);
        (firing.rule_id.as_str(), host, firing.since)
    })
    .collect()
}


#[test]
fn a_new_start_waits_until_the_whole_hour_and_a_told_one_never() -> TestResult {
    assert_eq!((REPEAT_AFTER_SECONDS, MAX_ALERTS_PER_HOST_HOUR), (HOUR, THIRTY_TWO));
    let first = told_in_hour(&ToldSeries::new(), series("r", "srv", (0, 1), NOW)?, NOW);
    assert_eq!((passed(&first), first.held), (1, 0));
    for (later, wanted) in [(1, (0, 1)), (HOUR - 1, (0, 1)), (HOUR, (1, 0))] {
        let again = told_in_hour(&first.told, series("r", "srv", (0, 1), NOW + 1)?, NOW + later);
        assert_eq!((passed(&again), again.held), wanted, "{later} s later");
        assert!(limits(&again).is_empty());
        let same = told_in_hour(&first.told, series("r", "srv", (0, 1), NOW)?, NOW + later);
        assert_eq!((passed(&same), same.held), (1, 0), "{later} s later");
    }
    let told_again = told_in_hour(&first.told, series("r", "srv", (0, 1), NOW + 1)?, NOW + HOUR);
    for (later, wanted) in [(HOUR - 1, (0, 1)), (HOUR, (1, 0))] {
        let third = told_in_hour(&told_again.told, series("r", "srv", (0, 1), NOW + HOUR + 1)?, NOW + HOUR + later);
        assert_eq!((passed(&third), third.held), wanted, "{later} s after the second");
    }
    Ok(())
}


#[test]
fn the_time_told_stays_while_the_series_fires_and_leaves_after_it() -> TestResult {
    let first = told_in_hour(&ToldSeries::new(), series("r", "srv", (0, 1), NOW)?, NOW);
    let entry = Told {
        place: Some(("r".to_owned(), "srv".to_owned())),
        since: NOW,
        at: NOW,
        earlier: Vec::new(),
        returned: false,
    };
    let kept = ToldSeries::from([("r/srv/0".to_owned(), entry)]);
    let day_later = told_in_hour(&first.told, series("r", "srv", (0, 1), NOW)?, NOW + HOUR * HOUR);
    assert_eq!(day_later.told, kept);
    assert_eq!(told_in_hour(&kept, SeriesFirings::new(), NOW + HOUR - 1).told, kept);
    assert!(told_in_hour(&kept, SeriesFirings::new(), NOW + HOUR).told.is_empty());
    Ok(())
}


#[test]
fn the_33rd_alert_of_a_machine_waits_and_its_limit_is_told_once() -> TestResult {
    let full = told_in_hour(&ToldSeries::new(), series("r", "srv", (0, THIRTY_TWO), NOW)?, NOW);
    assert_eq!((passed(&full), full.held, limits(&full).len()), (THIRTY_TWO, 0, 0));
    let over = told_in_hour(&ToldSeries::new(), series("r", "srv", (0, THIRTY_TWO + TWO), NOW)?, NOW);
    assert_eq!((passed(&over), over.held), (THIRTY_TWO, TWO));
    assert_eq!(limits(&over), vec![("r", "srv", TODAY)]);
    assert_eq!(over.told.len(), THIRTY_TWO);
    let again = told_in_hour(&full.told, series("r", "srv", (0, 1), NOW + 1)?, NOW + 1);
    assert_eq!((passed(&again), limits(&again).len()), (0, 1));
    let before = told_in_hour(&full.told, series("r", "srv", (THIRTY_TWO, 1), NOW)?, NOW + HOUR - 1);
    assert_eq!((passed(&before), limits(&before).len()), (0, 1));
    let after = told_in_hour(&full.told, series("r", "srv", (THIRTY_TWO, 1), NOW)?, NOW + HOUR);
    assert_eq!((passed(&after), limits(&after).len()), (1, 0));
    Ok(())
}


/// One series told, closed by the service and started again each minute: the exception opens the hour of the series, never the 32 of the machine.
#[test]
fn a_series_that_the_service_closed_is_told_again_until_the_33rd_of_the_hour() -> TestResult {
    let mut told = ToldSeries::new();
    for turn in 0..THIRTY_TWO as u64 {
        let now = NOW + turn * MINUTE;
        let hour = told_in_hour(&told, series("r", "srv", (0, 1), now)?, now);
        assert_eq!((passed(&hour), hour.held, limits(&hour).len()), (1, 0, 0), "turn {turn}");
        told = hour.told;
        told.values_mut().for_each(|entry| entry.returned = true);
    }
    let next = NOW + THIRTY_TWO as u64 * MINUTE;
    let over = told_in_hour(&told, series("r", "srv", (0, 1), next)?, next);
    assert_eq!((passed(&over), over.held, limits(&over)), (0, 1, vec![("r", "srv", TODAY)]));
    let words: Vec<String> = over.firings.iter().map(|firing| format!("{:?}", firing.detail)).collect();
    assert_eq!(words, vec!["NotWatched({HourLimit})"]);
    let before = told_in_hour(&told, series("r", "srv", (0, 1), next)?, NOW + HOUR - 1);
    assert_eq!((passed(&before), before.held), (0, 1));
    let after = told_in_hour(&told, series("r", "srv", (0, 1), next)?, NOW + HOUR);
    assert_eq!((passed(&after), after.held), (1, 0));
    let entry = after.told.get("r/srv/0").ok_or("no entry")?;
    assert_eq!((entry.earlier.len(), entry.returned), (THIRTY_TWO - 1, false));
    Ok(())
}


#[test]
fn the_32_alerts_are_those_of_one_machine_and_one_rule() -> TestResult {
    let mut all = series("r", "a", (0, THIRTY_TWO + 1), NOW)?;
    all.extend(series("r", "srv", (0, 1), NOW)?);
    all.extend(series("other", "a", (0, 1), NOW)?);
    all.extend(series("other", "b", (0, THIRTY_TWO + 1), NOW)?);
    let hour = told_in_hour(&ToldSeries::new(), all, NOW);
    assert_eq!((passed(&hour), hour.held, hour.limited.len()), (TWO * (THIRTY_TWO + 1), TWO, TWO));
    assert_eq!(limits(&hour), vec![("r", "a", TODAY), ("other", "b", TODAY)]);
    Ok(())
}


#[test]
fn alerts_that_name_no_machine_have_no_limit_of_a_machine() -> TestResult {
    let nameless: SeriesFirings = (0..TWO * THIRTY_TWO)
        .map(|index| Ok((format!("k{index}"), firing("r", None, NOW)?)))
        .collect::<Result<_, Box<dyn Error>>>()?;
    let hour = told_in_hour(&ToldSeries::new(), nameless, NOW);
    assert_eq!((passed(&hour), hour.held), (TWO * THIRTY_TWO, 0));
    Ok(())
}


#[test]
fn an_old_alert_that_still_fires_does_not_count_in_the_hour() -> TestResult {
    let old = told_in_hour(&ToldSeries::new(), series("r", "srv", (0, THIRTY_TWO), NOW)?, NOW);
    let mut now = series("r", "srv", (0, THIRTY_TWO), NOW)?;
    now.extend(series("r", "srv", (THIRTY_TWO, THIRTY_TWO), NOW + HOUR)?);
    let hour = told_in_hour(&old.told, now, NOW + HOUR);
    assert_eq!((passed(&hour), hour.held), (TWO * THIRTY_TWO, 0));
    Ok(())
}
