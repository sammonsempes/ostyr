use crate::types::TestResult;
use oncall::model::Message;
use oncall::stack_message::message;
use oncall::stack_model::{Cause, Problem};


const TWELVE_MINUTES: u64 = 779;


const THIRTY_FIVE_MINUTES: u64 = 2_100;


const RESTARTS: u64 = 14;


const LONG_LIST: usize = 40;


const DISCORD_UNITS: usize = 2_000;


const BODY_CHARS: usize = 800;


const LONGEST_NAME: usize = 64;


const LAST_LINE: &str = "Before any restart, read \"starting and unhealthy after an upgrade\" in deploy/compose/README.md";


const STARTED: &str = "the watch has started: a new installation, a restart of the server or a new state file";


fn problem(name: &str, cause: Cause, seconds: u64, restarts: u64) -> Problem {
    Problem {
        name: name.to_string(),
        cause,
        seconds,
        restarts,
    }
}


fn plain(text: &str) -> String {
    text.replace('\\', "")
}


fn told(problems: &[Problem], recovered: &[&str], started: bool) -> Result<Message, Box<dyn std::error::Error>> {
    let names: Vec<String> = recovered.iter().map(|name| (*name).to_string()).collect();
    Ok(message(problems, &names, started).ok_or("no message")?)
}


#[test]
fn nothing_to_tell_is_no_message() -> TestResult {
    assert_eq!(message(&[], &[], false), None);
    Ok(())
}


#[test]
fn every_cause_has_its_line() -> TestResult {
    let problems = [
        problem("(docker)", Cause::DockerUnread, TWELVE_MINUTES, 0),
        problem("(lines)", Cause::LinesRefused, TWELVE_MINUTES, 0),
        problem("(events)", Cause::EventsMaybeLost, TWELVE_MINUTES, 0),
        problem("(events)", Cause::BusStopped, THIRTY_FIVE_MINUTES, 0),
        problem("(settings)", Cause::SettingsRefused, THIRTY_FIVE_MINUTES, 0),
        problem("metricalerts", Cause::Unhealthy, TWELVE_MINUTES, 0),
        problem("oncall", Cause::NotSteady, THIRTY_FIVE_MINUTES, RESTARTS),
        problem("relay", Cause::Unhealthy, TWELVE_MINUTES, 1),
        problem("sla", Cause::NoContainer, THIRTY_FIVE_MINUTES, RESTARTS),
    ];
    let sent = told(&problems, &["web"], true)?;
    assert_eq!(plain(&sent.subject), "Ostyr: 9 services are not healthy");
    let body = plain(&sent.body);
    let expected = [
        "(docker): the state of the containers cannot be read for 12 min",
        "(lines): a container line could not be read for 12 min",
        "(events): may not be stored since the disk was full, for 12 min",
        "(events): nats is stopped, its restart did not work; a start is tried every minute once the disk has 3 GiB free (35 min)",
        "(settings): the settings file is refused for 35 min",
        "metricalerts: unhealthy for 12 min",
        "oncall: not steady for 35 min, 14 restarts",
        "relay: unhealthy for 12 min, 1 restart",
        "sla: no container for 35 min",
        "web: healthy again",
        STARTED,
        LAST_LINE,
    ];
    assert_eq!(body.split('\n').collect::<Vec<_>>(), expected);
    Ok(())
}


#[test]
fn the_subject_follows_what_matters_most() -> TestResult {
    let one = [problem("web", Cause::Unhealthy, TWELVE_MINUTES, 0)];
    assert_eq!(told(&one, &["sla"], true)?.subject, "Ostyr: 1 service is not healthy");
    let healed = told(&[], &["sla", "web"], true)?;
    assert_eq!(healed.subject, "Ostyr: 2 services are healthy again");
    assert_eq!(healed.body, format!("sla: healthy again\nweb: healthy again\n{STARTED}"));
    assert_eq!(told(&[], &["sla"], false)?.subject, "Ostyr: 1 service is healthy again");
    let started = told(&[], &[], true)?;
    assert_eq!(started.subject, "Ostyr: the watch of the platform services has started");
    assert_eq!(started.body, STARTED);
    Ok(())
}


#[test]
fn the_text_is_escaped_for_discord() -> TestResult {
    let sent = told(
        &[problem("a_b", Cause::DockerUnread, TWELVE_MINUTES, 0)],
        &["[x](https://e.example)"],
        false,
    )?;
    assert!(sent.body.starts_with("a\\_b: "), "{}", sent.body);
    assert!(sent.body.contains("\\[x\\]\\(https://e\\.example\\): healthy again"), "{}", sent.body);
    Ok(())
}


#[test]
fn a_long_list_is_cut_with_its_count() -> TestResult {
    let problems: Vec<Problem> = (0..LONG_LIST)
        .map(|i| problem(&format!("service-{i:02}"), Cause::NotSteady, THIRTY_FIVE_MINUTES, RESTARTS))
        .collect();
    let sent = told(&problems, &["web"], true)?;
    let body = plain(&sent.body);
    let lines: Vec<&str> = body.split('\n').collect();
    let shown = lines.iter().filter(|line| line.starts_with("service-")).count();
    let whole = lines
        .iter()
        .take(shown)
        .enumerate()
        .all(|(i, line)| *line == format!("service-{i:02}: not steady for 35 min, 14 restarts"));
    assert!(whole, "{body}");
    let more = format!("and {} more: docker compose --profile passkey ps", LONG_LIST + 1 - shown);
    assert_eq!(
        lines.iter().skip(shown).copied().collect::<Vec<_>>(),
        vec![more.as_str(), STARTED, LAST_LINE]
    );
    assert_eq!(sent.subject, "Ostyr: 40 services are not healthy");
    let line_room = lines.first().ok_or("no line")?.chars().count() + 1;
    let length = body.chars().count();
    assert!(length <= BODY_CHARS && length + line_room > BODY_CHARS, "{length}");
    let units = sent.subject.encode_utf16().count() + 1 + sent.body.encode_utf16().count();
    assert!(units <= DISCORD_UNITS, "{units}");
    Ok(())
}


#[test]
fn a_body_of_exactly_the_limit_is_whole() -> TestResult {
    let more_room = "and 10 more: docker compose --profile passkey ps\n".len();
    let line_end = ": healthy again\n".len();
    let full = LONGEST_NAME + line_end;
    let room = BODY_CHARS - more_room;
    let names = room / full;
    let last = room - names * full - line_end;
    let list = |extra: usize| -> Vec<String> {
        (0..names)
            .map(|_| "a".repeat(LONGEST_NAME))
            .chain(std::iter::once("b".repeat(last + extra)))
            .collect()
    };
    let fits = message(&[], &list(0), false).ok_or("no message")?;
    assert!(!fits.body.contains("more"), "{}", fits.body);
    let over = message(&[], &list(1), false).ok_or("no message")?;
    assert!(
        over.body.ends_with("and 1 more: docker compose \\-\\-profile passkey ps"),
        "{}",
        over.body
    );
    Ok(())
}
