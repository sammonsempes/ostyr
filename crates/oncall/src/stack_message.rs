use crate::limits::{DISCORD_BODY_LEN, SECONDS_PER_MINUTE};
use crate::model::Message;
use crate::render::escape_markdown;
use crate::stack_judge::{file_record, ENDS_NAME};
use crate::stack_model::{Cause, DiskView, DueEnd, Notice, Problem, StackView};
use crate::stack_words::{
    create_line, end_text, is_point, log_line, more_text, problem_text, recovered_text, role_of, start_line, subject_text, AFTER_UPDATE, ENDS_LINE,
    FEEDS_LINE, FEEDS_SERVICE, STARTED,
};
use crate::types::Both;
use crate::words::of_language;
use alert_meanings::model::Language;


pub fn restarts_text(restarts: u64) -> String {
    match restarts {
        0 => String::new(),
        1 => String::from(", 1 restart"),
        _ => format!(", {restarts} restarts"),
    }
}


/// The line of the journal, whose words are read by programs and never change with the language.
pub fn problem_line(problem: &Problem) -> String {
    let name = &problem.name;
    let minutes = problem.seconds / SECONDS_PER_MINUTE;
    let restarts = restarts_text(problem.restarts);
    match problem.cause {
        Cause::Unhealthy => format!("{name}: unhealthy for {minutes} min{restarts}"),
        Cause::NotSteady | Cause::Stopped => format!("{name}: not steady for {minutes} min{restarts}"),
        Cause::NoContainer => format!("{name}: no container for {minutes} min"),
        Cause::DockerUnread => format!("{name}: the state of the containers cannot be read for {minutes} min"),
        Cause::LinesRefused => format!("{name}: a container line could not be read for {minutes} min"),
        Cause::FileOld => format!("{name}: its last success has been too old for {minutes} min"),
        Cause::FileUnread => format!("{name}: its file is absent or cannot be trusted for {minutes} min"),
        Cause::DiskLow => format!("{name}: less free space than its limit for {minutes} min"),
        Cause::DiskUnread => format!("{name}: its free space cannot be read for {minutes} min"),
        Cause::EventsMaybeLost => format!("{name}: may not be stored since the disk was full, for {minutes} min"),
        Cause::BusStopped => {
            format!("{name}: nats is stopped, its restart did not work; a start is tried every minute once the disk has 3 GiB free ({minutes} min)")
        }
        Cause::EndsUnread => format!("{name}: the end dates or some of them cannot be read for {minutes} min"),
        Cause::SettingsRefused => format!("{name}: the settings file is refused for {minutes} min"),
    }
}


pub fn disk_detail(disk: &DiskView) -> String {
    let limit = disk.min_free_bytes;
    match disk.free {
        Ok(free) => format!("{}: {free} bytes free, its limit is {limit}", disk.path),
        Err(fault) => format!("{}: {fault}", disk.path),
    }
}


/// The line of the journal: a disk or a file has its path and what was read there, and never in the message.
pub fn journal_line(problem: &Problem, view: &StackView) -> String {
    let line = problem_line(problem);
    let disks = view.disks.iter().map(|disk| (&disk.name, Some(disk_detail(disk))));
    let files = view
        .files
        .iter()
        .map(|file| (&file.name, file.fault.map(|fault| format!("{}: {fault}", file.path))));
    let ends = view
        .ends
        .iter()
        .map(|ends| (ENDS_NAME.to_owned(), ends.fault.map(|fault| format!("{}: {fault}", ends.path))));
    disks
        .chain(files)
        .map(|(name, detail)| (file_record(name), detail))
        .chain(ends)
        .filter(|(name, _)| *name == problem.name)
        .find_map(|(_, detail)| detail.map(|text| format!("{line}, {text}")))
        .unwrap_or(line)
}


/// Characters of a line and of its line break.
pub fn room_of(line: &str) -> usize {
    line.chars().count().saturating_add(1)
}


pub fn rooms_of(lines: &[String]) -> usize {
    lines.iter().fold(0, |room, line| room.saturating_add(room_of(line)))
}


/// Whole lines only, and how many; the room of `more` and of the last lines is kept free, and the hints come only when everything fits.
pub fn body_of(items: &[String], hints: &[String], last: &[String], more: impl Fn(usize) -> String) -> (String, usize) {
    let kept_free = rooms_of(last).saturating_add(room_of(&more(items.len())));
    let budget = DISCORD_BODY_LEN.saturating_sub(kept_free);
    let shown: Vec<String> = items
        .iter()
        .scan(0, |used: &mut usize, line| {
            *used = used.saturating_add(room_of(line));
            Some((*used, line))
        })
        .take_while(|(used, _)| *used <= budget)
        .map(|(_, line)| line.clone())
        .collect();
    let count = shown.len();
    let omitted = items.len().saturating_sub(count);
    let helped = rooms_of(items).saturating_add(rooms_of(hints)) <= budget;
    let text = shown
        .into_iter()
        .chain((omitted > 0).then(|| more(omitted)))
        .chain(hints.iter().filter(|_line| helped).cloned())
        .chain(last.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n");
    (text, count)
}


/// The first service told of one of these causes; the one of the feeds has a line of its own.
pub fn first_of(problems: &[Problem], causes: &[Cause]) -> Option<String> {
    problems
        .iter()
        .find(|problem| causes.contains(&problem.cause))
        .map(|problem| problem.name.clone())
}


/// The container is named only when it exists and its service is one that this version knows.
pub fn start_text(problem: &Problem, language: Language) -> String {
    let name = &problem.name;
    if problem.cause == Cause::Stopped && role_of(name).is_some() {
        start_line(name, language)
    } else {
        create_line(name, language)
    }
}


/// What to type for a service that waits for its feeds, then for one that is stopped.
pub fn hints_of(problems: &[Problem], language: Language) -> Vec<String> {
    let (feeds, others): (Vec<Problem>, Vec<Problem>) = problems.iter().cloned().partition(|problem| problem.name == FEEDS_SERVICE);
    let feeds_line = (!feeds.is_empty()).then(|| of_language(FEEDS_LINE, language).to_owned());
    let start = others
        .iter()
        .find(|problem| matches!(problem.cause, Cause::Stopped | Cause::NoContainer))
        .map(|problem| start_text(problem, language));
    feeds_line.into_iter().chain(start).collect()
}


/// The log is the one of the first problem that has a container.
pub fn last_of(problems: &[Problem], started: bool, language: Language) -> Vec<String> {
    let words = |both: Both| of_language(both, language).to_owned();
    let service = problems.iter().any(|problem| !is_point(&problem.name));
    let log = first_of(problems, &[Cause::Unhealthy, Cause::NotSteady, Cause::Stopped]).map(|name| log_line(&name, language));
    started
        .then(|| words(STARTED))
        .into_iter()
        .chain(service.then(|| words(AFTER_UPDATE)))
        .chain(log)
        .collect()
}


/// One message for one run, escaped for Discord; `None` when there is nothing to tell. The ends come last: they never take the room of a service.
pub fn message(problems: &[Problem], recovered: &[String], ends: &[DueEnd], started: bool, language: Language) -> Option<Notice> {
    let failed: Vec<&str> = problems.iter().map(|problem| problem.name.as_str()).collect();
    let well: Vec<&str> = recovered.iter().map(String::as_str).collect();
    let items: Vec<String> = problems
        .iter()
        .map(|problem| problem_text(problem, language))
        .chain(well.iter().map(|name| recovered_text(name, language)))
        .chain(ends.iter().map(|end| end_text(end, language)))
        .collect();
    let command = failed.iter().chain(&well).any(|name| !is_point(name));
    let more = |count: usize| more_text(count, command, language);
    let pointer = (!ends.is_empty()).then(|| of_language(ENDS_LINE, language).to_owned());
    let (last_pointer, hint_pointer) = if problems.is_empty() { (pointer, None) } else { (None, pointer) };
    let hints: Vec<String> = hints_of(problems, language).into_iter().chain(hint_pointer).collect();
    let last: Vec<String> = last_of(problems, started, language).into_iter().chain(last_pointer).collect();
    let (body, shown) = body_of(&items, &hints, &last, more);
    (started || !items.is_empty()).then(|| Notice {
        message: Message {
            subject: escape_markdown(&subject_text(&failed, &well, ends.len(), language)),
            body: escape_markdown(&body),
        },
        ends: shown.saturating_sub(failed.len().saturating_add(well.len())),
    })
}
