use crate::limits::{DISCORD_BODY_LEN, SECONDS_PER_MINUTE};
use crate::model::Message;
use crate::render::escape_markdown;
use crate::stack_judge::file_record;
use crate::stack_model::{Cause, DiskView, Problem, StackView};


/// Last line of a message that names a problem: a restart can roll a migration back.
pub const BEFORE_RESTART: &str = "Before any restart, read \"starting and unhealthy after an upgrade\" in deploy/compose/README.md";


/// Body line of the first message of an installation, of a boot or of a new state file.
pub const STARTED_LINE: &str = "the watch has started: a new installation, a restart of the server or a new state file";


pub fn restarts_text(restarts: u64) -> String {
    match restarts {
        0 => String::new(),
        1 => String::from(", 1 restart"),
        _ => format!(", {restarts} restarts"),
    }
}


pub fn problem_line(problem: &Problem) -> String {
    let name = &problem.name;
    let minutes = problem.seconds / SECONDS_PER_MINUTE;
    let restarts = restarts_text(problem.restarts);
    match problem.cause {
        Cause::Unhealthy => format!("{name}: unhealthy for {minutes} min{restarts}"),
        Cause::NotSteady => format!("{name}: not steady for {minutes} min{restarts}"),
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
    disks
        .chain(files)
        .filter(|(name, _)| file_record(name) == problem.name)
        .find_map(|(_, detail)| detail.map(|text| format!("{line}, {text}")))
        .unwrap_or(line)
}


pub fn counted(count: usize, end: &str) -> String {
    if count == 1 {
        format!("Ostyr: 1 service is {end}")
    } else {
        format!("Ostyr: {count} services are {end}")
    }
}


pub fn subject_of(problems: usize, recovered: usize) -> String {
    if problems > 0 {
        counted(problems, "not healthy")
    } else if recovered > 0 {
        counted(recovered, "healthy again")
    } else {
        String::from("Ostyr: the watch of the platform services has started")
    }
}


pub fn more_line(count: usize) -> String {
    format!("and {count} more: docker compose --profile passkey ps")
}


/// Characters of a line and of its line break.
pub fn room_of(line: &str) -> usize {
    line.chars().count().saturating_add(1)
}


/// Whole lines only; the room of the count of the lines left out and of the last lines is kept free from the start.
pub fn body_of(items: &[String], last: &[&str]) -> String {
    let kept_free = last
        .iter()
        .fold(room_of(&more_line(items.len())), |room, line| room.saturating_add(room_of(line)));
    let budget = DISCORD_BODY_LEN.saturating_sub(kept_free);
    let shown: Vec<&str> = items
        .iter()
        .scan(0, |used: &mut usize, line| {
            *used = used.saturating_add(room_of(line));
            Some((*used, line.as_str()))
        })
        .take_while(|(used, _)| *used <= budget)
        .map(|(_, line)| line)
        .collect();
    let omitted = items.len().saturating_sub(shown.len());
    let more = (omitted > 0).then(|| more_line(omitted));
    shown
        .into_iter()
        .chain(more.as_deref())
        .chain(last.iter().copied())
        .collect::<Vec<_>>()
        .join("\n")
}


/// One message for one run, escaped for Discord; `None` when there is nothing to tell.
pub fn message(problems: &[Problem], recovered: &[String], started: bool) -> Option<Message> {
    let items: Vec<String> = problems
        .iter()
        .map(problem_line)
        .chain(recovered.iter().map(|name| format!("{name}: healthy again")))
        .collect();
    let last: Vec<&str> = started
        .then_some(STARTED_LINE)
        .into_iter()
        .chain((!problems.is_empty()).then_some(BEFORE_RESTART))
        .collect();
    (started || !items.is_empty()).then(|| Message {
        subject: escape_markdown(&subject_of(problems.len(), recovered.len())),
        body: escape_markdown(&body_of(&items, &last)),
    })
}
