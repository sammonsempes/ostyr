//! The exact words of the stack watch in both languages, its bound, and the commands that it tells the owner to type.

use crate::types::TestResult;
use alert_meanings::model::Language;
use oncall::model::Message;
use oncall::stack_docker::LIST_ARGUMENTS;
use oncall::stack_message::{journal_line, message};
use oncall::stack_model::{Cause, Problem, StackSettings, StackView};
use oncall::stack_words::{role_of, CONTAINER_PREFIX, FEEDS_SERVICE};


const SHIPPED: &str = include_str!("../../../../deploy/compose/config/stack-watch.yaml");


const TWELVE_MINUTES: u64 = 779;


const THIRTY_FIVE_MINUTES: u64 = 2_100;


const RESTARTS: u64 = 14;


const LONG_LIST: usize = 28;


const DISCORD_UNITS: usize = 2_000;


const BODY_CHARS: usize = 800;


const LONGEST_NAME: usize = 64;


const LEAST_LINES: usize = 3;


const SUBJECTS: usize = 9;


const EVERY_LANGUAGE: [Language; 2] = [Language::English, Language::French];


const UPDATED: &str = "Restart nothing if you have just updated Ostyr: the database may still be working.";


const UPDATED_FR: &str = "Ne redémarrez rien si vous venez de mettre Ostyr à jour : la base de données peut encore travailler.";


const STARTED: &str =
    "Ostyr now watches its own services and will write here if one fails. This message is normal after an installation or a restart of the server.";


const STARTED_FR: &str =
    "Ostyr surveille ses propres services et vous écrira ici si l'un d'eux tombe. Message normal après une installation ou un redémarrage du serveur.";


const LOG_FR: &str = "Dans deploy/compose, lisez son journal : sudo docker compose --profile passkey logs --tail 50 ";


const COMPOSE: &str = include_str!("../../../../deploy/compose/compose.yaml");


const CREATE_FR: &str = "Pour le démarrer, dans deploy/compose : sudo docker compose --profile passkey up -d --no-recreate ";


const START_FR: &str = "Libérez d'abord de la place si le disque est plein. Pour le démarrer : sudo docker start ";


const FEEDS_FR: &str = "Dans deploy/compose, lancez : sudo ./fetch-feeds.sh";


fn problem(name: &str, cause: Cause, seconds: u64, restarts: u64) -> Problem {
    Problem {
        name: name.to_string(),
        cause,
        seconds,
        restarts,
    }
}


fn failed(name: &str, cause: Cause) -> Problem {
    problem(name, cause, TWELVE_MINUTES, 0)
}


/// Without the escapes of Discord, as the owner reads it and copies it.
fn plain(text: &str) -> String {
    text.replace('\\', "")
}


fn told(problems: &[Problem], recovered: &[&str], started: bool, language: Language) -> Result<Message, Box<dyn std::error::Error>> {
    let names: Vec<String> = recovered.iter().map(|name| (*name).to_string()).collect();
    let sent = message(problems, &names, &[], started, language).ok_or("no message")?.message;
    Ok(Message {
        subject: plain(&sent.subject),
        body: plain(&sent.body),
    })
}


fn lines_of(problems: &[Problem], recovered: &[&str], started: bool, language: Language) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(told(problems, recovered, started, language)?
        .body
        .split('\n')
        .map(str::to_owned)
        .collect())
}


#[test]
fn nothing_to_tell_is_no_message() -> TestResult {
    assert_eq!(message(&[], &[], &[], false, Language::French), None);
    Ok(())
}


/// Every cause with its line in English, in French, and in the journal.
const CAUSES: [(&str, Cause, u64, u64, &str, &str, &str); 15] = [
    (
        "metricalerts",
        Cause::Unhealthy,
        TWELVE_MINUTES,
        0,
        "The search for attacks and failures (metricalerts): not working for 12 min",
        "La recherche d'attaques et de pannes (metricalerts) : en panne depuis 12 min",
        "metricalerts: unhealthy for 12 min",
    ),
    (
        "oncall",
        Cause::NotSteady,
        THIRTY_FIVE_MINUTES,
        RESTARTS,
        "Sending alerts to Discord (oncall): keeps restarting for 35 min, 14 restarts",
        "L'envoi des alertes sur Discord (oncall) : redémarre sans cesse depuis 35 min, 14 redémarrages",
        "oncall: not steady for 35 min, 14 restarts",
    ),
    (
        "relay",
        Cause::Unhealthy,
        TWELVE_MINUTES,
        1,
        "Reception from the watched machines (relay): not working for 12 min, 1 restart",
        "La réception des machines surveillées (relay) : en panne depuis 12 min, 1 redémarrage",
        "relay: unhealthy for 12 min, 1 restart",
    ),
    (
        "sla",
        Cause::NoContainer,
        THIRTY_FIVE_MINUTES,
        RESTARTS,
        "Availability tests (sla): stopped for 35 min",
        "Les tests de disponibilité (sla) : à l'arrêt depuis 35 min",
        "sla: no container for 35 min",
    ),
    (
        "certs",
        Cause::Stopped,
        THIRTY_FIVE_MINUTES,
        RESTARTS,
        "The certificate watch (certs): stopped for 35 min",
        "La surveillance des certificats (certs) : à l'arrêt depuis 35 min",
        "certs: not steady for 35 min, 14 restarts",
    ),
    (
        "stranger",
        Cause::Unhealthy,
        TWELVE_MINUTES,
        0,
        "stranger: not working for 12 min",
        "stranger : en panne depuis 12 min",
        "stranger: unhealthy for 12 min",
    ),
    (
        "(docker)",
        Cause::DockerUnread,
        TWELVE_MINUTES,
        0,
        "Ostyr cannot see its services for 12 min: is Docker running?",
        "Ostyr ne voit plus ses services depuis 12 min : Docker marche-t-il ?",
        "(docker): the state of the containers cannot be read for 12 min",
    ),
    (
        "(lines)",
        Cause::LinesRefused,
        TWELVE_MINUTES,
        0,
        "One service cannot be read for 12 min",
        "Un service ne peut pas être lu depuis 12 min",
        "(lines): a container line could not be read for 12 min",
    ),
    (
        "(settings)",
        Cause::SettingsRefused,
        THIRTY_FIVE_MINUTES,
        0,
        "config/stack-watch.yaml is refused for 35 min: the old settings are still used",
        "config/stack-watch.yaml est refusé depuis 35 min : les anciens réglages servent encore",
        "(settings): the settings file is refused for 35 min",
    ),
    (
        "(backup)",
        Cause::FileOld,
        THIRTY_FIVE_MINUTES,
        0,
        "(backup): last success too old for 35 min",
        "(backup) : dernier succès trop ancien depuis 35 min",
        "(backup): its last success has been too old for 35 min",
    ),
    (
        "(backup)",
        Cause::FileUnread,
        THIRTY_FIVE_MINUTES,
        0,
        "(backup): its file is absent or cannot be trusted for 35 min",
        "(backup) : son fichier manque ou n'est pas sûr depuis 35 min",
        "(backup): its file is absent or cannot be trusted for 35 min",
    ),
    (
        "(data)",
        Cause::DiskLow,
        TWELVE_MINUTES,
        0,
        "(data): disk nearly full for 12 min",
        "(data) : disque presque plein depuis 12 min",
        "(data): less free space than its limit for 12 min",
    ),
    (
        "(data)",
        Cause::DiskUnread,
        THIRTY_FIVE_MINUTES,
        0,
        "(data): free space cannot be read for 35 min",
        "(data) : place libre illisible depuis 35 min",
        "(data): its free space cannot be read for 35 min",
    ),
    (
        "(events)",
        Cause::EventsMaybeLost,
        TWELVE_MINUTES,
        0,
        "Events may not be stored since the disk was full (12 min)",
        "Des événements ne sont peut-être plus enregistrés depuis que le disque a été plein (12 min)",
        "(events): may not be stored since the disk was full, for 12 min",
    ),
    (
        "(events)",
        Cause::BusStopped,
        THIRTY_FIVE_MINUTES,
        0,
        "Events are not stored: nats is stopped and its restart did not work. \
         Ostyr tries to start it every minute once the disk has 3 GiB free (35 min)",
        "Les événements ne sont plus enregistrés : nats est à l'arrêt et son redémarrage a échoué. \
         Ostyr essaie de le démarrer chaque minute dès que le disque a 3 Gio libres (35 min)",
        "(events): nats is stopped, its restart did not work; a start is tried every minute once the disk has 3 GiB free (35 min)",
    ),
];


#[test]
fn every_cause_has_its_line_in_each_language_and_its_fixed_line_in_the_journal() -> TestResult {
    let nothing = StackView {
        docker: None,
        settings_refused: false,
        disks: Vec::new(),
        events: None,
        files: Vec::new(),
        ends: None,
    };
    for (name, cause, seconds, restarts, english, french, journal) in CAUSES {
        let one = [problem(name, cause, seconds, restarts)];
        assert_eq!(lines_of(&one, &[], false, Language::English)?.first().map(String::as_str), Some(english));
        assert_eq!(lines_of(&one, &[], false, Language::French)?.first().map(String::as_str), Some(french));
        let line = one.first().map(|told| journal_line(told, &nothing));
        assert_eq!(line.as_deref(), Some(journal));
    }
    Ok(())
}


#[test]
fn every_name_that_is_well_again_has_its_line() -> TestResult {
    let names = ["certs", "stranger", "(backup)", "(docker)", "(events)", "(lines)", "(settings)"];
    assert_eq!(
        lines_of(&[], &names, false, Language::English)?,
        [
            "The certificate watch (certs): works again",
            "stranger: works again",
            "(backup): back to normal",
            "Ostyr sees its services again",
            "nats was restarted: events are stored again",
            "Every service can be read again",
            "config/stack-watch.yaml is accepted again",
        ]
    );
    assert_eq!(
        lines_of(&[], &names, false, Language::French)?,
        [
            "La surveillance des certificats (certs) : marche de nouveau",
            "stranger : marche de nouveau",
            "(backup) : retour à la normale",
            "Ostyr voit de nouveau ses services",
            "nats a redémarré : les événements sont de nouveau enregistrés",
            "Tous les services peuvent de nouveau être lus",
            "config/stack-watch.yaml est de nouveau accepté",
        ]
    );
    Ok(())
}


#[test]
fn every_service_that_the_shipped_file_expects_has_a_role() -> TestResult {
    let settings: StackSettings = core_config::parse::parse_document(SHIPPED, "stack-watch.yaml")?;
    assert!(settings.expected.len() >= LONG_LIST);
    for name in &settings.expected {
        let (english, french) = role_of(name).ok_or_else(|| format!("{name} has no role"))?;
        assert!(!english.is_empty() && !french.is_empty() && english != french, "{name}");
    }
    assert_eq!(role_of("stranger"), None);
    assert_eq!(role_of("vuln"), Some(("The search for vulnerabilities", "La recherche de failles")));
    Ok(())
}


#[test]
fn the_subject_counts_services_and_points_apart() -> TestResult {
    let (web, sla) = (failed("web", Cause::Unhealthy), failed("sla", Cause::Stopped));
    let (disk, docker) = (failed("(data)", Cause::DiskLow), failed("(docker)", Cause::DockerUnread));
    let one = std::slice::from_ref(&web);
    let rows: [(&[Problem], &[&str], &str, &str); SUBJECTS] = [
        (one, &["sla"], "Ostyr: 1 service does not work", "Ostyr : 1 service en panne"),
        (
            &[web.clone(), sla.clone()],
            &[],
            "Ostyr: 2 services do not work",
            "Ostyr : 2 services en panne",
        ),
        (std::slice::from_ref(&docker), &[], "Ostyr: 1 point to look at", "Ostyr : 1 point à voir"),
        (
            &[docker.clone(), disk.clone()],
            &[],
            "Ostyr: 2 points to look at",
            "Ostyr : 2 points à voir",
        ),
        (
            &[disk.clone(), web.clone(), sla.clone()],
            &[],
            "Ostyr: 2 services do not work, 1 point to look at",
            "Ostyr : 2 services en panne, 1 point à voir",
        ),
        (&[], &["web"], "Ostyr: 1 service works again", "Ostyr : 1 service marche de nouveau"),
        (
            &[],
            &["web", "sla", "(data)"],
            "Ostyr: 2 services work again, 1 point back to normal",
            "Ostyr : 2 services marchent de nouveau, 1 point revenu à la normale",
        ),
        (
            &[],
            &["(data)", "(docker)"],
            "Ostyr: 2 points back to normal",
            "Ostyr : 2 points revenus à la normale",
        ),
        (&[], &[], "Ostyr watches its services", "Ostyr surveille ses services"),
    ];
    for (problems, recovered, english, french) in rows {
        assert_eq!(told(problems, recovered, true, Language::English)?.subject, english);
        assert_eq!(told(problems, recovered, true, Language::French)?.subject, french);
    }
    Ok(())
}


#[test]
fn the_first_message_says_that_nothing_is_wrong() -> TestResult {
    assert_eq!(told(&[], &[], true, Language::English)?.body, STARTED);
    assert_eq!(told(&[], &[], true, Language::French)?.body, STARTED_FR);
    Ok(())
}


#[test]
fn a_stopped_service_has_its_start_line_and_the_log_of_the_first_that_has_a_container() -> TestResult {
    let gone = failed("sla", Cause::NoContainer);
    let stopped = failed("certs", Cause::Stopped);
    let sick = failed("web", Cause::Unhealthy);
    let looping = failed("siem", Cause::NotSteady);
    let after = |problems: &[Problem]| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        Ok(lines_of(problems, &[], false, Language::French)?.split_off(problems.len()))
    };
    let updated = UPDATED_FR.to_owned();
    assert_eq!(after(std::slice::from_ref(&gone))?, [format!("{CREATE_FR}sla"), updated.clone()]);
    assert_eq!(
        after(std::slice::from_ref(&stopped))?,
        [format!("{START_FR}ostyr-certs-1"), updated.clone(), format!("{LOG_FR}certs")]
    );
    assert_eq!(after(&[sick.clone(), looping.clone()])?, [updated.clone(), format!("{LOG_FR}web")]);
    assert_eq!(
        after(&[gone.clone(), looping, stopped.clone()])?,
        [format!("{CREATE_FR}sla"), updated.clone(), format!("{LOG_FR}siem")]
    );
    assert_eq!(
        after(&[stopped, gone])?,
        [format!("{START_FR}ostyr-certs-1"), updated, format!("{LOG_FR}certs")]
    );
    assert_eq!(
        lines_of(&[failed("certs", Cause::Stopped)], &[], false, Language::English)?,
        [
            "The certificate watch (certs): stopped for 12 min",
            "Free some room first if the disk is full. To start it: sudo docker start ostyr-certs-1",
            UPDATED,
            "In deploy/compose, read its log: sudo docker compose --profile passkey logs --tail 50 certs",
        ]
    );
    assert_eq!(
        lines_of(&[failed("certs", Cause::NoContainer)], &[], false, Language::English)?,
        [
            "The certificate watch (certs): stopped for 12 min",
            "To start it, in deploy/compose: sudo docker compose --profile passkey up -d --no-recreate certs",
            UPDATED,
        ]
    );
    Ok(())
}


#[test]
fn a_container_is_named_only_for_a_service_of_the_known_list() -> TestResult {
    let settings: StackSettings = core_config::parse::parse_document(SHIPPED, "stack-watch.yaml")?;
    for name in settings.expected.iter().filter(|name| *name != FEEDS_SERVICE) {
        let body = told(&[failed(name, Cause::Stopped)], &[], false, Language::French)?.body;
        assert!(body.contains(&format!("\n{START_FR}ostyr-{name}-1\n")), "{body}");
        assert!(!body.contains("up -d"), "{body}");
    }
    for name in ["natsinit", "Postgres", "postgres-1", "x"] {
        let body = told(&[failed(name, Cause::Stopped)], &[], false, Language::French)?.body;
        assert!(body.contains(&format!("\n{CREATE_FR}{name}\n")), "{body}");
        assert!(!body.contains("docker start"), "{body}");
    }
    Ok(())
}


#[test]
fn compose_gives_the_containers_the_names_that_the_message_tells() -> TestResult {
    let project = CONTAINER_PREFIX.trim_end_matches('-');
    assert!(COMPOSE.starts_with(&format!("name: {project}\n")));
    assert!(LIST_ARGUMENTS.contains(&format!("label=com.docker.compose.project={project}").as_str()));
    for word in ["container_name:", "scale:", "replicas:"] {
        assert!(!COMPOSE.contains(word), "{word}");
    }
    Ok(())
}


#[test]
fn no_command_of_docker_when_no_service_is_told() -> TestResult {
    let points: Vec<Problem> = [
        Cause::DockerUnread,
        Cause::LinesRefused,
        Cause::SettingsRefused,
        Cause::FileOld,
        Cause::DiskLow,
    ]
    .into_iter()
    .zip(["(docker)", "(lines)", "(settings)", "(backup)", "(data)"])
    .map(|(cause, name)| failed(name, cause))
    .collect();
    let body = told(&points, &[], false, Language::French)?.body;
    assert_eq!(body.split('\n').count(), points.len());
    assert!(!body.contains("sudo"), "{body}");
    let many: Vec<Problem> = (0..LONG_LIST)
        .map(|i| failed(&format!("(disk-{i:02}-{})", "x".repeat(LONGEST_NAME)), Cause::DiskLow))
        .collect();
    let cut = lines_of(&many, &[], false, Language::French)?;
    let left = LONG_LIST - (cut.len() - 1);
    assert_eq!(cut.last(), Some(&format!("et {left} de plus")));
    Ok(())
}


#[test]
fn the_feeds_are_named_once_for_any_cause_of_their_service() -> TestResult {
    for cause in [Cause::Unhealthy, Cause::NotSteady, Cause::NoContainer, Cause::Stopped] {
        let body = told(&[failed("vuln", cause), failed("sla", Cause::Unhealthy)], &[], false, Language::French)?.body;
        assert_eq!(body.matches(FEEDS_FR).count(), 1, "{body}");
        assert!(!body.contains("docker start") && !body.contains("up -d"), "{body}");
    }
    let english = told(&[failed("vuln", Cause::NotSteady)], &[], false, Language::English)?.body;
    assert!(english.contains("\nIn deploy/compose, run: sudo ./fetch-feeds.sh\n"), "{english}");
    let healed = told(&[failed("sla", Cause::Unhealthy)], &["vuln"], false, Language::French)?.body;
    assert!(!healed.contains("fetch-feeds"), "{healed}");
    let both = told(
        &[failed("vuln", Cause::NoContainer), failed("sla", Cause::NoContainer)],
        &[],
        false,
        Language::French,
    )?
    .body;
    assert!(both.contains(&format!("\n{FEEDS_FR}\n{CREATE_FR}sla\n")), "{both}");
    Ok(())
}


#[test]
fn the_text_is_escaped_for_discord() -> TestResult {
    let names = [String::from("[x](https://e.example)")];
    let sent = message(&[failed("a_b", Cause::Unhealthy)], &names, &[], false, Language::French)
        .ok_or("no message")?
        .message;
    assert!(sent.body.starts_with("a\\_b : en panne"), "{}", sent.body);
    assert!(sent.body.contains("\\[x\\]\\(https://e\\.example\\) : marche"), "{}", sent.body);
    assert!(sent.body.contains("compose \\-\\-profile passkey logs"), "{}", sent.body);
    Ok(())
}


#[test]
fn every_service_down_at_the_start_leaves_three_lines_the_true_count_and_the_last_lines() -> TestResult {
    let settings: StackSettings = core_config::parse::parse_document(SHIPPED, "stack-watch.yaml")?;
    for language in EVERY_LANGUAGE {
        for turn in 0..settings.expected.len() {
            let mut names = settings.expected.clone();
            names.rotate_left(turn);
            let problems: Vec<Problem> = names
                .iter()
                .map(|name| problem(name, Cause::NotSteady, THIRTY_FIVE_MINUTES, RESTARTS))
                .collect();
            let sent = message(&problems, &[], &[], true, language).ok_or("no message")?.message;
            let body = plain(&sent.body);
            let lines: Vec<&str> = body.split('\n').collect();
            let (more, started, updated) = match language {
                Language::English => ("more: ", STARTED, UPDATED),
                Language::French => ("de plus : ", STARTED_FR, UPDATED_FR),
            };
            let shown = lines.iter().take_while(|line| !line.contains(more)).count();
            assert!(shown >= LEAST_LINES, "{body}");
            assert!(body.chars().count() <= BODY_CHARS, "{body}");
            let rest: Vec<&str> = lines.iter().skip(shown).copied().collect();
            let left = problems.len() - shown;
            assert!(
                rest.first().is_some_and(|line| line.contains(&format!(" {left} {more}sudo docker"))),
                "{body}"
            );
            assert_eq!(rest.get(1..LEAST_LINES), Some([started, updated].as_slice()));
            assert!(rest
                .last()
                .is_some_and(|line| line.ends_with(&format!("--tail 50 {}", names.first().map_or("", String::as_str)))));
            assert!(!body.contains("fetch-feeds") && rest.len() == LEAST_LINES + 1, "{body}");
            let units = sent.subject.encode_utf16().count() + 1 + sent.body.encode_utf16().count();
            assert!(units <= DISCORD_UNITS, "{units}");
        }
    }
    Ok(())
}


#[test]
fn a_body_of_exactly_the_limit_is_whole() -> TestResult {
    let more_room = "and 10 more: sudo docker compose --profile passkey ps\n".len();
    let line_end = ": works again\n".len();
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
    let fits = message(&[], &list(0), &[], false, Language::English).ok_or("no message")?.message;
    assert!(!fits.body.contains("more"), "{}", fits.body);
    let over = message(&[], &list(1), &[], false, Language::English).ok_or("no message")?.message;
    assert!(
        plain(&over.body).ends_with("\nand 1 more: sudo docker compose --profile passkey ps"),
        "{}",
        over.body
    );
    Ok(())
}


#[test]
fn a_hint_is_the_first_line_left_out_when_room_is_short() -> TestResult {
    let stopped = failed("sla", Cause::NoContainer);
    let with = |length: usize| -> Result<String, Box<dyn std::error::Error>> {
        let long = failed(&"x".repeat(length), Cause::NoContainer);
        Ok(told(&[stopped.clone(), long], &[], false, Language::English)?.body)
    };
    let fixed = with(0)?.chars().count() + "\nand 2 more: sudo docker compose --profile passkey ps".len();
    let most = BODY_CHARS - fixed - 1;
    assert!(with(most)?.contains("--no-recreate sla"));
    let short = with(most + 1)?;
    assert!(
        !short.contains("--no-recreate") && !short.contains(" more") && short.contains(UPDATED),
        "{short}"
    );
    Ok(())
}
