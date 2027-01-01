//! The words of the messages about Ostyr's own services, in both languages. The journal keeps its own fixed words.

use crate::limits::SECONDS_PER_MINUTE;
use crate::stack_ends::{OTHERS, UNREADABLE};
use crate::stack_judge::{DOCKER_NAME, ENDS_NAME, EVENTS_NAME, LINES_NAME, SETTINGS_NAME};
use crate::stack_model::{Cause, DueEnd, Problem};
use crate::types::Both;
use crate::words::of_language;
use alert_meanings::model::Language;


/// The service that stays down until its feeds were fetched once.
pub const FEEDS_SERVICE: &str = "vuln";


/// What a service of the project does for the owner; `None` for a name this version does not know.
pub fn role_of(name: &str) -> Option<Both> {
    match name {
        "postgres" | "clickhouse" | "nats" => Some(("Ostyr's storage", "Le stockage d'Ostyr")),
        "platform" | "web" => Some(("Ostyr's pages", "Les pages d'Ostyr")),
        "zitadel" | "passkeyenrol" => Some(("User sign-in", "La connexion des utilisateurs")),
        "gateway" | "relay" => Some(("Reception from the watched machines", "La réception des machines surveillées")),
        "siem" | "metrics" => Some(("Storage of events and measurements", "L'enregistrement des événements et des mesures")),
        "detection" | "metricalerts" | "hunt" => Some(("The search for attacks and failures", "La recherche d'attaques et de pannes")),
        "oncall" => Some(("Sending alerts to Discord", "L'envoi des alertes sur Discord")),
        "waf" | "wafapply" | "waflogkeep" | "wafownlogkeep" | "crowdsec" => Some(("Protection of the web pages", "La protection des pages web")),
        FEEDS_SERVICE => Some(("The search for vulnerabilities", "La recherche de failles")),
        "intel" => Some((
            "The search for contacts with dangerous addresses",
            "La recherche de contacts avec des adresses dangereuses",
        )),
        "certs" => Some(("The certificate watch", "La surveillance des certificats")),
        "synthetic" | "statuspage" | "sla" => Some(("Availability tests", "Les tests de disponibilité")),
        "playbooks" | "grc" | "attackpaths" => Some(("Reports (no effect on alerts)", "Les rapports (sans effet sur les alertes)")),
        _ => None,
    }
}


/// The role, then the name between parentheses; an unknown name alone.
pub fn service_text(name: &str, language: Language) -> String {
    role_of(name).map_or_else(|| name.to_owned(), |role| format!("{} ({name})", of_language(role, language)))
}


/// A file, a disk and the reserved names are in parentheses, which the grammar of a service refuses.
pub fn is_point(name: &str) -> bool {
    name.starts_with('(')
}


/// `one` for 1, else the number and `many`.
pub fn how_many(count: usize, one: Both, many: Both, language: Language) -> String {
    if count == 1 {
        of_language(one, language).to_owned()
    } else {
        format!("{count} {}", of_language(many, language))
    }
}


pub fn restarts_words(restarts: u64, language: Language) -> String {
    match restarts {
        0 => String::new(),
        1 => of_language((", 1 restart", ", 1 redémarrage"), language).to_owned(),
        _ => format!(", {restarts} {}", of_language(("restarts", "redémarrages"), language)),
    }
}


/// What the time of a problem comes after, and what comes after it.
pub fn cause_words(cause: Cause) -> (Both, Both) {
    let minutes = (" min", " min");
    match cause {
        Cause::Unhealthy => ((": not working for ", " : en panne depuis "), minutes),
        Cause::NotSteady => ((": keeps restarting for ", " : redémarre sans cesse depuis "), minutes),
        Cause::NoContainer | Cause::Stopped => ((": stopped for ", " : à l'arrêt depuis "), minutes),
        Cause::DockerUnread => (
            ("Ostyr cannot see its services for ", "Ostyr ne voit plus ses services depuis "),
            (" min: is Docker running?", " min : Docker marche-t-il ?"),
        ),
        Cause::LinesRefused => (
            ("One service cannot be read for ", "Un service ne peut pas être lu depuis "),
            minutes,
        ),
        Cause::SettingsRefused => (
            ("config/stack-watch.yaml is refused for ", "config/stack-watch.yaml est refusé depuis "),
            (" min: the old settings are still used", " min : les anciens réglages servent encore"),
        ),
        Cause::FileOld => ((": last success too old for ", " : dernier succès trop ancien depuis "), minutes),
        Cause::FileUnread => (
            (": its file is absent or cannot be trusted for ", " : son fichier manque ou n'est pas sûr depuis "),
            minutes,
        ),
        Cause::DiskLow => ((": disk nearly full for ", " : disque presque plein depuis "), minutes),
        Cause::DiskUnread => ((": free space cannot be read for ", " : place libre illisible depuis "), minutes),
        Cause::EventsMaybeLost => (
            (
                "Events may not be stored since the disk was full (",
                "Des événements ne sont peut-être plus enregistrés depuis que le disque a été plein (",
            ),
            (" min)", " min)"),
        ),
        Cause::EndsUnread => (
            (
                "Some end dates of certificates and keys cannot be read for ",
                "Des dates de fin de certificats et de clés sont illisibles depuis ",
            ),
            minutes,
        ),
        Cause::BusStopped => (
            (
                "Events are not stored: nats is stopped and its restart did not work. Ostyr tries to start it every minute once the disk has 3 GiB free (",
                "Les événements ne sont plus enregistrés : nats est à l'arrêt et son redémarrage a échoué. \
                 Ostyr essaie de le démarrer chaque minute dès que le disque a 3 Gio libres (",
            ),
            (" min)", " min)"),
        ),
    }
}


pub fn problem_text(problem: &Problem, language: Language) -> String {
    let (before, after) = cause_words(problem.cause);
    let named = match problem.cause {
        Cause::DockerUnread | Cause::LinesRefused | Cause::SettingsRefused | Cause::EventsMaybeLost | Cause::BusStopped | Cause::EndsUnread => {
            String::new()
        }
        _ => service_text(&problem.name, language),
    };
    let restarts = match problem.cause {
        Cause::Unhealthy | Cause::NotSteady => restarts_words(problem.restarts, language),
        _ => String::new(),
    };
    let minutes = problem.seconds / SECONDS_PER_MINUTE;
    format!(
        "{named}{}{minutes}{}{restarts}",
        of_language(before, language),
        of_language(after, language)
    )
}


/// The line of a name that is well again.
pub fn recovered_text(name: &str, language: Language) -> String {
    let words = |both: Both| of_language(both, language).to_owned();
    match name {
        DOCKER_NAME => words(("Ostyr sees its services again", "Ostyr voit de nouveau ses services")),
        EVENTS_NAME => words((
            "nats was restarted: events are stored again",
            "nats a redémarré : les événements sont de nouveau enregistrés",
        )),
        ENDS_NAME => words(("Every end date can be read again", "Toutes les dates de fin peuvent de nouveau être lues")),
        LINES_NAME => words(("Every service can be read again", "Tous les services peuvent de nouveau être lus")),
        SETTINGS_NAME => words((
            "config/stack-watch.yaml is accepted again",
            "config/stack-watch.yaml est de nouveau accepté",
        )),
        _ if is_point(name) => format!("{name}{}", words((": back to normal", " : retour à la normale"))),
        _ => format!("{}{}", service_text(name, language), words((": works again", " : marche de nouveau"))),
    }
}


/// How many names of each kind, a kind without a name left out.
pub fn count_text(names: &[&str], service: (Both, Both), point: (Both, Both), language: Language) -> String {
    let points = names.iter().filter(|name| is_point(name)).count();
    [(names.len().saturating_sub(points), service), (points, point)]
        .into_iter()
        .filter(|(count, _words)| *count > 0)
        .map(|(count, (one, many))| how_many(count, one, many, language))
        .collect::<Vec<_>>()
        .join(", ")
}


/// One line for one end date. The last day is counted from this minute, so it can end today or tomorrow.
pub fn end_text(end: &DueEnd, language: Language) -> String {
    let name = if end.name == OTHERS {
        of_language(("The first of the others", "Le premier des autres"), language)
    } else {
        &end.name
    };
    match (end.name.strip_prefix(UNREADABLE), end.days, language) {
        (Some(source), _, Language::English) => format!("{source}: its end date cannot be read"),
        (Some(source), _, Language::French) => format!("{source} : sa date de fin est illisible"),
        (None, 0, _) => format!("{name}{}", of_language((" has ended", " a expiré"), language)),
        (None, 1, _) => format!(
            "{name}{}",
            of_language((" ends tomorrow at the latest", " expire demain au plus tard"), language)
        ),
        (None, days, Language::English) => format!("{name} ends in {days} days"),
        (None, days, Language::French) => format!("{name} expire dans {days} jours"),
    }
}


/// Where the owner reads what to do; the message gives no advice of its own.
pub const ENDS_LINE: Both = (
    "What to do: deploy/compose/README.md, section \"What ends, and when\"",
    "Que faire : deploy/compose/README.md, partie \"What ends, and when\"",
);


/// The problems first, the names that are well again only when there is none, then the end dates.
pub fn subject_text(problems: &[&str], recovered: &[&str], ends: usize, language: Language) -> String {
    let names = if !problems.is_empty() {
        let service = (
            ("1 service does not work", "1 service en panne"),
            ("services do not work", "services en panne"),
        );
        let point = (("1 point to look at", "1 point à voir"), ("points to look at", "points à voir"));
        count_text(problems, service, point, language)
    } else {
        let service = (
            ("1 service works again", "1 service marche de nouveau"),
            ("services work again", "services marchent de nouveau"),
        );
        let point = (
            ("1 point back to normal", "1 point revenu à la normale"),
            ("points back to normal", "points revenus à la normale"),
        );
        count_text(recovered, service, point, language)
    };
    let one = ("1 end date to look at", "1 date de fin à voir");
    let many = ("end dates to look at", "dates de fin à voir");
    let told = [names, if ends > 0 { how_many(ends, one, many, language) } else { String::new() }]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    if told.is_empty() {
        of_language(("Ostyr watches its services", "Ostyr surveille ses services"), language).to_owned()
    } else {
        format!("{}{told}", of_language(("Ostyr: ", "Ostyr : "), language))
    }
}


/// The first message of an installation, of a boot or of a new state file.
pub const STARTED: Both = (
    "Ostyr now watches its own services and will write here if one fails. This message is normal after an installation or a restart of the server.",
    "Ostyr surveille ses propres services et vous écrira ici si l'un d'eux tombe. Message normal après une installation ou un redémarrage du serveur.",
);


/// A restart can roll a migration back.
pub const AFTER_UPDATE: Both = (
    "Restart nothing if you have just updated Ostyr: the database may still be working.",
    "Ne redémarrez rien si vous venez de mettre Ostyr à jour : la base de données peut encore travailler.",
);


pub fn log_line(name: &str, language: Language) -> String {
    let before = of_language(
        ("In deploy/compose, read its log: ", "Dans deploy/compose, lisez son journal : "),
        language,
    );
    format!("{before}sudo docker compose --profile passkey logs --tail 50 {name}")
}


/// Compose names a container `<project>-<service>-<number>`; no service of the project is scaled.
pub const CONTAINER_PREFIX: &str = "ostyr-";


pub const CONTAINER_SUFFIX: &str = "-1";


/// `docker start` reads the real state, `up -d` a list that a full disk leaves wrong; it leaves a running container alone.
pub fn start_line(name: &str, language: Language) -> String {
    let before = of_language(
        (
            "Free some room first if the disk is full. To start it: ",
            "Libérez d'abord de la place si le disque est plein. Pour le démarrer : ",
        ),
        language,
    );
    format!("{before}sudo docker start {CONTAINER_PREFIX}{name}{CONTAINER_SUFFIX}")
}


/// `--no-recreate` leaves alone the containers whose settings moved.
pub fn create_line(name: &str, language: Language) -> String {
    let before = of_language(("To start it, in deploy/compose: ", "Pour le démarrer, dans deploy/compose : "), language);
    format!("{before}sudo docker compose --profile passkey up -d --no-recreate {name}")
}


pub const FEEDS_LINE: Both = (
    "In deploy/compose, run: sudo ./fetch-feeds.sh",
    "Dans deploy/compose, lancez : sudo ./fetch-feeds.sh",
);


/// The command only when a service is told: without Docker it answers nothing.
pub fn more_text(count: usize, command: bool, language: Language) -> String {
    let line = match language {
        Language::English => format!("and {count} more"),
        Language::French => format!("et {count} de plus"),
    };
    if command {
        format!("{line}{}sudo docker compose --profile passkey ps", of_language((": ", " : "), language))
    } else {
        line
    }
}
