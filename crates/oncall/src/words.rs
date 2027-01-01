//! Every fixed text of a message about an alert, in French and in English: the reader is not a specialist.

use alert_meanings::model::Language;
use alerts::model::Severity;
use chrono::{DateTime, Utc};


/// A label ends with its colon and a space; `Seen...`, `Back`, `Held...` and `Since` hold the form of a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    StoredTitle,
    Time,
    Level,
    Tenant,
    Machine,
    Account,
    Action,
    NoWords,
    UnknownTime,
    SeenHour,
    SeenDay,
    Back,
    LateTitle,
    Held,
    HeldFrom,
    HeldToHour,
    HeldToDay,
    HeldForATime,
    Colon,
    MoreThan,
    OneLate,
    ManyLate,
    OneClosed,
    ManyClosed,
    OneOtherTitle,
    ManyOthersTitle,
    OneOther,
    ManyOthers,
    FromMachine,
    Since,
    ReadOther,
    ReadOthers,
}


/// The English text, then the French one.
pub fn both(text: Text) -> (&'static str, &'static str) {
    match text {
        Text::StoredTitle => ("Alert: ", "Alerte : "),
        Text::Time => ("Time: ", "Heure : "),
        Text::Level => ("Level: ", "Gravité : "),
        Text::Tenant => ("Tenant: ", "Espace : "),
        Text::Machine => ("Machine: ", "Machine : "),
        Text::Account => ("Account: ", "Compte : "),
        Text::Action => ("What to do: ", "À faire : "),
        Text::NoWords => (
            "Ostyr has no explanation for this alert. Open it in Ostyr: it shows the details.",
            "Ostyr n'a pas d'explication pour cette alerte. Ouvrez-la dans Ostyr : elle montre le détail.",
        ),
        Text::UnknownTime => ("unknown", "inconnue"),
        Text::SeenHour => ("seen at %H:%M UTC", "vu à %H:%M UTC"),
        Text::SeenDay => ("seen at %Y-%m-%d %H:%M UTC", "vu le %Y-%m-%d à %H:%M UTC"),
        Text::Back => ("Back to normal at %Y-%m-%d %H:%M UTC", "Retour à la normale le %Y-%m-%d à %H:%M UTC"),
        Text::LateTitle => ("Messages were late", "Des messages sont en retard"),
        Text::Held => ("Messages were held", "Messages retenus"),
        Text::HeldFrom => ("from %Y-%m-%d %H:%M UTC", "du %Y-%m-%d à %H:%M UTC"),
        Text::HeldToHour => ("to %H:%M UTC", "jusqu'à %H:%M UTC"),
        Text::HeldToDay => ("to %Y-%m-%d %H:%M UTC", "au %Y-%m-%d à %H:%M UTC"),
        Text::HeldForATime => ("for a time", "pendant un moment"),
        Text::Colon => (":", " :"),
        Text::MoreThan => ("more than", "plus de"),
        Text::OneLate => ("1 alert is late", "1 alerte en retard"),
        Text::ManyLate => ("alerts are late", "alertes en retard"),
        Text::OneClosed => ("1 was closed meanwhile", "1 fermée entre-temps"),
        Text::ManyClosed => ("were closed meanwhile", "fermées entre-temps"),
        Text::OneOtherTitle => ("other: ", "autre : "),
        Text::ManyOthersTitle => ("others: ", "autres : "),
        Text::OneOther => ("other alert of the same kind", "autre alerte du même genre"),
        Text::ManyOthers => ("other alerts of the same kind", "autres alertes du même genre"),
        Text::FromMachine => (" from this machine", " de cette machine"),
        Text::Since => ("since %Y-%m-%d %H:%M UTC", "depuis le %Y-%m-%d à %H:%M UTC"),
        Text::ReadOther => (
            "It has no message of its own, and it can be more serious or about another device: read it on the Alerts page.",
            "Elle n'a pas de message à elle, et elle peut être plus grave ou parler d'un autre appareil : lisez-la sur la page « Alertes ».",
        ),
        Text::ReadOthers => (
            "They have no message of their own, and one of them can be more serious or about another device: read them on the Alerts page.",
            "Elles n'ont pas de message à elles, et l'une d'elles peut être plus grave ou parler d'un autre appareil : lisez-les sur la page « Alertes ».",
        ),
    }
}


pub fn of_language(pair: (&'static str, &'static str), language: Language) -> &'static str {
    let (english, french) = pair;
    match language {
        Language::English => english,
        Language::French => french,
    }
}


pub fn word(text: Text, language: Language) -> &'static str {
    of_language(both(text), language)
}


pub fn moment(at: DateTime<Utc>, form: Text, language: Language) -> String {
    at.format(word(form, language)).to_string()
}


pub fn level_word(level: Severity, language: Language) -> &'static str {
    let pair = match level {
        Severity::Informational => ("information", "information"),
        Severity::Low => ("low", "faible"),
        Severity::Medium => ("medium", "moyenne"),
        Severity::High => ("high", "élevée"),
        Severity::Critical => ("critical", "critique"),
    };
    of_language(pair, language)
}
