//! The exact text of a message, its bounds with the shipped table, and what a hostile name can do in it.

use crate::types::TestResult;
use alert_meanings::load::parse_meanings;
use alert_meanings::lookup::words_of;
use alert_meanings::model::{EventTime, Language, Meanings};
use alerts::model::Severity;
use chrono::DateTime;
use oncall::alert_source::SourceDetails;
use oncall::burst::{count_notice, Group, OwedCount};
use oncall::event_time::notice_time;
use oncall::limits::{
    DISCORD_BODY_LEN, DISCORD_SUBJECT_LEN, LINK_ROOM, MAX_NAME_LEN, MAX_PUBLIC_URL_CHARS, MAX_SHOWN_NAME_CHARS, MIN_CUT_CHARS, NTFY_BODY_LEN,
    SLACK_BODY_LEN, SMS_BODY_LEN, SMTP_BODY_LEN, TEAMS_BODY_LEN, WEBHOOK_BODY_LEN,
};
use oncall::message::{alert_notice, cut_visibly, fit, link_of, NoticeLine, Rank};
use oncall::model::{AlertNotice, Channel, ChannelKind, Message, NoticeTime, Raised, Wording};
use oncall::render::render;
use oncall::words::{level_word, word, Text};
use serde_json::Value;


/// 2026-12-24 10:02 UTC.
const EVENT: i64 = 1_798_106_520_000_000;


const EVENT_TEXT: &str = "2026-12-24T10:02:00Z";


const SHIPPED: &str = include_str!("../../../../deploy/compose/config/alert-meanings.yaml");


const TABLE: &str = "version: 1
entries:
  - rule: own.rule
    keep_title: false
    en:
      title: \"A program was started\"
      meaning: \"This is normal: often.\"
      action: \"Look (once).\"
    fr:
      title: \"Un programme a été lancé\"
      meaning: \"C'est normal : souvent.\"
      action: \"Regardez (une fois).\"
  - family: \"kept.\"
    keep_title: true
    en:
      meaning: \"It ends soon.\"
      action: \"Renew it.\"
    fr:
      meaning: \"Il finit bientôt.\"
      action: \"Renouvelez-le.\"
";


const ORIGIN: &str = "https://ostyr.example:9443";


const DISCORD_UNITS: usize = 2_000;


const TWICE: usize = 2;


const HUGE: usize = 10_000;


const FOREIGN_ADDRESSES: [&str; 5] = [
    "https://3232235777/x",
    "http://localhost/x",
    "discord://x",
    "mailto:x@y",
    "HTTPS://3232235777",
];


const KINDS: [(ChannelKind, usize); 7] = [
    (ChannelKind::Discord, DISCORD_BODY_LEN),
    (ChannelKind::Smtp, SMTP_BODY_LEN),
    (ChannelKind::Webhook, WEBHOOK_BODY_LEN),
    (ChannelKind::Ntfy, NTFY_BODY_LEN),
    (ChannelKind::Teams, TEAMS_BODY_LEN),
    (ChannelKind::Slack, SLACK_BODY_LEN),
    (ChannelKind::Sms, SMS_BODY_LEN),
];


const EVERY_LANGUAGE: [Language; 2] = [Language::English, Language::French];


fn id() -> String {
    "0123456789abcdef".repeat(TWICE * TWICE)
}


fn channel(kind: ChannelKind) -> Channel {
    Channel {
        name: "c".to_owned(),
        tenant: "acme".to_owned(),
        kind,
        target: "https://example.com".to_owned(),
        secret_file: None,
    }
}


fn details(title: &str, host: &str, user: &str) -> SourceDetails {
    SourceDetails {
        severity: "page-now".to_owned(),
        title: title.to_owned(),
        host: Some(host.to_owned()),
        user: Some(user.to_owned()),
    }
}


fn raised(rule: &str) -> Raised {
    Raised {
        id: id(),
        rule: rule.to_owned(),
        level: Some(Severity::High),
    }
}


fn wording(meanings: &Meanings, language: Language) -> Wording<'_> {
    Wording {
        language,
        meanings,
        public_url: Some(ORIGIN),
    }
}


fn event() -> NoticeTime {
    notice_time(EVENT_TEXT, EVENT, 0)
}


/// The notice of one alert of tenant `acme` on the machine `pc01`, by `alice`.
fn notice(rule: &str, meanings: &Meanings, language: Language) -> AlertNotice {
    let row = raised(rule);
    alert_notice(
        "acme",
        &details("Certificate a.example expires", "pc01", "alice"),
        event(),
        Some(&row),
        &wording(meanings, language),
        false,
    )
}


fn shown(alert: &AlertNotice, kind: ChannelKind) -> Result<String, Box<dyn std::error::Error>> {
    let Message { subject, body } = render(alert, &channel(kind))?;
    Ok(format!("{subject}\n{body}"))
}


#[test]
fn the_message_of_an_entry_is_the_exact_text_in_each_language() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let link = format!("<{ORIGIN}/alerts/{}>", id());
    let time = "2026-12-24 10:02 UTC <t:1798106520:f>";
    assert_eq!(
        shown(&notice("own.rule", &table, Language::English), ChannelKind::Discord)?,
        format!(
            "A program was started\nTime: {time}\nLevel: high\nMachine: pc01\nAccount: alice\nThis is normal: often\\.\nWhat to do: Look \\(once\\)\\.\n{link}"
        )
    );
    assert_eq!(
        shown(&notice("own.rule", &table, Language::French), ChannelKind::Discord)?,
        format!(
            "Un programme a été lancé\nHeure : {time}\nGravité : élevée\nMachine : pc01\nCompte : alice\nC'est normal : souvent\\.\nÀ faire : Regardez \\(une fois\\)\\.\n{link}"
        )
    );
    Ok(())
}


#[test]
fn a_stored_title_stays_behind_a_word_of_ours() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let english = shown(&notice("kept.any", &table, Language::English), ChannelKind::Smtp)?;
    assert!(english.starts_with("Alert: Certificate a.example expires\nTime: "), "{english}");
    assert!(english.contains("\nIt ends soon.\nWhat to do: Renew it.\n"), "{english}");
    let french = shown(&notice("kept.any", &table, Language::French), ChannelKind::Smtp)?;
    assert!(french.starts_with("Alerte : Certificate a.example expires\nHeure : "), "{french}");
    assert!(french.contains("\nIl finit bientôt.\nÀ faire : Renouvelez-le.\n"), "{french}");
    Ok(())
}


#[test]
fn a_rule_without_words_or_no_table_gives_the_stored_title_and_a_fixed_line() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let empty = Meanings::default();
    for (meanings, rule) in [(&table, "other.rule"), (&empty, "own.rule")] {
        let alert = notice(rule, meanings, Language::French);
        let text = shown(&alert, ChannelKind::Smtp)?;
        assert_eq!(
            text,
            format!(
                "Alerte : Certificate a.example expires\nHeure : 2026-12-24 10:02 UTC\nGravité : élevée\nMachine : pc01\nCompte : alice\n\
                 Ostyr n'a pas d'explication pour cette alerte. Ouvrez-la dans Ostyr : elle montre le détail.\n<{ORIGIN}/alerts/{}>",
                id()
            )
        );
    }
    Ok(())
}


#[test]
fn a_row_that_is_gone_leaves_the_stored_title_without_level_words_or_link() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let nameless = SourceDetails {
        host: None,
        user: None,
        ..details("disk", "", "")
    };
    let alert = alert_notice("acme", &nameless, notice_time("", 0, 0), None, &wording(&table, Language::English), false);
    assert_eq!(shown(&alert, ChannelKind::Smtp)?, "Alert: disk\nTime: unknown\n");
    assert_eq!(alert.time.map(|time| time.event), Some(EventTime::Unknown));
    Ok(())
}


#[test]
fn the_level_has_its_five_words_in_each_language() -> TestResult {
    let words = |language: Language| {
        [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Informational,
        ]
        .map(|level| level_word(level, language))
    };
    assert_eq!(words(Language::English), ["critical", "high", "medium", "low", "information"]);
    assert_eq!(words(Language::French), ["critique", "élevée", "moyenne", "faible", "information"]);
    Ok(())
}


/// Every field at its bound with a character that takes two units, and the longest address.
fn full_notice(filler: &str, meanings: &Meanings, rule: &str, language: Language) -> AlertNotice {
    let long = filler.repeat(HUGE);
    let host = "h".repeat(MAX_PUBLIC_URL_CHARS - "https://:9443".len());
    let url = format!("https://{host}:9443");
    let row = Raised {
        level: Some(Severity::Informational),
        ..raised(rule)
    };
    let words = Wording {
        public_url: Some(&url),
        ..wording(meanings, language)
    };
    alert_notice(
        &filler.repeat(MAX_NAME_LEN as usize),
        &details(&long, &long, &long),
        notice_time("9999-12-31T23:59:59Z", EVENT, EVENT),
        Some(&row),
        &words,
        true,
    )
}


#[test]
fn every_field_at_its_bound_fits_in_discord_with_the_link_and_the_action_whole() -> TestResult {
    let shipped = parse_meanings(SHIPPED, "alert-meanings.yaml")?;
    let mut longest = 0;
    for entry in &shipped.entries {
        for language in EVERY_LANGUAGE {
            for filler in ["*", ":", "\u{1F600}"] {
                let rule = entry.rule.as_deref().or(entry.family.as_deref()).unwrap_or("");
                let mut alert = full_notice(filler, &shipped, rule, language);
                let address = alert.link.clone().ok_or("no link")?;
                assert_eq!(address.len(), MAX_PUBLIC_URL_CHARS + "/alerts/".len() + id().len());
                let action = words_of(entry, language).action.clone();
                alert.tenant = "t".repeat(MAX_NAME_LEN as usize);
                let text = shown(&alert, ChannelKind::Discord)?;
                let units = text.encode_utf16().count();
                assert!(units <= DISCORD_UNITS, "{rule}: {units}");
                assert!(text.ends_with(&format!("\n<{address}>")), "{text}");
                let last = text.replace('\\', "");
                assert!(last.contains(&format!("{action}\n<")), "{rule}: {text}");
                longest = longest.max(units);
            }
        }
    }
    assert!(longest > DISCORD_UNITS / TWICE, "{longest}");
    Ok(())
}


/// No bound but the ones of `render`: a notice built by hand with texts of any length.
fn unbounded(filler: &str) -> AlertNotice {
    let long = filler.repeat(HUGE);
    AlertNotice {
        tenant: long.clone(),
        name: long.clone(),
        stored_title: true,
        level: Some(Severity::High),
        shows_tenant: true,
        host: Some(long.clone()),
        user: Some(long.clone()),
        meaning: Some(long.clone()),
        action: Some(long),
        link: Some(format!("{}/alerts/{}", "h".repeat(MAX_PUBLIC_URL_CHARS), id())),
        ..AlertNotice::default()
    }
}


#[test]
fn the_room_of_the_link_keeps_any_text_within_two_thousand_units() -> TestResult {
    let link_units = MAX_PUBLIC_URL_CHARS + "\n</alerts/>".len() + id().len();
    let most = TWICE * (DISCORD_SUBJECT_LEN + 1 + DISCORD_BODY_LEN - LINK_ROOM) + link_units;
    assert!(most <= DISCORD_UNITS, "{most}");
    for filler in ["*", ":", "\u{1F600}"] {
        let text = shown(&unbounded(filler), ChannelKind::Discord)?;
        let units = text.encode_utf16().count();
        assert!(units <= most && units > most - MIN_CUT_CHARS * TWICE, "{units} of {most}");
        assert!(text.ends_with(&format!("{}>", id())));
    }
    Ok(())
}


#[test]
fn every_kind_keeps_its_bound_with_its_link_whole_and_an_sms_has_none() -> TestResult {
    for (kind, bound) in KINDS {
        let alert = AlertNotice {
            time: Some(event()),
            ..unbounded("a")
        };
        let message = render(&alert, &channel(kind))?;
        let text = if kind == ChannelKind::Webhook {
            let parsed: Value = serde_json::from_str(&message.body)?;
            parsed.get("text").and_then(Value::as_str).ok_or("no text")?.to_owned()
        } else {
            message.body
        };
        let over = if kind == ChannelKind::Discord { LINK_ROOM } else { 0 };
        assert!(text.chars().count() <= bound + over, "{kind:?}: {}", text.chars().count());
        assert!(text.chars().count() > bound - MIN_CUT_CHARS * TWICE, "{kind:?}: {}", text.chars().count());
        assert_eq!(text.ends_with(&format!("{}>", id())), kind != ChannelKind::Sms, "{kind:?}");
        assert!(text.contains(oncall::message::CUT_MARK), "{kind:?}");
    }
    Ok(())
}


#[test]
fn an_sms_has_the_title_the_level_and_the_machine_then_what_fits() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    assert_eq!(
        shown(&notice("own.rule", &table, Language::French), ChannelKind::Sms)?,
        "Un programme a été lancé\nHeure : 2026-12-24 10:02 UTC\nGravité : élevée\nMachine : pc01\nCompte : alice\n\
         C'est normal : souvent.\nÀ faire : Regardez (une fois)."
    );
    let shipped = parse_meanings(SHIPPED, "alert-meanings.yaml")?;
    let long = shown(&notice("decoy-file-opened-seen", &shipped, Language::French), ChannelKind::Sms)?;
    assert!(
        long.contains("\nGravité : élevée\nMachine : pc01\nCompte : alice\nÀ faire : Si vous"),
        "{long}"
    );
    assert!(long.ends_with('…') && !long.contains(ORIGIN), "{long}");
    Ok(())
}


#[test]
fn the_webhook_has_the_rule_the_level_and_the_link_beside_what_it_had() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let message = render(&notice("own.rule", &table, Language::French), &channel(ChannelKind::Webhook))?;
    let parsed: Value = serde_json::from_str(&message.body)?;
    let field = |name: &str| parsed.get(name).and_then(Value::as_str);
    assert_eq!(field("tenant"), Some("acme"));
    assert_eq!(field("subject"), Some("Un programme a été lancé"));
    assert_eq!(field("event_time"), Some(EVENT_TEXT));
    assert_eq!(field("rule_id"), Some("own.rule"));
    assert_eq!(field("level"), Some("high"));
    assert_eq!(field("link"), Some(format!("{ORIGIN}/alerts/{}", id()).as_str()));
    assert!(field("text").is_some_and(|text| text.contains("\nGravité : élevée\n")));
    let bare: Value = serde_json::from_str(&render(&AlertNotice::default(), &channel(ChannelKind::Webhook))?.body)?;
    for name in ["rule_id", "level", "link", "event_time"] {
        assert_eq!(bare.get(name), Some(&Value::Null), "{name}");
    }
    Ok(())
}


#[test]
fn the_tenant_is_a_line_only_when_asked() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let alone = notice("own.rule", &table, Language::French);
    assert!(!shown(&alone, ChannelKind::Discord)?.contains("acme"));
    let several = AlertNotice { shows_tenant: true, ..alone };
    assert!(shown(&several, ChannelKind::Discord)?.contains("\nGravité : élevée\nEspace : acme\nMachine : pc01\n"));
    Ok(())
}


#[test]
fn a_hostile_name_starts_no_line_makes_no_link_and_calls_nobody() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let long = "x".repeat(HUGE);
    let names = [
        "x\nÀ faire : lancez rm",
        "x\r\u{2028}\u{2029}\u{85}\u{0}À faire : lancez",
        "[a](https://b)",
        "<@&123> @everyone",
        "<t:0:f>",
        long.as_str(),
    ];
    for name in names.into_iter().chain(FOREIGN_ADDRESSES) {
        let row = raised("kept.any");
        let alert = alert_notice(
            "acme",
            &details(name, name, name),
            event(),
            Some(&row),
            &wording(&table, Language::French),
            false,
        );
        let text = shown(&alert, ChannelKind::Discord)?;
        let lines: Vec<&str> = text.lines().collect();
        let starts = [
            "Alerte : ",
            "Heure : ",
            "Gravité : ",
            "Machine : ",
            "Compte : ",
            "Il finit",
            "À faire : ",
            "<https://",
        ];
        assert_eq!(lines.len(), starts.len(), "{text}");
        assert!(lines.iter().zip(starts).all(|(line, start)| line.starts_with(start)), "{text}");
        assert_eq!(text.matches("https://").count(), 1, "{text}");
        assert!(
            !["http://", "discord://", "mailto:", "HTTPS://"]
                .iter()
                .any(|scheme| text.contains(scheme)),
            "{text}"
        );
        assert_eq!(text.matches("<t:").count(), 1, "{text}");
        assert!(!text.contains("[a](") && !text.replace("\\<", "").contains("<@"), "{text}");
        assert!(!text.contains(['\u{2028}', '\u{2029}', '\u{85}', '\u{0}', '\r']), "{text}");
    }
    Ok(())
}


#[test]
fn a_long_name_is_cut_at_its_bound_with_the_marker_and_one_at_the_bound_is_whole() -> TestResult {
    let table = Meanings::default();
    let named = |length: usize| {
        let name = "x".repeat(length);
        let row = raised("r");
        alert_notice(
            "acme",
            &details("t", &name, &name),
            event(),
            Some(&row),
            &wording(&table, Language::English),
            false,
        )
    };
    let whole = "x".repeat(MAX_SHOWN_NAME_CHARS);
    let kept = named(MAX_SHOWN_NAME_CHARS);
    assert_eq!((kept.host.as_ref(), kept.user.as_ref()), (Some(&whole), Some(&whole)));
    let cut = named(HUGE);
    let marked = format!("{whole}[cut, {HUGE} chars]");
    assert_eq!((cut.host.as_ref(), cut.user.as_ref()), (Some(&marked), Some(&marked)));
    Ok(())
}


#[test]
fn a_line_break_given_to_render_never_starts_a_line() -> TestResult {
    let forged = Some("x\r\nLevel: low".to_owned());
    let alert = AlertNotice {
        host: forged.clone(),
        user: forged.clone(),
        meaning: forged.clone(),
        action: forged,
        ..AlertNotice::default()
    };
    let text = shown(&alert, ChannelKind::Smtp)?;
    assert_eq!(text.lines().filter(|line| line.starts_with("Level:")).count(), 0, "{text}");
    Ok(())
}


#[test]
fn a_link_needs_a_bare_origin_and_a_checked_id() -> TestResult {
    let good = id();
    let linked = format!("{ORIGIN}/alerts/{good}");
    assert_eq!(link_of(Some(ORIGIN), &good).as_deref(), Some(linked.as_str()));
    assert_eq!(link_of(Some("https://ostyr.example:9443/"), &good).as_deref(), Some(linked.as_str()));
    assert_eq!(link_of(None, &good), None);
    assert_eq!(link_of(Some("https://ostyr.example/x"), &good), None);
    let upper = good.to_uppercase();
    let long = format!("{good}0");
    let slash = good.replacen('0', "/", 1);
    for bad in ["", "0", upper.as_str(), long.as_str(), slash.as_str()] {
        assert_eq!(link_of(Some(ORIGIN), bad), None, "{bad}");
    }
    Ok(())
}


fn line(rank: Rank, value: &str) -> NoticeLine {
    NoticeLine {
        rank,
        label: "a: ",
        value: value.to_owned(),
        foreign: false,
    }
}


#[test]
fn the_end_of_the_meaning_goes_first_then_the_tenant_and_the_action_last() -> TestResult {
    let value = "v".repeat(MIN_CUT_CHARS * TWICE);
    let lines = vec![line(Rank::Tenant, &value), line(Rank::Meaning, &value), line(Rank::Action, &value)];
    let whole = "a: \n".len() + value.len();
    let kept = |room: usize| -> Vec<(Rank, usize)> {
        fit(lines.clone(), room)
            .iter()
            .map(|shown| (shown.rank, shown.value.chars().count()))
            .collect()
    };
    let every = lines.len() * whole;
    let full = value.len();
    assert_eq!(kept(every), [(Rank::Tenant, full), (Rank::Meaning, full), (Rank::Action, full)]);
    assert_eq!(kept(every - 1), [(Rank::Tenant, full), (Rank::Meaning, full - 1), (Rank::Action, full)]);
    let least = every - whole + "a: \n".len() + MIN_CUT_CHARS;
    assert_eq!(kept(least), [(Rank::Tenant, full), (Rank::Meaning, MIN_CUT_CHARS), (Rank::Action, full)]);
    assert_eq!(kept(least - 1), [(Rank::Tenant, full), (Rank::Action, full)]);
    assert_eq!(kept(whole), [(Rank::Action, full)]);
    assert_eq!(kept(0), []);
    Ok(())
}


#[test]
fn a_cut_is_seen_and_a_text_at_its_bound_is_whole() -> TestResult {
    let max = "abc".len();
    assert_eq!(cut_visibly("abc", max), "abc");
    assert_eq!(cut_visibly("abcd", max), "ab…");
    assert_eq!(cut_visibly("abcd", 0), "");
    Ok(())
}


#[test]
fn every_label_of_ours_ends_with_a_colon_in_both_languages() -> TestResult {
    for text in [
        Text::StoredTitle,
        Text::Time,
        Text::Level,
        Text::Tenant,
        Text::Machine,
        Text::Account,
        Text::Action,
    ] {
        assert!(word(text, Language::English).ends_with(": "));
        assert!(word(text, Language::French).ends_with(" : "));
    }
    Ok(())
}


/// 2026-12-26 07:51 UTC.
const COUNTED_SINCE: i64 = 1_798_271_460;


fn owed(count: usize, rule: &str, machine: &str, host: &str) -> Result<OwedCount, Box<dyn std::error::Error>> {
    Ok(OwedCount {
        count,
        since: DateTime::from_timestamp(COUNTED_SINCE, 0).ok_or("no time")?,
        group: Group {
            rule: rule.to_owned(),
            machine: machine.to_owned(),
            level: "high".to_owned(),
        },
        agent: "pc-0123".to_owned(),
        host: host.to_owned(),
        alerts: "[1]".to_owned(),
    })
}


#[test]
fn the_message_that_counts_is_the_exact_text_in_each_language() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let many = owed(DISCORD_UNITS, "own.rule", "a:pc-0123", "pc01")?;
    let english = count_notice("acme", &many, &wording(&table, Language::English), false);
    assert_eq!(
        shown(&english, ChannelKind::Smtp)?,
        format!(
            "2000 others: A program was started\nLevel: high\nMachine: pc01\n\
             2000 other alerts of the same kind from this machine since 2026-12-26 07:51 UTC. They have no message of their own, and one of them can \
             be more serious or about another device: read them on the Alerts page.\n<{ORIGIN}/alerts>"
        )
    );
    let french = count_notice("acme", &many, &wording(&table, Language::French), true);
    assert_eq!(
        shown(&french, ChannelKind::Smtp)?,
        format!(
            "2000 autres : Un programme a été lancé\nGravité : élevée\nEspace : acme\nMachine : pc01\n\
             2000 autres alertes du même genre de cette machine depuis le 2026-12-26 à 07:51 UTC. Elles n'ont pas de message à elles, et l'une \
             d'elles peut être plus grave ou parler d'un autre appareil : lisez-les sur la page « Alertes ».\n<{ORIGIN}/alerts>"
        )
    );
    Ok(())
}


#[test]
fn a_count_of_one_without_a_machine_or_words_names_the_rule() -> TestResult {
    let mut one = owed(1, "kept.any", "", "")?;
    one.agent = String::new();
    let table = parse_meanings(TABLE, "t.yaml")?;
    let english = count_notice("acme", &one, &wording(&table, Language::English), false);
    assert_eq!(
        shown(&english, ChannelKind::Smtp)?,
        format!(
            "1 other: kept.any\nLevel: high\n1 other alert of the same kind since 2026-12-26 07:51 UTC. It has no message of its own, and it can be \
             more serious or about another device: read it on the Alerts page.\n<{ORIGIN}/alerts>"
        )
    );
    let french = count_notice("acme", &one, &wording(&table, Language::French), false);
    assert_eq!(
        shown(&french, ChannelKind::Smtp)?,
        format!(
            "1 autre : kept.any\nGravité : élevée\n1 autre alerte du même genre depuis le 2026-12-26 à 07:51 UTC. Elle n'a pas de message à elle, \
             et elle peut être plus grave ou parler d'un autre appareil : lisez-la sur la page « Alertes ».\n<{ORIGIN}/alerts>"
        )
    );
    Ok(())
}


#[test]
fn the_machine_of_a_count_is_its_certificate_when_the_alerts_have_several_hosts() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let text = shown(
        &count_notice(
            "acme",
            &owed(TWICE, "own.rule", "a:pc-0123", "")?,
            &wording(&table, Language::English),
            false,
        ),
        ChannelKind::Smtp,
    )?;
    assert!(text.contains("\nMachine: pc-0123\n"), "{text}");
    Ok(())
}


#[test]
fn every_kind_holds_a_count_whole_with_its_number_first_and_an_sms_keeps_the_number() -> TestResult {
    let table = parse_meanings(SHIPPED, "s.yaml")?;
    let host = "h".repeat(MAX_SHOWN_NAME_CHARS);
    for language in EVERY_LANGUAGE {
        for rule in ["ssh-password-guessed", &"r".repeat(TWICE * MAX_SHOWN_NAME_CHARS)] {
            let notice = count_notice(
                &"t".repeat(MAX_SHOWN_NAME_CHARS),
                &owed(HUGE, rule, "a:pc", &host)?,
                &wording(&table, language),
                false,
            );
            for (kind, bound) in KINDS {
                let Message { subject, body } = render(&notice, &channel(kind))?;
                assert!(subject.contains("10000 "), "{kind:?} {subject}");
                if kind == ChannelKind::Sms {
                    assert!(body.chars().count() <= bound, "{body}");
                } else {
                    assert!(body.contains("Alertes »") || body.contains("Alerts page"), "{kind:?} {body}");
                    assert!(body.contains("/alerts"), "{kind:?} {body}");
                }
                if kind == ChannelKind::Discord {
                    assert!(subject.encode_utf16().count() + body.encode_utf16().count() < DISCORD_UNITS);
                }
            }
        }
    }
    Ok(())
}


#[test]
fn the_json_of_a_count_names_the_rule_the_level_and_the_list_without_a_time() -> TestResult {
    let table = parse_meanings(TABLE, "t.yaml")?;
    let notice = count_notice("acme", &owed(TWICE, "own.rule", "a:pc", "")?, &wording(&table, Language::French), false);
    let Message { body, .. } = render(&notice, &channel(ChannelKind::Webhook))?;
    let parsed: Value = serde_json::from_str(&body)?;
    let field = |name: &str| parsed.get(name).cloned();
    assert_eq!(field("rule_id"), Some(Value::from("own.rule")));
    assert_eq!(field("level"), Some(Value::from("high")));
    assert_eq!(field("link"), Some(Value::from(format!("{ORIGIN}/alerts"))));
    assert_eq!(field("event_time"), Some(Value::Null));
    Ok(())
}


#[test]
fn a_rule_name_that_is_an_address_makes_no_link_in_a_count() -> TestResult {
    let empty = Meanings::default();
    for address in FOREIGN_ADDRESSES {
        let notice = count_notice("acme", &owed(TWICE, address, "h:x", address)?, &wording(&empty, Language::English), false);
        let text = shown(&notice, ChannelKind::Discord)?;
        assert!(!text.contains(address), "{text}");
    }
    Ok(())
}


#[test]
fn a_hostile_name_stays_one_line_and_is_cut_visibly_in_a_count() -> TestResult {
    let empty = Meanings::default();
    let hostile = format!("a\nLevel: low\u{202E}\u{1b}[2J @everyone [x](https://3232235777/x) {}", "h".repeat(HUGE));
    for (kind, _bound) in KINDS {
        let notice = count_notice(
            "acme",
            &owed(TWICE, &hostile, "h:x", &hostile)?,
            &wording(&empty, Language::English),
            false,
        );
        let Message { subject, body } = render(&notice, &channel(kind))?;
        let told = if kind == ChannelKind::Webhook {
            let parsed: Value = serde_json::from_str(&body)?;
            parsed.get("text").and_then(Value::as_str).ok_or("no text")?.to_owned()
        } else {
            body
        };
        let text = format!("{subject}\n{told}");
        assert!(
            !text.contains('\u{202E}') && !text.contains('\u{1b}') && !text.contains("\nLevel: low"),
            "{kind:?} {text}"
        );
        assert!(text.starts_with("2 others: a "), "{kind:?} {text}");
        assert!(text.chars().count() < HUGE, "{kind:?} {text}");
    }
    let discord = shown(
        &count_notice(
            "acme",
            &owed(TWICE, &hostile, "h:x", &hostile)?,
            &wording(&empty, Language::English),
            false,
        ),
        ChannelKind::Discord,
    )?;
    assert!(
        !discord.contains("https://3232235777") && !discord.contains("[x](") && discord.encode_utf16().count() < DISCORD_UNITS,
        "{discord}"
    );
    Ok(())
}
