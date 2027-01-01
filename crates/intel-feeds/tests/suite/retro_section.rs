use crate::engine::{engine_for, feeds_text, replace_file};
use crate::types::TestResult;
use core_config::reload::{current_config, reload, ReloadOutcome};
use intel_feeds::config::{
    validate_feeds, validate_reader_apart, validate_retro_section, FeedsError, FeedsFile, OpenError, RetroSection, RetroSectionError,
};
use intel_feeds::limits::{
    MAX_RETRO_IGNORED_NETWORKS, MAX_RETRO_INTERVAL_SECONDS, MAX_RETRO_MARGIN_SECONDS, MAX_RETRO_MATCHES, MAX_RETRO_WINDOW_SECONDS,
    MIN_RETRO_INTERVAL_SECONDS,
};
use intel_feeds::retro::NetworksRefusal;
use tempfile::tempdir;


const INTERVAL: u64 = 600;


const WINDOW: u64 = 900;


const TOO_SHORT: u64 = 599;


const FASTER: u64 = 300;


const WIDER: u64 = 700;


const DEFAULT_MARGIN: u64 = 300;


const ACCEPTED_EDGES: [&str; 6] = [
    "82.64.0.0/16",
    "255.255.255.255/32",
    "2a01:e0a::/32",
    "2001:db8::1/128",
    "::102:0/112",
    "64:ff9b::808:0/112",
];


const REFUSED_NETWORKS: [&str; 26] = [
    "",
    "10.0.0.5",
    "2001:db8::1",
    "0.0.0.0/0",
    "::/0",
    "2000::/3",
    "::ffff:0:0/96",
    "::ffff:10.0.0.0/112",
    "82.0.0.0/8",
    "82.64.0.0/15",
    "2a01::/16",
    "2a01:e0a::/31",
    "2002::/16",
    "64:ff9b::/96",
    "64:ff9b::800:0/104",
    "64:ff9b::808:0/111",
    "::102:0/111",
    "10.1.2.3/16",
    " 82.64.0.0/16",
    "82.64.0.0/16 ",
    "2001:DB8::/32",
    "82.64.0.0/16'",
    "82.64.0.0/16]",
    "82.64.0.0/33",
    "82.64.0.0/\u{ff11}6",
    "example.com",
];


fn retro_text(interval: u64, window: u64, pg: &str) -> String {
    feeds_text(&format!(
        "retro:\n  reader:\n    url: http://127.0.0.1:8123\n    user: reader\n    password_file: /nonexistent/password\n    database: ostyr\n    \
         table: iocs\n    dictionary: ioc_trie\n    tenant: tenant-a\n  events_database: ostyr\n  events_table: events\n  interval_seconds: {interval}\n  \
         window_seconds: {window}\n  pg_settings: {pg}\n"
    ))
}


fn section_of(text: &str) -> Result<RetroSection, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, text)?;
    let loaded = current_config(&engine_for(&path)?);
    Ok(loaded.retro.clone().ok_or("no retro section")?)
}


#[test]
fn defaults_fill_the_budget_and_the_margin() -> TestResult {
    let section = section_of(&retro_text(INTERVAL, WINDOW, "pg.yaml"))?;
    assert_eq!(section.max_matches, MAX_RETRO_MATCHES);
    assert_eq!(section.margin_seconds, DEFAULT_MARGIN);
    assert!(validate_retro_section(&section).is_ok());
    assert!(FeedsFile::default().retro.is_none());
    Ok(())
}


#[test]
fn interval_margin_window_and_file_are_bounded() -> TestResult {
    let base = section_of(&retro_text(INTERVAL, WINDOW, "pg.yaml"))?;
    let with = |edit: &dyn Fn(&mut RetroSection)| {
        let mut changed = base.clone();
        edit(&mut changed);
        validate_retro_section(&changed)
    };
    assert!(matches!(
        with(&|edited| edited.interval_seconds = MIN_RETRO_INTERVAL_SECONDS - 1),
        Err(RetroSectionError::Interval)
    ));
    assert!(matches!(
        with(&|edited| edited.interval_seconds = MAX_RETRO_INTERVAL_SECONDS + 1),
        Err(RetroSectionError::Interval)
    ));
    assert!(matches!(with(&|edited| edited.margin_seconds = 0), Err(RetroSectionError::Margin)));
    assert!(matches!(
        with(&|edited| edited.margin_seconds = MAX_RETRO_MARGIN_SECONDS + 1),
        Err(RetroSectionError::Margin)
    ));
    assert!(matches!(
        with(&|edited| edited.window_seconds = edited.interval_seconds),
        Err(RetroSectionError::Window)
    ));
    assert!(matches!(
        with(&|edited| edited.window_seconds = edited.interval_seconds + edited.margin_seconds - 1),
        Err(RetroSectionError::Window)
    ));
    assert!(with(&|edited| edited.window_seconds = edited.interval_seconds + edited.margin_seconds).is_ok());
    assert!(matches!(
        with(&|edited| {
            edited.interval_seconds = MAX_RETRO_INTERVAL_SECONDS;
            edited.window_seconds = MAX_RETRO_WINDOW_SECONDS + 1;
        }),
        Err(RetroSectionError::Window)
    ));
    assert!(matches!(
        with(&|edited| edited.pg_settings = "".into()),
        Err(RetroSectionError::PgSettings)
    ));
    assert!(matches!(with(&|edited| edited.max_matches = 0), Err(RetroSectionError::Settings(_))));
    assert!(matches!(
        with(&|edited| edited.interval_seconds = u64::MAX),
        Err(RetroSectionError::Interval)
    ));
    Ok(())
}


#[test]
fn a_feeds_file_with_a_bad_retro_section_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &retro_text(INTERVAL, INTERVAL, "pg.yaml"))?;
    assert!(matches!(
        engine_for(&path),
        Err(OpenError::Invalid(FeedsError::Retro(RetroSectionError::Window)))
    ));
    replace_file(&path, &format!("{}  surprise: 1\n", retro_text(INTERVAL, WINDOW, "pg.yaml")))?;
    assert!(matches!(engine_for(&path), Err(OpenError::Config(_))));
    let good = section_of(&retro_text(INTERVAL, WINDOW, "pg.yaml"))?;
    let file = FeedsFile {
        retro: Some(good),
        ..FeedsFile::default()
    };
    assert!(validate_feeds(&file).is_ok());
    Ok(())
}


#[test]
fn a_shorter_window_is_refused_live_and_the_old_settings_are_kept() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &retro_text(INTERVAL, WINDOW, "pg.yaml"))?;
    let engine = engine_for(&path)?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    replace_file(&path, &retro_text(INTERVAL, TOO_SHORT, "pg.yaml"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).retro.as_ref().map(|edited| edited.window_seconds), Some(WINDOW));
    replace_file(&path, &retro_text(FASTER, WIDER, "pg.yaml"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys == vec!["retro".to_owned()]));
    assert_eq!(current_config(&engine).retro.as_ref().map(|edited| edited.interval_seconds), Some(FASTER));
    Ok(())
}


#[test]
fn the_postgres_settings_path_is_read_at_start_only() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &retro_text(INTERVAL, WINDOW, "pg.yaml"))?;
    let engine = engine_for(&path)?;
    replace_file(&path, &retro_text(FASTER, WINDOW, "other.yaml"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("start only")));
    assert_eq!(
        current_config(&engine).retro.as_ref().map(|edited| edited.pg_settings.clone()),
        Some("pg.yaml".into())
    );
    replace_file(&path, &feeds_text(""))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("start only")));
    replace_file(&path, &retro_text(FASTER, WINDOW, "pg.yaml"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    Ok(())
}


#[test]
fn a_file_started_without_retro_refuses_a_later_retro_section() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &feeds_text(""))?;
    let engine = engine_for(&path)?;
    replace_file(&path, &retro_text(INTERVAL, WINDOW, "pg.yaml"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("start only")));
    Ok(())
}


fn loader_text(user: &str) -> String {
    format!(
        "clickhouse:\n  url: http://127.0.0.1:8123\n  user: {user}\n  password_file: /nonexistent/loader\n  database: ostyr\n  table: iocs\n  \
         dictionary: ioc_trie\n  tenant: tenant-a\n"
    )
}


#[test]
fn a_reader_that_is_the_loader_is_refused_at_start_and_at_reload_and_the_old_settings_stay() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    let apart = format!("{}{}", retro_text(INTERVAL, WINDOW, "pg.yaml"), loader_text("loader"));
    replace_file(&path, &apart)?;
    let engine = engine_for(&path)?;
    let same = apart.replace("user: loader", "user: reader");
    replace_file(&path, &same)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(
        current_config(&engine).clickhouse.as_ref().map(|loader| loader.user.clone()),
        Some("loader".to_owned())
    );
    assert!(matches!(
        engine_for(&path),
        Err(OpenError::Invalid(FeedsError::Retro(RetroSectionError::ReaderIsLoader)))
    ));
    let config = current_config(&engine);
    assert!(validate_reader_apart(&config).is_ok());
    assert!(validate_reader_apart(&FeedsFile::default()).is_ok());
    let loader_only = FeedsFile {
        retro: None,
        ..(*config).clone()
    };
    assert!(validate_reader_apart(&loader_only).is_ok());
    let retro_only = FeedsFile {
        clickhouse: None,
        ..(*config).clone()
    };
    assert!(validate_reader_apart(&retro_only).is_ok());
    Ok(())
}


fn with_networks(networks: &[String]) -> String {
    let items: String = networks.iter().map(|network| format!("    - {network:?}\n")).collect();
    format!("{}  ignore_networks:\n{items}", retro_text(INTERVAL, WINDOW, "pg.yaml"))
}


#[test]
fn a_file_without_ignore_networks_loads_with_an_empty_list() -> TestResult {
    let section = section_of(&retro_text(INTERVAL, WINDOW, "pg.yaml"))?;
    assert!(section.ignore_networks.is_empty());
    let listed = section_of(&with_networks(&["203.0.113.7/32".to_owned()]))?;
    assert_eq!(listed.ignore_networks, ["203.0.113.7/32"]);
    Ok(())
}


#[test]
fn a_bad_ignore_network_is_refused_at_start_and_at_reload_and_the_old_list_stays() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    let kept = ["203.0.113.7/32".to_owned(), "2001:db8:1::/48".to_owned()];
    replace_file(&path, &with_networks(&kept))?;
    let engine = engine_for(&path)?;
    REFUSED_NETWORKS.iter().try_for_each(|bad| -> TestResult {
        replace_file(&path, &with_networks(&[kept.to_vec(), vec![(*bad).to_owned()]].concat()))?;
        assert!(
            matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("retro.ignore_networks refused: ignore_networks[2] is not")),
            "{bad:?}"
        );
        assert_eq!(
            current_config(&engine).retro.as_ref().map(|section| section.ignore_networks.clone()),
            Some(kept.to_vec())
        );
        assert!(
            matches!(
                engine_for(&path),
                Err(OpenError::Invalid(FeedsError::Retro(RetroSectionError::IgnoreNetworks(
                    NetworksRefusal::Entry(index)
                )))) if index == kept.len()
            ),
            "{bad:?}"
        );
        Ok(())
    })?;
    let many: Vec<String> = (0..=MAX_RETRO_IGNORED_NETWORKS).map(|index| format!("203.0.113.{index}/32")).collect();
    replace_file(&path, &with_networks(&many))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("retro.ignore_networks refused")));
    replace_file(&path, &with_networks(many.get(1..).ok_or("no tail")?))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    replace_file(&path, &with_networks(&ACCEPTED_EDGES.map(str::to_owned)))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    Ok(())
}
