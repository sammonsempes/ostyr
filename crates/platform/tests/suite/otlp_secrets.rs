use crate::types::{TestError, TestResult};
use core_api::server::new_listener;
use core_config::error::ConfigError;
use platform::metrics_otlp::{append_record, open_metrics_otlp, usable_settings_loader as metrics_loader, MetricsOtlpFiles};
use platform::traces::{open_traces, usable_settings_loader as traces_loader, TracesFiles};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::tempdir;


const MARKER: &str = "SECRETMARK-9f3a";


const PASSWORD: &str = "GOODPW-otlp-marker";


const OWNER_ONLY: u32 = 0o600;


const LOOSE_MODE: u32 = 0o644;


const OVERSIZE_PASSWORD: usize = 2_048;


const NOT_UTF8: [u8; 3] = [0xff, 0xfe, 0xfd];


const BEGIN_WITHOUT_END: &str = "-----BEGIN SECRETMARK-9f3a-----\nAAAA\n";


#[derive(Debug, Clone, Copy)]
enum Kind {
    Traces,
    Metrics,
}


const KINDS: [Kind; 2] = [Kind::Traces, Kind::Metrics];


fn private_file(path: &Path, content: &str) -> Result<(), TestError> {
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn table_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Traces => "trace_spans",
        Kind::Metrics => "metric_samples",
    }
}


fn settings_text(kind: Kind, password: &Path, ca: Option<&Path>) -> String {
    let ca_line = ca.map_or_else(String::new, |path| format!("ca_file: {}\n", path.display()));
    format!(
        "url: http://127.0.0.1:1\nuser: ostyr\npassword_file: {}\n{ca_line}database: ostyr\ntable: {}\ntimeout_ms: 30000\n",
        password.display(),
        table_of(kind)
    )
}


fn loaded(kind: Kind, file: &Path) -> Result<PathBuf, ConfigError> {
    match kind {
        Kind::Traces => traces_loader(file.to_path_buf())().map(|settings| settings.password_file),
        Kind::Metrics => metrics_loader(file.to_path_buf())().map(|settings| settings.password_file),
    }
}


fn write_site(kind: Kind, dir: &Path) -> Result<PathBuf, TestError> {
    let password = dir.join("good.pass");
    private_file(&password, PASSWORD)?;
    let file = dir.join("settings.yaml");
    fs::write(&file, settings_text(kind, &password, None))?;
    private_file(&dir.join("sampling.yaml"), "default_ratio: 1.0\n")?;
    private_file(
        &dir.join("senders.yaml"),
        "senders:\n  - name: collector\n    token_sha256: 0000000000000000000000000000000000000000000000000000000000000001\n",
    )?;
    Ok(file)
}


fn password_cases(dir: &Path) -> Result<Vec<(&'static str, PathBuf)>, TestError> {
    let long = dir.join("long.pass");
    private_file(&long, &"p".repeat(OVERSIZE_PASSWORD))?;
    let empty = dir.join("empty.pass");
    private_file(&empty, "")?;
    let newline = dir.join("newline.pass");
    private_file(&newline, "\n")?;
    let binary = dir.join("binary.pass");
    fs::write(&binary, NOT_UTF8)?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(OWNER_ONLY))?;
    let loose = dir.join("loose.pass");
    fs::write(&loose, MARKER)?;
    fs::set_permissions(&loose, fs::Permissions::from_mode(LOOSE_MODE))?;
    let link = dir.join("link.pass");
    std::os::unix::fs::symlink(dir.join("good.pass"), &link)?;
    let fifo = dir.join("fifo.pass");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    Ok(vec![
        ("missing", dir.join("absent.pass")),
        ("long", long),
        ("empty", empty),
        ("newline", newline),
        ("binary", binary),
        ("loose", loose),
        ("link", link),
        ("fifo", fifo),
    ])
}


fn texts_of(error: &ConfigError) -> Vec<String> {
    let mut texts = vec![error.to_string(), format!("{error:?}")];
    let mut source = std::error::Error::source(error);
    texts.extend(std::iter::from_fn(|| {
        source.map(|cause| {
            source = cause.source();
            format!("{cause} {cause:?}")
        })
    }));
    texts
}


fn traces_files(dir: &Path, settings: PathBuf) -> TracesFiles {
    TracesFiles {
        settings,
        sampling: dir.join("sampling.yaml"),
        senders: dir.join("senders.yaml"),
    }
}


fn metrics_files(dir: &Path, settings: PathBuf) -> MetricsOtlpFiles {
    MetricsOtlpFiles {
        settings,
        senders: dir.join("senders.yaml"),
    }
}


#[test]
fn a_good_password_loads_in_both_loaders() -> TestResult {
    let loaded_files = KINDS
        .iter()
        .map(|kind| {
            let dir = tempdir()?;
            let file = write_site(*kind, dir.path())?;
            Ok::<_, TestError>(loaded(*kind, &file)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert!(loaded_files.iter().all(|path| path.ends_with("good.pass")), "{loaded_files:?}");
    Ok(())
}


#[test]
fn a_password_file_that_every_export_would_refuse_is_refused_by_the_loader() -> TestResult {
    let accepted = KINDS
        .iter()
        .map(|kind| {
            let dir = tempdir()?;
            let file = write_site(*kind, dir.path())?;
            let cases = password_cases(dir.path())?;
            cases
                .iter()
                .map(|(name, path)| {
                    fs::write(&file, settings_text(*kind, path, None))?;
                    Ok::<_, TestError>(loaded(*kind, &file).is_ok().then_some(format!("{kind:?} {name}")))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let wrongly: Vec<_> = accepted.into_iter().flatten().flatten().collect();
    assert!(wrongly.is_empty(), "{wrongly:?}");
    Ok(())
}


#[test]
fn a_ca_file_that_every_export_would_refuse_is_refused_by_the_loader() -> TestResult {
    let accepted = KINDS
        .iter()
        .map(|kind| {
            let dir = tempdir()?;
            let file = write_site(*kind, dir.path())?;
            let junk = dir.path().join("junk.pem");
            fs::write(&junk, MARKER)?;
            let unterminated = dir.path().join("unterminated.pem");
            fs::write(&unterminated, BEGIN_WITHOUT_END)?;
            let cases = [junk, unterminated, dir.path().join("absent.pem"), PathBuf::from("/dev/null")];
            cases
                .iter()
                .map(|ca| {
                    fs::write(&file, settings_text(*kind, &dir.path().join("good.pass"), Some(ca)))?;
                    Ok::<_, TestError>(loaded(*kind, &file).is_ok().then_some(format!("{kind:?} {}", ca.display())))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let wrongly: Vec<_> = accepted.into_iter().flatten().flatten().collect();
    assert!(wrongly.is_empty(), "{wrongly:?}");
    Ok(())
}


#[test]
fn a_refusal_keeps_no_marker_and_no_source_across_display_debug_and_every_source() -> TestResult {
    KINDS.iter().try_for_each(|kind| {
        let dir = tempdir()?;
        let file = write_site(*kind, dir.path())?;
        let ca = dir.path().join("unterminated.pem");
        fs::write(&ca, BEGIN_WITHOUT_END)?;
        let loose = dir.path().join("loose.pass");
        fs::write(&loose, MARKER)?;
        fs::set_permissions(&loose, fs::Permissions::from_mode(LOOSE_MODE))?;
        let good = dir.path().join("good.pass");
        let refusals = [(good, Some(ca)), (loose, None)];
        refusals.iter().try_for_each(|(password, ca_file)| {
            fs::write(&file, settings_text(*kind, password, ca_file.as_deref()))?;
            let refusal = loaded(*kind, &file).err().ok_or("loaded")?;
            let texts = texts_of(&refusal);
            assert!(texts.iter().all(|text| !text.contains(MARKER)), "{kind:?} {texts:?}");
            Ok::<_, TestError>(())
        })
    })
}


#[test]
fn the_first_file_is_refused_when_its_password_is_missing() -> TestResult {
    let dir = tempdir()?;
    let files = traces_files(dir.path(), write_site(Kind::Traces, dir.path())?);
    assert!(open_traces(&files, "acme", "platform", &new_listener()).is_ok());
    fs::remove_file(dir.path().join("good.pass"))?;
    assert!(open_traces(&files, "acme", "platform", &new_listener()).is_err());
    let other = tempdir()?;
    let both = metrics_files(other.path(), write_site(Kind::Metrics, other.path())?);
    assert!(open_metrics_otlp(&both, "acme", "platform", &new_listener(), append_record).is_ok());
    fs::remove_file(other.path().join("good.pass"))?;
    assert!(open_metrics_otlp(&both, "acme", "platform", &new_listener(), append_record).is_err());
    Ok(())
}


#[test]
fn a_file_that_does_not_parse_is_refused_by_both_loaders() -> TestResult {
    let refused = KINDS
        .iter()
        .map(|kind| {
            let dir = tempdir()?;
            let file = write_site(*kind, dir.path())?;
            fs::write(&file, "url: x\n")?;
            Ok::<_, TestError>(loaded(*kind, &file).is_err())
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(refused, vec![true; KINDS.len()]);
    Ok(())
}
