use crate::common::types::TestResult;
use crate::common::{signing_key, SEED_LENGTH, UPDATE_SHA256};
use agent_command::release::{
    parse_release_keys, parse_signature, verify_release, write_release_signature, write_release_signature_with, ReleaseError,
};
use agent_command::release_ledger::{
    append_bytes, judge_name, ledger_path, open_ledger, parse_build, sync_directory, LedgerError, LedgerSteps, MAX_LEDGER_BYTES, MAX_LEDGER_LINES,
    SYSTEM_LEDGER_STEPS,
};
use core_config::secret_file::SecretFileError;
use data_encoding::{BASE64, HEXLOWER};
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};


const OS: &str = "linux";


const VERSION: &str = "1.2.3";


const SIZE: &str = "128";


const SEED: u8 = 31;


const OTHER_SEED: u8 = 32;


const NOW: u64 = 150;


const SECOND_LINE: usize = 2;


const FIELDS: usize = 4;


#[cfg(unix)]
const PRIVATE: u32 = 0o600;


struct Bench {
    directory: TempDir,
    seed: String,
    ledger: PathBuf,
}


struct Told {
    printed: String,
    notices: String,
    outcome: Result<(), LedgerError>,
}


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("closed"))
    }
}


fn private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE))?;
    }
    Ok(())
}


fn bench_with(seed_text: &str) -> io::Result<Bench> {
    let directory = tempdir()?;
    let seed = directory.path().join("release.seed");
    private(&seed, seed_text.as_bytes())?;
    Ok(Bench {
        ledger: directory.path().join("release.seed.signed"),
        seed: seed.to_string_lossy().into_owned(),
        directory,
    })
}


fn bench(seed: u8) -> io::Result<Bench> {
    bench_with(&HEXLOWER.encode(&[seed; SEED_LENGTH]))
}


fn other_sha256() -> String {
    "ab".repeat(SEED_LENGTH)
}


fn sign_through(bench: &Bench, build: [&str; FIELDS], steps: &LedgerSteps) -> Result<Told, Box<dyn Error>> {
    let [os, version, sha256, size] = build;
    let (mut printed, mut notices) = (Vec::new(), Vec::new());
    let outcome = write_release_signature_with(&[&bench.seed, os, version, sha256, size], &mut printed, &mut notices, steps);
    Ok(Told {
        printed: String::from_utf8(printed)?,
        notices: String::from_utf8(notices)?,
        outcome,
    })
}


fn sign(bench: &Bench, build: [&str; FIELDS]) -> Result<Told, Box<dyn Error>> {
    sign_through(bench, build, &SYSTEM_LEDGER_STEPS)
}


fn line(os: &str, version: &str, sha256: &str, size: &str) -> String {
    format!("{os} {version} {sha256} {size}\n")
}


fn refusal(told: Told) -> Result<String, Box<dyn Error>> {
    assert_eq!(told.printed, "");
    Ok(told.outcome.err().ok_or("accepted")?.to_string())
}


#[test]
fn a_build_has_one_line_and_the_same_signature_each_time() -> TestResult {
    let bench = bench(SEED)?;
    let first = sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?;
    first.outcome?;
    assert_eq!(
        first.notices,
        format!(
            "new ledger {}: if you signed releases before, stop, copy the old .signed file here and run again\n",
            bench.ledger.display()
        )
    );
    let written = line(OS, VERSION, UPDATE_SHA256, SIZE);
    assert_eq!(fs::read_to_string(&bench.ledger)?, written);
    let again = sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?;
    again.outcome?;
    assert_eq!(again.printed, first.printed);
    assert_eq!(again.notices, "");
    assert_eq!(fs::read_to_string(&bench.ledger)?, written);
    let public = BASE64.encode(&signing_key(SEED).verifying_key().to_bytes());
    let keys = parse_release_keys(format!("keys:\n  - id: o\n    public_key: {public}\n    not_before: 1\n    not_after: 200\n").as_bytes())?;
    let signature = parse_signature(first.printed.trim_end())?;
    assert_eq!(verify_release(&keys, NOW, OS, VERSION, UPDATE_SHA256, SIZE.parse()?, &signature)?, "o");
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_new_ledger_is_private() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    const MODE_BITS: u32 = 0o777;
    let bench = bench(SEED)?;
    sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome?;
    assert_eq!(fs::metadata(&bench.ledger)?.permissions().mode() & MODE_BITS, PRIVATE);
    Ok(())
}


#[test]
fn a_print_that_fails_leaves_the_line() -> TestResult {
    let bench = bench(SEED)?;
    let outcome = write_release_signature(&[&bench.seed, OS, VERSION, UPDATE_SHA256, SIZE], &mut FailingWriter, &mut Vec::new());
    assert!(matches!(outcome, Err(LedgerError::Release(ReleaseError::Io(_)))));
    assert_eq!(fs::read_to_string(&bench.ledger)?, line(OS, VERSION, UPDATE_SHA256, SIZE));
    let other = refusal(sign(&bench, [OS, VERSION, &other_sha256(), SIZE])?)?;
    assert!(other.starts_with("version_already_signed: "));
    Ok(())
}


#[test]
fn another_build_of_a_signed_version_is_refused_with_what_to_do() -> TestResult {
    let bench = bench(SEED)?;
    sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome?;
    sign(&bench, [OS, "1.2.4", UPDATE_SHA256, SIZE])?.outcome?;
    let before = fs::read_to_string(&bench.ledger)?;
    let expected = format!(
        "version_already_signed: linux 1.2.3 is signed for sha256 {UPDATE_SHA256}, size 128: raise version in the root Cargo.toml and build again"
    );
    assert_eq!(refusal(sign(&bench, [OS, VERSION, &other_sha256(), SIZE])?)?, expected);
    assert_eq!(refusal(sign(&bench, [OS, VERSION, UPDATE_SHA256, "129"])?)?, expected);
    assert_eq!(fs::read_to_string(&bench.ledger)?, before);
    Ok(())
}


#[test]
fn a_version_with_two_builds_in_its_ledger_signs_neither() -> TestResult {
    let bench = bench(SEED)?;
    let both = format!("{}{}", line(OS, VERSION, UPDATE_SHA256, SIZE), line(OS, VERSION, &other_sha256(), SIZE));
    private(&bench.ledger, both.as_bytes())?;
    assert!(refusal(sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?)?.contains(&other_sha256()));
    assert!(refusal(sign(&bench, [OS, VERSION, &other_sha256(), SIZE])?)?.contains(UPDATE_SHA256));
    Ok(())
}


#[test]
fn each_system_has_its_own_versions_and_a_lower_one_is_accepted() -> TestResult {
    let bench = bench(SEED)?;
    sign(&bench, [OS, "0.1.1", UPDATE_SHA256, SIZE])?.outcome?;
    sign(&bench, ["windows", "0.1.1", &other_sha256(), SIZE])?.outcome?;
    sign(&bench, [OS, "0.1.0", &other_sha256(), SIZE])?.outcome?;
    let expected = [
        line(OS, "0.1.1", UPDATE_SHA256, SIZE),
        line("windows", "0.1.1", &other_sha256(), SIZE),
        line(OS, "0.1.0", &other_sha256(), SIZE),
    ]
    .concat();
    assert_eq!(fs::read_to_string(&bench.ledger)?, expected);
    Ok(())
}


#[test]
fn a_size_is_compared_as_a_number() -> TestResult {
    let bench = bench(SEED)?;
    sign(&bench, [OS, VERSION, UPDATE_SHA256, "007"])?.outcome?;
    sign(&bench, [OS, VERSION, UPDATE_SHA256, "7"])?.outcome?;
    assert_eq!(fs::read_to_string(&bench.ledger)?, line(OS, VERSION, UPDATE_SHA256, "7"));
    private(&bench.ledger, line(OS, VERSION, UPDATE_SHA256, "0007").as_bytes())?;
    sign(&bench, [OS, VERSION, UPDATE_SHA256, "7"])?.outcome?;
    Ok(())
}


#[test]
fn a_ledger_copied_beside_a_new_seed_still_refuses() -> TestResult {
    let (old, new) = (bench(SEED)?, bench(OTHER_SEED)?);
    sign(&old, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome?;
    fs::copy(&old.ledger, &new.ledger)?;
    assert!(refusal(sign(&new, [OS, VERSION, &other_sha256(), SIZE])?)?.starts_with("version_already_signed: "));
    let same = sign(&new, [OS, VERSION, UPDATE_SHA256, SIZE])?;
    same.outcome?;
    assert_eq!(same.notices, "");
    Ok(())
}


#[test]
fn an_emptied_ledger_is_told_as_new() -> TestResult {
    let bench = bench(SEED)?;
    private(&bench.ledger, b"")?;
    let told = sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?;
    told.outcome?;
    assert!(told.notices.starts_with("new ledger "));
    Ok(())
}


#[test]
fn a_ledger_that_does_not_parse_refuses_everything_before_the_seed_is_read() -> TestResult {
    let good = line(OS, VERSION, UPDATE_SHA256, SIZE);
    let torn = good.trim_end();
    let cases: Vec<(&str, Vec<u8>, usize)> = vec![
        ("no line feed at the end", format!("{good}linux 1.2").into_bytes(), SECOND_LINE),
        ("whole line without its line feed", torn.as_bytes().to_vec(), 1),
        ("empty line", format!("{good}\n{good}").into_bytes(), SECOND_LINE),
        ("carriage return", format!("{torn}\r\n").into_bytes(), 1),
        ("two spaces", good.replacen(' ', "  ", 1).into_bytes(), 1),
        ("a fifth field", format!("{torn} zq9marker\n").into_bytes(), 1),
        ("a bad version", line(OS, "1.2.03", UPDATE_SHA256, SIZE).into_bytes(), 1),
        ("a bad size", line(OS, VERSION, UPDATE_SHA256, "+128").into_bytes(), 1),
        ("not UTF-8", [good.as_bytes(), b"\xff\n"].concat(), SECOND_LINE),
    ];
    cases.iter().try_for_each(|(name, bytes, number)| -> TestResult {
        let bench = bench_with("not a seed")?;
        private(&bench.ledger, bytes)?;
        let text = refusal(sign(&bench, [OS, "2.0.0", UPDATE_SHA256, SIZE])?)?;
        assert_eq!(text, format!("ledger_invalid: line {number} of {}", bench.ledger.display()), "{name}");
        assert_eq!(&fs::read(&bench.ledger)?, bytes, "{name}");
        Ok(())
    })
}


fn many_lines(count: usize) -> String {
    (0..count).map(|patch| line(OS, &format!("9.0.{patch}"), UPDATE_SHA256, SIZE)).collect()
}


#[test]
fn the_ledger_is_bounded_in_lines_and_bytes() -> TestResult {
    let bench = bench(SEED)?;
    private(&bench.ledger, many_lines(MAX_LEDGER_LINES - 1).as_bytes())?;
    sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome?;
    sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome?;
    let full = refusal(sign(&bench, [OS, "1.2.4", UPDATE_SHA256, SIZE])?)?;
    assert_eq!(full, format!("ledger_full: {} has no room for one more line", bench.ledger.display()));
    let over = bench_with("not a seed")?;
    private(&over.ledger, many_lines(MAX_LEDGER_LINES + 1).as_bytes())?;
    let too_large = format!("ledger_invalid: {} is over 4096 lines or 1048576 bytes", over.ledger.display());
    assert_eq!(refusal(sign(&over, [OS, VERSION, UPDATE_SHA256, SIZE])?)?, too_large);
    Ok(())
}


fn padded_line(length: u64) -> Result<String, Box<dyn Error>> {
    let bare = line(OS, VERSION, UPDATE_SHA256, SIZE).len();
    let zeros = "0".repeat(usize::try_from(length)?.checked_sub(bare).ok_or("too short")?);
    Ok(line(OS, VERSION, UPDATE_SHA256, &format!("{zeros}{SIZE}")))
}


#[test]
fn the_byte_bound_holds_at_its_edge() -> TestResult {
    let bench = bench(SEED)?;
    let one_more = u64::try_from(line(OS, "1.2.4", UPDATE_SHA256, SIZE).len())?;
    private(&bench.ledger, padded_line(MAX_LEDGER_BYTES - one_more)?.as_bytes())?;
    sign(&bench, [OS, "1.2.4", UPDATE_SHA256, SIZE])?.outcome?;
    assert_eq!(fs::metadata(&bench.ledger)?.len(), MAX_LEDGER_BYTES);
    sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome?;
    private(&bench.ledger, padded_line(MAX_LEDGER_BYTES - one_more + 1)?.as_bytes())?;
    assert!(refusal(sign(&bench, [OS, "1.2.4", UPDATE_SHA256, SIZE])?)?.starts_with("ledger_full: "));
    private(&bench.ledger, padded_line(MAX_LEDGER_BYTES + 1)?.as_bytes())?;
    assert!(refusal(sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?)?.ends_with(" is over 4096 lines or 1048576 bytes"));
    Ok(())
}


fn fail_append(_handle: &mut File, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::other("disk full"))
}


fn fail_sync(_handle: &File) -> io::Result<()> {
    Err(io::Error::other("sync broken"))
}


fn fail_directory(_path: &Path) -> io::Result<()> {
    Err(io::Error::other("directory broken"))
}


fn sync_after_the_line(handle: &File) -> io::Result<()> {
    if handle.metadata()?.len() > 0 {
        handle.sync_all()
    } else {
        Err(io::Error::other("synced before the line"))
    }
}


fn directory_before_the_line(path: &Path) -> io::Result<()> {
    if fs::metadata(path)?.len() == 0 {
        sync_directory(path)
    } else {
        Err(io::Error::other("the line came first"))
    }
}


#[test]
fn a_line_that_is_not_durable_gives_no_signature() -> TestResult {
    let cases = [
        (
            LedgerSteps {
                append: fail_append,
                ..SYSTEM_LEDGER_STEPS
            },
            "disk full",
        ),
        (
            LedgerSteps {
                sync: fail_sync,
                ..SYSTEM_LEDGER_STEPS
            },
            "sync broken",
        ),
        (
            LedgerSteps {
                sync_directory: fail_directory,
                ..SYSTEM_LEDGER_STEPS
            },
            "directory broken",
        ),
    ];
    cases.iter().try_for_each(|(steps, reason)| -> TestResult {
        let bench = bench(SEED)?;
        let text = refusal(sign_through(&bench, [OS, VERSION, UPDATE_SHA256, SIZE], steps)?)?;
        assert_eq!(text, format!("ledger_failed: {}: {reason}", bench.ledger.display()));
        Ok(())
    })
}


#[test]
fn the_directory_is_synced_then_the_line_then_the_file() -> TestResult {
    let steps = LedgerSteps {
        append: append_bytes,
        sync: sync_after_the_line,
        sync_directory: directory_before_the_line,
    };
    sign_through(&bench(SEED)?, [OS, VERSION, UPDATE_SHA256, SIZE], &steps)?.outcome?;
    Ok(())
}


#[test]
fn a_line_kept_by_a_run_whose_sync_failed_is_synced_by_the_next() -> TestResult {
    let bench = bench(SEED)?;
    let steps = LedgerSteps {
        sync: fail_sync,
        ..SYSTEM_LEDGER_STEPS
    };
    refusal(sign_through(&bench, [OS, VERSION, UPDATE_SHA256, SIZE], &steps)?)?;
    assert!(refusal(sign_through(&bench, [OS, VERSION, UPDATE_SHA256, SIZE], &steps)?)?.contains("sync broken"));
    sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome?;
    assert_eq!(fs::read_to_string(&bench.ledger)?, line(OS, VERSION, UPDATE_SHA256, SIZE));
    Ok(())
}


#[test]
fn a_notice_nobody_can_read_writes_no_line() -> TestResult {
    let bench = bench(SEED)?;
    let mut printed = Vec::new();
    let outcome = write_release_signature(&[&bench.seed, OS, VERSION, UPDATE_SHA256, SIZE], &mut printed, &mut FailingWriter);
    assert!(matches!(outcome, Err(LedgerError::Release(ReleaseError::Io(_)))));
    assert!(printed.is_empty());
    assert_eq!(fs::read(&bench.ledger)?, b"");
    Ok(())
}


#[test]
fn a_bad_argument_or_a_missing_seed_makes_no_ledger() -> TestResult {
    let bench = bench(SEED)?;
    let bad = ["1.2.3 linux", "1.2.3\nlinux", "01.2.3", ""];
    bad.iter().try_for_each(|version| -> TestResult {
        let outcome = sign(&bench, [OS, version, UPDATE_SHA256, SIZE])?.outcome;
        assert!(matches!(outcome, Err(LedgerError::Release(ReleaseError::BadField))));
        Ok(())
    })?;
    let missing = bench.directory.path().join("typo").to_string_lossy().into_owned();
    let outcome = write_release_signature(&[&missing, OS, VERSION, UPDATE_SHA256, SIZE], &mut Vec::new(), &mut Vec::new());
    assert!(matches!(outcome, Err(LedgerError::Release(ReleaseError::SeedFile(_)))));
    assert_eq!(fs::read_dir(bench.directory.path())?.count(), 1);
    Ok(())
}


#[test]
fn a_directory_in_the_place_of_the_ledger_is_refused() -> TestResult {
    let bench = bench_with("not a seed")?;
    fs::create_dir(&bench.ledger)?;
    let outcome = sign(&bench, [OS, VERSION, UPDATE_SHA256, SIZE])?.outcome;
    assert!(matches!(outcome, Err(LedgerError::Refused(SecretFileError::NotRegular { .. }))));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_ledger_open_to_others_or_with_another_name_is_refused() -> TestResult {
    use std::os::unix::fs::{symlink, PermissionsExt};
    const READABLE: u32 = 0o644;
    let good = line(OS, VERSION, UPDATE_SHA256, SIZE);
    let build = [OS, VERSION, UPDATE_SHA256, SIZE];

    let readable = bench_with("not a seed")?;
    private(&readable.ledger, good.as_bytes())?;
    fs::set_permissions(&readable.ledger, fs::Permissions::from_mode(READABLE))?;
    assert!(matches!(
        sign(&readable, build)?.outcome,
        Err(LedgerError::Refused(SecretFileError::Mode { .. }))
    ));

    let linked = bench_with("not a seed")?;
    let target = linked.directory.path().join("target");
    private(&target, good.as_bytes())?;
    symlink(&target, &linked.ledger)?;
    assert!(matches!(
        sign(&linked, build)?.outcome,
        Err(LedgerError::Refused(SecretFileError::Symlink { .. }))
    ));

    let dangling = bench_with("not a seed")?;
    let nowhere = dangling.directory.path().join("nowhere");
    symlink(&nowhere, &dangling.ledger)?;
    assert!(matches!(
        sign(&dangling, build)?.outcome,
        Err(LedgerError::Refused(SecretFileError::Symlink { .. }))
    ));
    assert!(!nowhere.exists());

    let named_twice = bench_with("not a seed")?;
    private(&named_twice.ledger, good.as_bytes())?;
    fs::hard_link(&named_twice.ledger, named_twice.directory.path().join("second"))?;
    let text = refusal(sign(&named_twice, build)?)?;
    assert_eq!(
        text,
        format!("ledger_refused: {}: it has 2 links, one is allowed", named_twice.ledger.display())
    );
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_handle_that_is_no_longer_the_named_file_is_refused() -> TestResult {
    use agent_command::release_ledger::judge_handle;
    let bench = bench(SEED)?;
    private(&bench.ledger, b"")?;
    let held = File::open(&bench.ledger)?;
    judge_handle(&held, &bench.ledger)?;
    fs::rename(&bench.ledger, bench.directory.path().join("moved"))?;
    assert!(matches!(
        judge_handle(&held, &bench.ledger),
        Err(LedgerError::Refused(SecretFileError::Io { .. }))
    ));
    private(&bench.ledger, b"")?;
    assert!(matches!(judge_handle(&held, &bench.ledger), Err(LedgerError::Replaced { .. })));
    Ok(())
}


#[test]
fn paths_that_cannot_be_opened_are_named() -> TestResult {
    assert!(matches!(judge_name(Path::new("a\0b")), Err(LedgerError::Io { .. })));
    let directory = tempdir()?;
    let nowhere = directory.path().join("absent").join("release.seed.signed");
    assert!(matches!(open_ledger(&nowhere), Err(LedgerError::Io { .. })));
    assert_eq!(ledger_path(Path::new("release.seed")), Path::new("release.seed.signed"));
    sync_directory(Path::new("release.seed.signed"))?;
    #[cfg(unix)]
    assert!(sync_directory(&nowhere).is_err());
    assert!(parse_build(b"linux").is_none());
    Ok(())
}


#[cfg(unix)]
mod two_runs {
    use super::{bench, line, other_sha256, Bench, TestResult, OS, SEED, SIZE, UPDATE_SHA256, VERSION};
    use crate::common::SharedBuffer;
    use agent_command::release::write_release_signature;
    use agent_command::release_ledger::LedgerError;
    use std::error::Error;
    use std::fs;
    use std::io::{self, Write};
    use std::os::unix::fs::MetadataExt;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;


    const HANG_GUARD: Duration = Duration::from_secs(60);


    const RUNS: usize = 2;


    const LOOKS: usize = 1_000;


    const PAUSE: Duration = Duration::from_millis(10);


    /// Holds the first run at its notice: after the ledger was read, before its line is written.
    struct HeldNotice {
        reached: Sender<()>,
        go: Receiver<()>,
    }


    impl Write for HeldNotice {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if buffer.ends_with(b"\n") {
                self.reached.send(()).map_err(io::Error::other)?;
                self.go.recv_timeout(HANG_GUARD).map_err(io::Error::other)?;
            }
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }


    fn run<Notices: Write + Send + 'static>(bench: &Bench, version: &str, sha256: &str, mut notices: Notices) -> JoinHandle<Result<(), LedgerError>> {
        let (seed, version_text, digest) = (bench.seed.clone(), version.to_owned(), sha256.to_owned());
        thread::spawn(move || write_release_signature(&[&seed, OS, &version_text, &digest, SIZE], &mut Vec::new(), &mut notices))
    }


    fn waits_for_the_lock(inode: u64) -> bool {
        fs::read_to_string("/proc/locks").is_ok_and(|text| text.lines().any(|held| held.contains("->") && held.contains(&format!(":{inode} "))))
    }


    /// The second run starts while the first is held; the first goes on once the second waits for the lock, or has ended without it.
    fn overlapped(bench: &Bench, second_version: &str) -> Result<[Result<(), LedgerError>; RUNS], Box<dyn Error>> {
        let (reached, at_notice) = channel();
        let (release, go) = channel();
        let first = run(bench, VERSION, UPDATE_SHA256, HeldNotice { reached, go });
        at_notice.recv_timeout(HANG_GUARD)?;
        let inode = fs::metadata(&bench.ledger)?.ino();
        let told = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
        let second = run(bench, second_version, &other_sha256(), told.clone());
        let seen = (0..LOOKS).any(|_| {
            let settled = second.is_finished() || waits_for_the_lock(inode);
            if !settled {
                thread::sleep(PAUSE);
            }
            settled
        });
        release.send(())?;
        let outcomes = [first, second].map(|thread| thread.join().map_err(|_| "a run panicked"));
        let [first_outcome, second_outcome] = outcomes;
        assert!(seen, "the second run neither waited nor ended");
        assert!(told.0.lock().map_err(|_| "poisoned")?.is_empty());
        Ok([first_outcome?, second_outcome?])
    }


    #[test]
    fn two_builds_of_one_version_at_once_give_one_signature() -> TestResult {
        let bench = bench(SEED)?;
        let [first, second] = overlapped(&bench, VERSION)?;
        first?;
        assert!(matches!(second, Err(LedgerError::AlreadySigned { .. })));
        assert_eq!(fs::read_to_string(&bench.ledger)?, line(OS, VERSION, UPDATE_SHA256, SIZE));
        Ok(())
    }


    #[test]
    fn two_versions_at_once_keep_both_lines() -> TestResult {
        let bench = bench(SEED)?;
        let [first, second] = overlapped(&bench, "1.2.4")?;
        first?;
        second?;
        let both = [line(OS, VERSION, UPDATE_SHA256, SIZE), line(OS, "1.2.4", &other_sha256(), SIZE)].concat();
        assert_eq!(fs::read_to_string(&bench.ledger)?, both);
        Ok(())
    }
}
