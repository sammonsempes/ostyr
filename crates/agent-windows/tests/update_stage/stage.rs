use crate::isolation_common as isolation;
use crate::pe::{pe_file, sysmon_spec};
use crate::rig::{
    digest_of, fetches, keys_text, order_for, pe_with, put, rig_good, rig_with, stage_names, stage_path, staged_of, update_dir, writing, Rig,
    DIGEST_CHARS, FAR, NEWER, NOW, OTHER_SEED, RUNNING, SEED, SEED_BYTES,
};
use crate::types::{Behaviour, Failure, TestResult};
use agent_channel::error::FetchError;
use agent_channel::model::{StagingDir, StagingFault};
use agent_command::model::RELEASE_SIGNATURE_BYTES;
use agent_windows::policy::WORD_STATE_UNREADABLE;
use agent_windows::policy_change::WORD_BUSY;
use agent_windows::update_stage::{
    audit_logged, check_version, create_staged_file, directory_entries, entry_exists, expected_parts, fetch_word, inspect_staged, is_absent,
    parse_rolled_back, read_capped, reap_at_start, reap_stage, release_version_key, remove_if_present, remove_staged_file, signature_word,
    stage_update, staged_file_name, verify_staged, StageEnv, HIGHEST_FILE, PENDING_FILE, ROLLED_BACK_FILE, WORD_BAD_SIGNATURE, WORD_DIGEST_MISMATCH,
    WORD_FETCH_FAILED, WORD_KEYS_INVALID, WORD_KEY_NOT_LIVE, WORD_KEY_REVOKED, WORD_NOT_NEWER, WORD_NO_SPACE, WORD_ROLLED_BACK, WORD_SIZE_MISMATCH,
    WORD_VERSION_MISMATCH,
};
use agent_windows::update_stage::{UpdateOrder, WORD_STAGED};
use std::fs;
use std::path::Path;
use sys_windows::types::DirAclError;
use tokio::runtime::Handle;


const OLDER: &str = "0.0.9";


const TEN: &str = "0.10.0";


const NINE: &str = "0.9.0";


const BIG_PART: &str = "70000.0.0";


const SHORT: u64 = 3;


const TEN_PARTS: [u16; 4] = [0, 10, 0, 0];


const TEN_KEY: (u64, u64, u64) = (0, 10, 0);


const SMALL_KEY: (u64, u64, u64) = (1, 2, 3);


const SMALL_PARTS: [u16; 4] = [1, 2, 3, 0];


const ABOVE_PE: u64 = 70_000;


const TWO_FETCHES: usize = 2;


const NOT_UTF8: [u8; 3] = [0xff, 0xfe, b'\n'];


const FAILURE_CASES: usize = 8;


const STAGED_COUNT: usize = 2;


const OVER_ROLLED: usize = 17;


const OVER_KEYS: usize = 20_000;


const PARTS: [u16; 4] = [0, 2, 0, 0];


const OTHER_PARTS: [u16; 4] = [0, 3, 0, 0];


fn staged(rig: &Rig, order: &UpdateOrder) -> Result<(), &'static str> {
    stage_update(&rig.env, order, &Handle::current())
}


fn good_content() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    pe_with(PARTS)
}


fn plant(rig: &Rig, name: &str, text: &str) -> TestResult {
    fs::create_dir_all(update_dir(rig))?;
    fs::write(update_dir(rig).join(name), text)?;
    Ok(())
}


#[tokio::test]
async fn a_good_order_stages_the_exact_file_and_nothing_else() -> TestResult {
    let content = good_content()?;
    let rig = rig_good(&content)?;
    let order = order_for(&content, NEWER, SEED)?;
    assert_eq!(staged(&rig, &order), Ok(()));
    assert_eq!(stage_names(&rig), vec![format!("{}.exe", order.sha256)]);
    assert_eq!(fs::read(stage_path(rig.root.path()).join(format!("{}.exe", order.sha256)))?, content);
    assert_eq!(fetches(&rig), 1);
    assert_eq!(WORD_STAGED, "staged");
    Ok(())
}


#[tokio::test]
async fn a_bad_signature_is_refused_before_any_directory_or_fetch() -> TestResult {
    let content = good_content()?;
    let rig = rig_good(&content)?;
    let sha256 = digest_of(&content);
    let size = u64::try_from(content.len())?;
    let other_seed = order_for(&content, NEWER, OTHER_SEED)?;
    let other_version = UpdateOrder {
        version: TEN.to_owned(),
        ..order_for(&content, NEWER, SEED)?
    };
    let other_size = UpdateOrder {
        size: size + 1,
        ..order_for(&content, NEWER, SEED)?
    };
    let other_digest = UpdateOrder {
        sha256: digest_of(b"other"),
        ..order_for(&content, NEWER, SEED)?
    };
    let flipped = UpdateOrder {
        signature: [0; RELEASE_SIGNATURE_BYTES],
        ..order_for(&content, NEWER, SEED)?
    };
    [other_seed, other_version, other_size, other_digest, flipped]
        .iter()
        .try_for_each(|order| -> TestResult {
            assert_eq!(staged(&rig, order), Err(WORD_BAD_SIGNATURE), "{order:?}");
            Ok(())
        })?;
    assert_eq!(fetches(&rig), 0);
    assert!(!update_dir(&rig).exists());
    assert_eq!(sha256.len(), DIGEST_CHARS);
    Ok(())
}


#[tokio::test]
async fn a_revoked_a_not_live_and_an_unusable_keys_file_have_their_own_words() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let cases = [
        (keys_text(true, FAR), WORD_KEY_REVOKED),
        (keys_text(false, NOW - 1), WORD_KEY_NOT_LIVE),
        ("keys: []\n".to_owned(), WORD_KEYS_INVALID),
        ("not: [valid".to_owned(), WORD_KEYS_INVALID),
        ("x".repeat(OVER_KEYS), WORD_KEYS_INVALID),
    ];
    cases.iter().try_for_each(|(text, word)| -> TestResult {
        let rig = rig_good(&content)?;
        fs::write(rig.root.path().join("release-keys.yaml"), text)?;
        assert_eq!(staged(&rig, &order), Err(*word));
        assert_eq!(fetches(&rig), 0);
        Ok(())
    })?;
    let missing = rig_good(&content)?;
    fs::remove_file(missing.root.path().join("release-keys.yaml"))?;
    assert_eq!(staged(&missing, &order), Err(WORD_KEYS_INVALID));
    Ok(())
}


#[tokio::test]
async fn the_version_must_be_strictly_newer_than_the_running_one_compared_as_numbers() -> TestResult {
    let content = good_content()?;
    let rig = rig_good(&content)?;
    assert_eq!(staged(&rig, &order_for(&content, RUNNING, SEED)?), Err(WORD_NOT_NEWER));
    assert_eq!(staged(&rig, &order_for(&content, OLDER, SEED)?), Err(WORD_NOT_NEWER));
    assert_eq!(fetches(&rig), 0);
    let ten_content = pe_with(TEN_PARTS)?;
    let ten = rig_good(&ten_content)?;
    let order = order_for(&ten_content, TEN, SEED)?;
    let numeric = StageEnv { version: NINE, ..ten.env };
    assert_eq!(stage_update(&numeric, &order, &Handle::current()), Ok(()));
    Ok(())
}


#[tokio::test]
async fn highest_raises_the_floor_an_absent_one_is_no_floor_and_a_corrupt_one_is_unreadable() -> TestResult {
    let content = good_content()?;
    let rig = rig_good(&content)?;
    let order = order_for(&content, NEWER, SEED)?;
    plant(&rig, HIGHEST_FILE, "0.2.0\n")?;
    assert_eq!(staged(&rig, &order), Err(WORD_NOT_NEWER));
    plant(&rig, HIGHEST_FILE, "0.1.9\n")?;
    assert_eq!(staged(&rig, &order), Ok(()));
    let corrupt = ["garbage\n", "0.1.0", "0.1.0\n\n", "01.0.0\n", "+0.1.0\n"];
    corrupt.iter().try_for_each(|text| -> TestResult {
        let other = rig_good(&content)?;
        plant(&other, HIGHEST_FILE, text)?;
        assert_eq!(staged(&other, &order), Err(WORD_STATE_UNREADABLE), "{text:?}");
        assert_eq!(fetches(&other), 0);
        Ok(())
    })?;
    let oversized = rig_good(&content)?;
    plant(&oversized, HIGHEST_FILE, &"0".repeat(OVER_KEYS))?;
    assert_eq!(staged(&oversized, &order), Err(WORD_STATE_UNREADABLE));
    let directory = rig_good(&content)?;
    fs::create_dir_all(update_dir(&directory).join(HIGHEST_FILE))?;
    assert_eq!(staged(&directory, &order), Err(WORD_STATE_UNREADABLE));
    Ok(())
}


#[tokio::test]
async fn a_rolled_back_version_is_refused_first_and_a_corrupt_list_is_unreadable() -> TestResult {
    let content = good_content()?;
    let rig = rig_good(&content)?;
    let order = order_for(&content, NEWER, SEED)?;
    plant(&rig, ROLLED_BACK_FILE, "0.2.0\n")?;
    assert_eq!(staged(&rig, &order), Err(WORD_ROLLED_BACK));
    plant(&rig, HIGHEST_FILE, "0.5.0\n")?;
    assert_eq!(staged(&rig, &order), Err(WORD_ROLLED_BACK));
    plant(&rig, ROLLED_BACK_FILE, "0.3.0\n0.4.0\n")?;
    fs::remove_file(update_dir(&rig).join(HIGHEST_FILE))?;
    assert_eq!(staged(&rig, &order), Ok(()));
    ["0.2.0", "x\n", "0.2.0\n\n", &"0.3.0\n".repeat(OVER_ROLLED)]
        .iter()
        .try_for_each(|text| -> TestResult {
            let other = rig_good(&content)?;
            plant(&other, ROLLED_BACK_FILE, text)?;
            assert_eq!(staged(&other, &order), Err(WORD_STATE_UNREADABLE), "{text:?}");
            Ok(())
        })?;
    let binary = rig_good(&content)?;
    fs::create_dir_all(update_dir(&binary))?;
    fs::write(update_dir(&binary).join(ROLLED_BACK_FILE), NOT_UTF8)?;
    assert_eq!(staged(&binary, &order), Err(WORD_STATE_UNREADABLE));
    assert_eq!(parse_rolled_back(""), Ok(Vec::new()));
    Ok(())
}


#[tokio::test]
async fn a_pending_marker_makes_the_order_busy_before_any_fetch_and_keeps_the_staged_file() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let marked = rig_good(&content)?;
    assert_eq!(staged(&marked, &order), Ok(()));
    plant(&marked, PENDING_FILE, "x")?;
    assert_eq!(staged(&marked, &order), Err(WORD_BUSY));
    assert_eq!(fetches(&marked), 1);
    assert_eq!(stage_names(&marked), [format!("{}.exe", order.sha256)]);
    Ok(())
}


#[tokio::test]
async fn a_leftover_of_the_stage_is_removed_and_the_order_is_taken() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let occupied = rig_good(&content)?;
    assert_eq!(staged(&occupied, &order), Ok(()));
    fs::write(stage_path(occupied.root.path()).join("another"), "x")?;
    assert_eq!(staged(&occupied, &order), Ok(()));
    assert_eq!(fetches(&occupied), TWO_FETCHES);
    assert_eq!(stage_names(&occupied), [format!("{}.exe", order.sha256)]);
    Ok(())
}


#[tokio::test]
async fn a_leftover_that_cannot_be_removed_is_busy_until_it_can() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let blocked = rig_good(&content)?;
    let leftover = stage_path(blocked.root.path()).join("leftover");
    fs::create_dir_all(&leftover)?;
    assert_eq!(staged(&blocked, &order), Err(WORD_BUSY));
    assert_eq!(fetches(&blocked), 0);
    assert!(leftover.is_dir());
    fs::remove_dir(&leftover)?;
    assert_eq!(staged(&blocked, &order), Ok(()));
    Ok(())
}


#[tokio::test]
async fn a_link_left_in_the_stage_is_removed_and_its_target_is_kept() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let linked = rig_good(&content)?;
    let target = linked.root.path().join("kept");
    fs::write(&target, "kept")?;
    fs::create_dir_all(stage_path(linked.root.path()))?;
    std::os::unix::fs::symlink(&target, stage_path(linked.root.path()).join("link"))?;
    assert_eq!(staged(&linked, &order), Ok(()));
    assert_eq!(fs::read(&target)?, b"kept");
    assert_eq!(stage_names(&linked), [format!("{}.exe", order.sha256)]);
    Ok(())
}


#[tokio::test]
async fn a_size_the_pe_reader_cannot_read_is_refused_before_the_fetch() -> TestResult {
    let content = good_content()?;
    let rig = rig_good(&content)?;
    let sha256 = digest_of(&content);
    let size = sys_windows::pe_version::MAX_FILE_BYTES + 1;
    let signature = agent_command::release::sign_release(&[SEED; SEED_BYTES], "windows", NEWER, &sha256, size)?;
    let order = UpdateOrder {
        size,
        signature,
        ..order_for(&content, NEWER, SEED)?
    };
    assert_eq!(staged(&rig, &order), Err(WORD_SIZE_MISMATCH));
    assert_eq!(fetches(&rig), 0);
    Ok(())
}


fn failing(error: Failure) -> Behaviour {
    Box::new(move |sha256, _size, directory| {
        put(directory, sha256, b"partial").map_err(|_error| FetchError::Connect)?;
        Err(error())
    })
}


#[tokio::test]
async fn each_fetch_failure_has_its_closed_word_and_leaves_no_file() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let cases: [(Failure, &str); FAILURE_CASES] = [
        (|| FetchError::FreeSpace { available: 0, needed: 1 }, WORD_NO_SPACE),
        (|| FetchError::Short { received: SHORT }, WORD_SIZE_MISMATCH),
        (|| FetchError::Oversize, WORD_SIZE_MISMATCH),
        (|| FetchError::TooLarge, WORD_SIZE_MISMATCH),
        (|| FetchError::DigestMismatch, WORD_DIGEST_MISMATCH),
        (|| FetchError::StagingDir(StagingFault::Missing), WORD_STATE_UNREADABLE),
        (|| FetchError::Connect, WORD_FETCH_FAILED),
        (|| FetchError::Idle, WORD_FETCH_FAILED),
    ];
    cases.iter().try_for_each(|(error, word)| -> TestResult {
        let rig = rig_with(failing(*error))?;
        assert_eq!(staged(&rig, &order), Err(*word));
        assert!(stage_names(&rig).is_empty(), "{word}");
        Ok(())
    })?;
    let exists = rig_with(Box::new(|_sha256, _size, _directory| Err(FetchError::Exists)))?;
    assert_eq!(staged(&exists, &order), Err(WORD_BUSY));
    Ok(())
}


#[test]
fn every_fetch_and_signature_variant_maps_to_one_word() -> TestResult {
    use agent_command::release::ReleaseError;
    assert_eq!(fetch_word(&FetchError::BadDigest), WORD_FETCH_FAILED);
    assert_eq!(fetch_word(&FetchError::EmptyFrame), WORD_FETCH_FAILED);
    assert_eq!(fetch_word(&FetchError::FrameTooLarge), WORD_FETCH_FAILED);
    assert_eq!(fetch_word(&FetchError::Deadline), WORD_FETCH_FAILED);
    assert_eq!(fetch_word(&FetchError::Io(std::io::Error::other("x"))), WORD_FETCH_FAILED);
    assert_eq!(signature_word(&ReleaseError::KeyUnknown), WORD_KEYS_INVALID);
    assert_eq!(signature_word(&ReleaseError::KeysInvalid), WORD_KEYS_INVALID);
    assert_eq!(signature_word(&ReleaseError::BadField), WORD_BAD_SIGNATURE);
    assert_eq!(signature_word(&ReleaseError::Hex), WORD_BAD_SIGNATURE);
    Ok(())
}


#[tokio::test]
async fn a_fetch_that_reports_staged_but_wrote_other_bytes_is_caught_by_the_second_hash() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let mut other = content.clone();
    other.reverse();
    let lying = rig_with(writing(other))?;
    assert_eq!(staged(&lying, &order), Err(WORD_DIGEST_MISMATCH));
    assert!(stage_names(&lying).is_empty());
    let short = rig_with(writing(content.get(..content.len() - 1).ok_or("empty")?.to_vec()))?;
    assert_eq!(staged(&short, &order), Err(WORD_DIGEST_MISMATCH));
    assert!(stage_names(&short).is_empty());
    let nothing = rig_with(Box::new(|sha256, size, directory| Ok(staged_of(sha256, size, directory))))?;
    assert_eq!(staged(&nothing, &order), Err(WORD_FETCH_FAILED));
    let directory = rig_with(Box::new(|sha256, size, stage| {
        fs::create_dir(stage.join(format!("{sha256}.exe"))).map_err(|_error| FetchError::Connect)?;
        Ok(staged_of(sha256, size, stage))
    }))?;
    assert_eq!(staged(&directory, &order), Err(WORD_FETCH_FAILED));
    let mut longer = content.clone();
    longer.push(0);
    let long = rig_with(writing(longer))?;
    assert_eq!(staged(&long, &order), Err(WORD_DIGEST_MISMATCH));
    assert!(stage_names(&long).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_staged_pe_of_another_version_or_no_pe_at_all_is_a_version_mismatch_and_leaves_no_file() -> TestResult {
    let other = pe_with(OTHER_PARTS)?;
    let order = order_for(&other, NEWER, SEED)?;
    let rig = rig_good(&other)?;
    assert_eq!(staged(&rig, &order), Err(WORD_VERSION_MISMATCH));
    assert!(stage_names(&rig).is_empty());
    let plain = b"not a pe image at all".to_vec();
    let plain_order = order_for(&plain, NEWER, SEED)?;
    let plain_rig = rig_good(&plain)?;
    assert_eq!(staged(&plain_rig, &plain_order), Err(WORD_VERSION_MISMATCH));
    assert!(stage_names(&plain_rig).is_empty());
    let sysmon = pe_file(&sysmon_spec())?;
    let sysmon_order = order_for(&sysmon, NEWER, SEED)?;
    let sysmon_rig = rig_good(&sysmon)?;
    assert_eq!(staged(&sysmon_rig, &sysmon_order), Err(WORD_VERSION_MISMATCH));
    let big = pe_with([0, 0, 0, 0])?;
    let big_order = order_for(&big, BIG_PART, SEED)?;
    let big_rig = rig_good(&big)?;
    assert_eq!(staged(&big_rig, &big_order), Err(WORD_VERSION_MISMATCH));
    assert!(stage_names(&big_rig).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_directory_the_judge_refuses_stops_the_order_before_the_fetch() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let rig = rig_good(&content)?;
    let calls = std::sync::Arc::clone(&rig.calls);
    let refused = StageEnv {
        protect: |_path| Err(sys_windows::types::ServiceError::NotElevated),
        ..rig.env
    };
    assert_eq!(stage_update(&refused, &order, &Handle::current()), Err(WORD_STATE_UNREADABLE));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let second = rig_good(&content)?;
    let stage_refused = StageEnv {
        protect: |path| {
            if path.ends_with("stage") {
                Err(sys_windows::types::ServiceError::NotElevated)
            } else {
                isolation::protect_plain(path)
            }
        },
        ..second.env
    };
    assert_eq!(stage_update(&stage_refused, &order, &Handle::current()), Err(WORD_STATE_UNREADABLE));
    Ok(())
}


#[test]
fn the_staged_name_comes_from_a_digest_only() -> TestResult {
    let digest = digest_of(b"x");
    assert_eq!(staged_file_name(&digest), Some(format!("{digest}.exe")));
    ["../x", "", &digest.to_uppercase(), &format!("{digest}.exe"), "0.2.0", &digest[1..]]
        .iter()
        .for_each(|text| assert_eq!(staged_file_name(text), None, "{text}"));
    Ok(())
}


#[test]
fn the_version_key_accepts_only_the_release_grammar_and_the_pe_words_fit_sixteen_bits() -> TestResult {
    assert_eq!(release_version_key(TEN), Some(TEN_KEY));
    ["+1.0.0", "01.0.0", "1.2", "1.2.3.4", "", "1.x.3"]
        .iter()
        .for_each(|text| assert_eq!(release_version_key(text), None, "{text}"));
    assert_eq!(expected_parts(SMALL_KEY), Some(SMALL_PARTS));
    assert_eq!(expected_parts((ABOVE_PE, 0, 0)), None);
    assert_eq!(expected_parts((0, ABOVE_PE, 0)), None);
    assert_eq!(expected_parts((0, 0, ABOVE_PE)), None);
    Ok(())
}


fn staging_of(directory: &Path) -> Result<StagingDir, Box<dyn std::error::Error>> {
    Ok(StagingDir {
        handle: fs::File::open(directory)?,
        path: directory.to_path_buf(),
    })
}


#[test]
fn the_staged_file_is_created_new_named_by_the_digest_and_removed_by_name() -> TestResult {
    let root = tempfile::tempdir()?;
    let directory = staging_of(root.path())?;
    let digest = digest_of(b"x");
    drop(create_staged_file(&directory, &digest)?);
    assert!(root.path().join(format!("{digest}.exe")).is_file());
    assert!(matches!(create_staged_file(&directory, &digest), Err(FetchError::Exists)));
    assert!(matches!(create_staged_file(&directory, "../x"), Err(FetchError::BadDigest)));
    let missing = StagingDir {
        path: root.path().join("missing"),
        ..staging_of(root.path())?
    };
    assert!(matches!(create_staged_file(&missing, &digest), Err(FetchError::Io(_))));
    remove_staged_file(&directory, &digest)?;
    assert!(!root.path().join(format!("{digest}.exe")).exists());
    assert!(remove_staged_file(&directory, &digest).is_err());
    assert_eq!(
        remove_staged_file(&directory, "../x").err().map(|error| error.kind()),
        Some(std::io::ErrorKind::InvalidInput)
    );
    Ok(())
}


#[test]
fn the_start_reaper_empties_the_stage_unless_a_marker_exists() -> TestResult {
    let root = tempfile::tempdir()?;
    assert_eq!(reap_stage(root.path())?, 0);
    let update = root.path().join("update");
    let stage = update.join("stage");
    fs::create_dir_all(&stage)?;
    assert_eq!(reap_stage(root.path())?, 0);
    fs::write(stage.join("a.exe"), "x")?;
    fs::write(stage.join("b.exe"), "x")?;
    fs::write(update.join(PENDING_FILE), "x")?;
    assert_eq!(reap_stage(root.path())?, 0);
    assert!(stage.join("a.exe").exists());
    fs::remove_file(update.join(PENDING_FILE))?;
    assert_eq!(reap_at_start(root.path()), STAGED_COUNT);
    assert!(fs::read_dir(&stage)?.next().is_none());
    fs::remove_dir(&stage)?;
    assert_eq!(reap_stage(root.path())?, 0);
    fs::create_dir_all(stage.join("inner"))?;
    assert!(reap_stage(root.path()).is_err());
    assert_eq!(reap_at_start(root.path()), 0);
    assert_eq!(directory_entries(&stage)?.len(), 1);
    Ok(())
}


#[test]
fn an_absent_file_is_told_from_any_other_judge_refusal() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("nothing");
    assert_eq!(read_capped(isolation::open_plain, &path, SHORT)?, None);
    fs::write(&path, "abc")?;
    assert_eq!(read_capped(isolation::open_plain, &path, SHORT)?, Some(b"abc".to_vec()));
    assert_eq!(read_capped(isolation::open_plain, &path, SHORT - 1), Err(WORD_STATE_UNREADABLE));
    assert!(is_absent(&DirAclError::FileOpen {
        path: path.clone(),
        kind: std::io::ErrorKind::NotFound
    }));
    assert!(!is_absent(&DirAclError::InUse { path }));
    Ok(())
}


const NUL_PATH: &str = "a\0b";


fn in_use(path: &Path) -> Result<fs::File, DirAclError> {
    Err(DirAclError::InUse { path: path.to_path_buf() })
}


fn lenient(path: &Path) -> Result<fs::File, DirAclError> {
    fs::File::open(path).map_err(|source| DirAclError::Open {
        path: path.to_path_buf(),
        kind: if source.kind() == std::io::ErrorKind::NotADirectory {
            std::io::ErrorKind::NotFound
        } else {
            source.kind()
        },
    })
}


fn write_only(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new().write(true).open(path)
}


#[test]
fn a_judge_refusal_other_than_absence_is_state_unreadable_and_only_not_found_is_absence() -> TestResult {
    let root = tempfile::tempdir()?;
    assert_eq!(read_capped(in_use, &root.path().join("x"), SHORT), Err(WORD_STATE_UNREADABLE));
    assert!(!is_absent(&DirAclError::Open {
        path: root.path().to_path_buf(),
        kind: std::io::ErrorKind::PermissionDenied
    }));
    assert!(!is_absent(&DirAclError::FileOpen {
        path: root.path().to_path_buf(),
        kind: std::io::ErrorKind::PermissionDenied
    }));
    Ok(())
}


#[tokio::test]
async fn the_rolled_back_file_over_its_cap_and_a_running_version_that_is_no_version_are_unreadable() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let big = rig_good(&content)?;
    plant(&big, ROLLED_BACK_FILE, &"0.3.0\n".repeat(OVER_ROLLED * OVER_ROLLED))?;
    assert_eq!(staged(&big, &order), Err(WORD_STATE_UNREADABLE));
    let rig = rig_good(&content)?;
    let odd = StageEnv {
        version: "x",
        ..isolation::stage_base(rig.root.path())?
    };
    assert_eq!(check_version(&odd, &order, &update_dir(&rig)), Err(WORD_STATE_UNREADABLE));
    let nothing = UpdateOrder {
        version: "x".to_owned(),
        ..order
    };
    assert_eq!(check_version(&rig.env, &nothing, &update_dir(&rig)), Err(WORD_BAD_SIGNATURE));
    Ok(())
}


#[tokio::test]
async fn a_directory_that_cannot_be_listed_or_stated_is_state_unreadable_before_any_fetch() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let listing = rig_good(&content)?;
    fs::create_dir_all(update_dir(&listing))?;
    fs::write(update_dir(&listing).join("stage"), "x")?;
    let first = StageEnv {
        protect: |path| {
            fs::File::open(path.parent().ok_or(sys_windows::types::ServiceError::NotElevated)?)
                .map(|handle| sys_windows::types::ProtectedDir {
                    path: path.to_path_buf(),
                    handle,
                })
                .map_err(|_error| sys_windows::types::ServiceError::NotElevated)
        },
        ..listing.env
    };
    assert_eq!(stage_update(&first, &order, &Handle::current()), Err(WORD_STATE_UNREADABLE));
    assert_eq!(listing.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let statting = rig_good(&content)?;
    fs::write(update_dir(&statting), "x")?;
    let second = StageEnv {
        open: lenient,
        protect: |path| {
            fs::File::open(path.parent().ok_or(sys_windows::types::ServiceError::NotElevated)?)
                .map(|handle| sys_windows::types::ProtectedDir {
                    path: path.to_path_buf(),
                    handle,
                })
                .map_err(|_error| sys_windows::types::ServiceError::NotElevated)
        },
        ..isolation::stage_base(statting.root.path())?
    };
    let keyed = StageEnv {
        now: crate::rig::now_fixed,
        ..second
    };
    assert_eq!(stage_update(&keyed, &order, &Handle::current()), Err(WORD_STATE_UNREADABLE));
    Ok(())
}


#[test]
fn a_stat_that_fails_is_an_error_and_the_helpers_name_the_cases() -> TestResult {
    assert!(entry_exists(Path::new(NUL_PATH)).is_err());
    assert!(reap_stage(Path::new(NUL_PATH)).is_err());
    assert!(directory_entries(Path::new("/nonexistent-stage-directory")).is_err());
    let root = tempfile::tempdir()?;
    assert!(!remove_if_present(&root.path().join("none"))?);
    fs::create_dir(root.path().join("dir"))?;
    assert!(remove_if_present(&root.path().join("dir")).is_err());
    fs::create_dir_all(root.path().join("update"))?;
    fs::write(root.path().join("update").join("stage"), "x")?;
    assert!(reap_stage(root.path()).is_err());
    fs::remove_file(root.path().join("update").join("stage"))?;
    let blocked = tempfile::tempdir()?;
    fs::write(blocked.path().join("update"), "x")?;
    assert!(reap_stage(blocked.path()).is_err());
    Ok(())
}


#[tokio::test]
async fn the_second_check_refuses_a_name_that_is_no_digest_and_a_file_that_cannot_be_read() -> TestResult {
    let content = good_content()?;
    let order = order_for(&content, NEWER, SEED)?;
    let rig = rig_good(&content)?;
    let bad = UpdateOrder {
        sha256: "../x".to_owned(),
        ..order.clone()
    };
    assert_eq!(verify_staged(&rig.env, rig.root.path(), &bad), Err(WORD_DIGEST_MISMATCH));
    let unreadable = StageEnv {
        open_staged: write_only,
        ..isolation::stage_base(rig.root.path())?
    };
    let path = rig.root.path().join("file");
    fs::write(&path, &content)?;
    assert_eq!(inspect_staged(&unreadable, &path, &order), Err(WORD_FETCH_FAILED));
    assert_eq!(inspect_staged(&rig.env, &rig.root.path().join("none"), &order), Err(WORD_FETCH_FAILED));
    Ok(())
}


#[test]
fn a_failing_audit_log_is_reported_not_swallowed() -> TestResult {
    let failing = core_audit::log::genesis_log(fs::File::open("/dev/null")?);
    let order = agent_windows::dispatch::AdminOrder {
        kind: agent_windows::dispatch::AdminKind::Update,
        key_class: agent_command::model::KeyClass::Routine,
        sequence: 1,
        issued_at: 1,
    };
    let context = core_config::reload::ReloadContext {
        actor_id: "a".to_owned(),
        tenant: "lab".to_owned(),
        module: "m".to_owned(),
        target: "t".to_owned(),
        origin: "o".to_owned(),
    };
    let entry = agent_windows::dispatch::command_entry(&context, order, &Ok("staged".to_owned()), None);
    assert!(!audit_logged(&failing, entry.clone()));
    let root = tempfile::tempdir()?;
    let working = core_audit::log::genesis_log(fs::OpenOptions::new().create(true).append(true).open(root.path().join("log"))?);
    assert!(audit_logged(&working, entry));
    Ok(())
}
