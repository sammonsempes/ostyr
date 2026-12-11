use crate::types::TestResult;
use agent_linux::model::StateDir;
use agent_linux::scan_rules::{
    check_rule, check_rules_dir, clean_leftovers, clean_leftovers_with, compile_rules_with, compile_scan_rules, contains_include, fault_word,
    judge_rule, load_fault, no_between, prepare_work_dir, remove_leftover, rule_names, scan_limits, scan_yr, Leftovers, RulesFault, COMPILE_SECONDS,
    INCLUDE_WORD, MAX_LEFTOVER_ENTRIES, MAX_RULE_BYTES, MAX_RULE_FILES, MAX_YR_OUTPUT_BYTES, REASON_CHANGED, REASON_INCLUDE, REASON_NOT_REGULAR,
    REASON_NOT_ROOT, REASON_SHARED, REASON_TOO_LARGE, REASON_TOO_MANY, REASON_UNREADABLE, REASON_WORK_DIR, REASON_WRITABLE, SCAN_FILE_SECONDS,
    WORD_NO_RULES, WORD_PROGRAM_REFUSED, WORD_RULES_FAILED, WORD_RULES_REFUSED, WORK_DIR_NAME, YARA_RULES_DIR, YR_PATH,
};
use ndr::error::NdrError;
use ndr::model::{Limits, Yr};
use ndr::rules::Rules;
use rustix::fs::{renameat, statat, AtFlags};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use tempfile::{tempdir, Builder, TempDir};


const GOOD_RULE: &str = "rule eicar { strings: $a = \"EICAR\" condition: $a }";


const BAD_RULE: &str = "rule broken { condition: undefined_identifier }";


const INCLUDING_RULE: &str = "include \"other.yar\"\nrule a { condition: true }";


const NOBODY: u32 = 65_534;


const MODE_EXECUTABLE: u32 = 0o755;


const MODE_PRIVATE: u32 = 0o700;


const MODE_OPEN: u32 = 0o777;


const MODE_RULE: u32 = 0o644;


const MODE_GROUP_WRITABLE: u32 = 0o664;


const MODE_OTHER_WRITABLE: u32 = 0o646;


const MODE_DIR_GROUP_WRITABLE: u32 = 0o775;


const MODE_MASK: u32 = 0o777;


const TWO_FILES: usize = 2;


const SMALL_RULE_BYTES: u64 = 8;


const CROWD: usize = 1_030;


const PINNED_RULE_FILES: usize = 256;


const PINNED_RULE_BYTES: u64 = 1_048_576;


const PINNED_OUTPUT_BYTES: usize = 65_536;


const PINNED_COMPILE_SECONDS: u64 = 60;


const PINNED_FILE_SECONDS: u64 = 10;


const REMOVED_WORKSPACES: u64 = 2;


const KEPT_WORKSPACES: u64 = 4;


const FAKE_YR_BODY: &str = r#"#!/bin/sh
case "$1" in
compile)
    out="$3"
    shift 4
    for source in "$@"; do
        if /bin/grep -q undefined_identifier "$source"; then
            echo "error: unknown identifier" >&2
            exit 1
        fi
    done
    : > "$out"
    exit 0
    ;;
esac
exit 2
"#;


static FAKE_YR: LazyLock<Result<PathBuf, String>> = LazyLock::new(write_fake_yr);


fn write_fake_yr() -> Result<PathBuf, String> {
    let dir = Builder::new()
        .prefix("fake-yr-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| error.to_string())?
        .keep();
    let program = dir.join("yr");
    fs::write(&program, FAKE_YR_BODY).map_err(|error| error.to_string())?;
    fs::set_permissions(&program, fs::Permissions::from_mode(MODE_EXECUTABLE)).map_err(|error| error.to_string())?;
    Ok(program)
}


fn fake_yr() -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(FAKE_YR.as_ref().map_err(|error| error.clone())?.clone())
}


fn rules_dir() -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(MODE_EXECUTABLE))?;
    Ok(dir)
}


fn put(dir: &Path, name: &str, text: &str) -> TestResult {
    let path = dir.join(name);
    fs::write(&path, text)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(MODE_RULE))?;
    Ok(())
}


fn handle_of(dir: &Path) -> Result<OwnedFd, Box<dyn std::error::Error>> {
    Ok(OwnedFd::from(File::open(dir)?))
}


fn refused(reason: &'static str) -> Result<(), RulesFault> {
    Err(RulesFault::RulesRefused(reason))
}


fn one_rule_checked(dir: &Path, name: &str) -> Result<(), RulesFault> {
    let handle = handle_of(dir).map_err(|_| RulesFault::RulesFailed)?;
    let entry = CString::new(name).map_err(|_| RulesFault::RulesFailed)?;
    check_rule(&handle, &entry, MAX_RULE_BYTES, no_between)
}


fn work_for(state: &Path) -> Result<(TempDir, Yr), Box<dyn std::error::Error>> {
    let work = tempdir()?;
    let yr = Yr {
        program: fake_yr()?,
        work_dir: work.path().to_path_buf(),
    };
    assert!(state.is_dir());
    Ok((work, yr))
}


#[test]
fn the_consts_and_limits_are_the_binding_call() -> TestResult {
    assert_eq!(YR_PATH, "/usr/lib/ostyr-agent/yr");
    assert_eq!(YARA_RULES_DIR, "/etc/ostyr-agent/yara");
    let limits = scan_limits();
    assert_eq!(limits.max_rule_files, MAX_RULE_FILES);
    assert_eq!(limits.max_rule_files, PINNED_RULE_FILES);
    assert_eq!(limits.max_rule_bytes, MAX_RULE_BYTES);
    assert_eq!(limits.max_rule_bytes, PINNED_RULE_BYTES);
    assert_eq!(limits.max_output_bytes, MAX_YR_OUTPUT_BYTES);
    assert_eq!(limits.max_output_bytes, PINNED_OUTPUT_BYTES);
    assert_eq!(limits.compile_timeout.as_secs(), COMPILE_SECONDS);
    assert_eq!(limits.compile_timeout.as_secs(), PINNED_COMPILE_SECONDS);
    assert_eq!(limits.scan_timeout.as_secs(), SCAN_FILE_SECONDS);
    assert_eq!(limits.scan_timeout.as_secs(), PINNED_FILE_SECONDS);
    let yr = scan_yr(Path::new("/var/lib/ostyr"));
    assert_eq!(yr.program, Path::new(YR_PATH));
    assert_eq!(yr.work_dir, Path::new("/var/lib/ostyr/yara-work"));
    Ok(())
}


#[test]
fn every_fault_has_its_fixed_word() -> TestResult {
    assert_eq!(fault_word(&RulesFault::NoRules), WORD_NO_RULES);
    assert_eq!(fault_word(&RulesFault::ProgramRefused), WORD_PROGRAM_REFUSED);
    assert_eq!(fault_word(&RulesFault::RulesRefused(REASON_WRITABLE)), WORD_RULES_REFUSED);
    assert_eq!(fault_word(&RulesFault::RulesFailed), WORD_RULES_FAILED);
    assert_eq!(fault_word(&RulesFault::WorkDirRefused(REASON_WORK_DIR)), WORD_RULES_FAILED);
    assert_eq!(
        [WORD_NO_RULES, WORD_PROGRAM_REFUSED, WORD_RULES_REFUSED, WORD_RULES_FAILED],
        ["no_rules", "program_refused", "rules_refused", "rules_failed"]
    );
    Ok(())
}


#[test]
fn a_root_owned_directory_of_plain_rules_is_accepted() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    put(dir.path(), "b.yara", GOOD_RULE)?;
    put(dir.path(), "README", "notes")?;
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), Ok(()));
    Ok(())
}


#[test]
fn an_include_is_refused_before_any_compile_and_a_plain_rule_is_not() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", INCLUDING_RULE)?;
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), refused(REASON_INCLUDE));
    assert!(contains_include(INCLUDE_WORD));
    assert!(contains_include(b"x include y"));
    assert!(!contains_include(b"inclu"));
    assert!(!contains_include(GOOD_RULE.as_bytes()));
    assert!(!contains_include(b""));
    Ok(())
}


#[test]
fn a_group_or_other_writable_rule_is_refused_by_name() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    fs::set_permissions(dir.path().join("a.yar"), fs::Permissions::from_mode(MODE_GROUP_WRITABLE))?;
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), refused(REASON_WRITABLE));
    fs::set_permissions(dir.path().join("a.yar"), fs::Permissions::from_mode(MODE_OTHER_WRITABLE))?;
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), refused(REASON_WRITABLE));
    Ok(())
}


#[test]
fn a_rule_owned_by_someone_else_is_refused_by_name() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    chown(dir.path().join("a.yar"), Some(NOBODY), None)?;
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), refused(REASON_NOT_ROOT));
    Ok(())
}


#[test]
fn a_symlink_and_a_directory_are_not_regular() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "real.yar", GOOD_RULE)?;
    symlink(dir.path().join("real.yar"), dir.path().join("link.yar"))?;
    assert_eq!(one_rule_checked(dir.path(), "link.yar"), refused(REASON_NOT_REGULAR));
    fs::create_dir(dir.path().join("sub.yar"))?;
    assert_eq!(one_rule_checked(dir.path(), "sub.yar"), refused(REASON_NOT_REGULAR));
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), refused(REASON_NOT_REGULAR));
    Ok(())
}


#[test]
fn a_hard_linked_rule_is_refused_by_name() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    fs::hard_link(dir.path().join("a.yar"), dir.path().join("b.yar"))?;
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), refused(REASON_SHARED));
    Ok(())
}


#[test]
fn a_rule_over_the_byte_cap_is_refused_and_one_at_the_cap_is_not() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", "12345678")?;
    let at_cap = Limits {
        max_rule_bytes: SMALL_RULE_BYTES,
        ..scan_limits()
    };
    assert_eq!(check_rules_dir(dir.path(), &at_cap), Ok(()));
    put(dir.path(), "a.yar", "123456789")?;
    assert_eq!(check_rules_dir(dir.path(), &at_cap), refused(REASON_TOO_LARGE));
    Ok(())
}


#[test]
fn more_rule_files_than_the_cap_is_refused_and_the_cap_itself_is_not() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    put(dir.path(), "b.yar", GOOD_RULE)?;
    let at_cap = Limits {
        max_rule_files: TWO_FILES,
        ..scan_limits()
    };
    assert_eq!(check_rules_dir(dir.path(), &at_cap), Ok(()));
    put(dir.path(), "c.yar", GOOD_RULE)?;
    assert_eq!(check_rules_dir(dir.path(), &at_cap), refused(REASON_TOO_MANY));
    let handle = handle_of(dir.path())?;
    assert_eq!(
        rule_names(&handle, TWO_FILES).map(|names| names.len()),
        Err(RulesFault::RulesRefused(REASON_TOO_MANY))
    );
    Ok(())
}


#[test]
fn an_empty_or_missing_directory_is_no_rules() -> TestResult {
    let dir = rules_dir()?;
    assert_eq!(check_rules_dir(dir.path(), &scan_limits()), Err(RulesFault::NoRules));
    assert_eq!(check_rules_dir(&dir.path().join("absent"), &scan_limits()), Err(RulesFault::NoRules));
    Ok(())
}


#[test]
fn an_untrusted_directory_is_refused_by_its_reason() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(MODE_DIR_GROUP_WRITABLE))?;
    assert_eq!(
        check_rules_dir(dir.path(), &scan_limits()),
        refused("work directory is writable by group or others")
    );
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(MODE_EXECUTABLE))?;
    chown(dir.path(), Some(NOBODY), None)?;
    assert_eq!(
        check_rules_dir(dir.path(), &scan_limits()),
        refused("work directory is not owned by the caller")
    );
    chown(dir.path(), Some(0), None)?;
    Ok(())
}


#[test]
fn a_directory_that_is_a_file_cannot_be_read() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "plain", GOOD_RULE)?;
    assert_eq!(check_rules_dir(&dir.path().join("plain"), &scan_limits()), refused(REASON_UNREADABLE));
    Ok(())
}


#[test]
fn a_vanished_entry_is_unreadable_not_a_pass() -> TestResult {
    let dir = rules_dir()?;
    assert_eq!(one_rule_checked(dir.path(), "gone.yar"), refused(REASON_UNREADABLE));
    Ok(())
}


#[test]
fn a_listing_that_fails_is_unreadable() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "file", "x")?;
    let handle = handle_of(&dir.path().join("file"))?;
    assert_eq!(
        rule_names(&handle, 1).map(|names| names.len()),
        Err(RulesFault::RulesRefused(REASON_UNREADABLE))
    );
    Ok(())
}


fn swap_in(dir: &OwnedFd, name: &CStr) {
    if name.to_bytes() == b"a.yar" {
        let moved = renameat(dir, "swap-in", dir, name);
        if moved.is_err() {
            tracing::warn!("the swap did not happen");
        }
    }
}


#[test]
fn a_rule_swapped_between_the_listing_and_the_open_is_refused() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    put(dir.path(), "swap-in", GOOD_RULE)?;
    let handle = handle_of(dir.path())?;
    let name = CString::new("a.yar")?;
    assert_eq!(check_rule(&handle, &name, MAX_RULE_BYTES, swap_in), refused(REASON_CHANGED));
    Ok(())
}


#[test]
fn judge_rule_reads_the_stat_it_is_given() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    let stat = statat(handle_of(dir.path())?, "a.yar", AtFlags::SYMLINK_NOFOLLOW)?;
    assert_eq!(judge_rule(&stat), Ok(()));
    Ok(())
}


#[test]
fn rules_compile_through_the_program_and_the_compiled_file_exists() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    let (_work, yr) = work_for(dir.path())?;
    let rules = compile_scan_rules(&yr, dir.path())?;
    assert!(rules.compiled.is_file());
    Ok(())
}


#[test]
fn a_compile_error_is_rules_failed_and_a_rule_directory_without_rules_is_no_rules() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", BAD_RULE)?;
    let (_work, yr) = work_for(dir.path())?;
    assert_eq!(compile_scan_rules(&yr, dir.path()).map(|_| ()), Err(RulesFault::RulesFailed));
    let other = rules_dir()?;
    put(other.path(), "README", "notes")?;
    assert_eq!(compile_scan_rules(&yr, other.path()).map(|_| ()), Err(RulesFault::NoRules));
    Ok(())
}


#[test]
fn an_untrusted_program_is_refused_before_the_rules_are_looked_at() -> TestResult {
    let scratch = rules_dir()?;
    let program = scratch.path().join("yr");
    fs::write(&program, FAKE_YR_BODY)?;
    fs::set_permissions(&program, fs::Permissions::from_mode(MODE_OPEN))?;
    let work = tempdir()?;
    let yr = Yr {
        program,
        work_dir: work.path().to_path_buf(),
    };
    let missing_rules = scratch.path().join("absent");
    assert_eq!(compile_scan_rules(&yr, &missing_rules).map(|_| ()), Err(RulesFault::ProgramRefused));
    let absent = Yr {
        program: scratch.path().join("no-such-yr"),
        work_dir: work.path().to_path_buf(),
    };
    assert_eq!(compile_scan_rules(&absent, &missing_rules).map(|_| ()), Err(RulesFault::ProgramRefused));
    Ok(())
}


fn load_program_refused(_yr: &Yr, _dir: &Path, _limits: &Limits) -> Result<Rules, NdrError> {
    Err(NdrError::Program {
        path: PathBuf::from(YR_PATH),
        reason: "program changed after the check",
    })
}


fn load_no_rules(_yr: &Yr, _dir: &Path, _limits: &Limits) -> Result<Rules, NdrError> {
    Err(NdrError::NoRules)
}


fn load_spawn_failed(_yr: &Yr, _dir: &Path, _limits: &Limits) -> Result<Rules, NdrError> {
    Err(NdrError::Spawn(std::io::Error::from(std::io::ErrorKind::PermissionDenied)))
}


#[test]
fn each_failure_of_the_load_maps_to_its_word() -> TestResult {
    let dir = rules_dir()?;
    put(dir.path(), "a.yar", GOOD_RULE)?;
    let (_work, yr) = work_for(dir.path())?;
    let limits = scan_limits();
    assert_eq!(
        compile_rules_with(&yr, dir.path(), &limits, load_program_refused).map(|_| ()),
        Err(RulesFault::ProgramRefused)
    );
    assert_eq!(
        compile_rules_with(&yr, dir.path(), &limits, load_no_rules).map(|_| ()),
        Err(RulesFault::NoRules)
    );
    assert_eq!(
        compile_rules_with(&yr, dir.path(), &limits, load_spawn_failed).map(|_| ()),
        Err(RulesFault::RulesFailed)
    );
    assert_eq!(load_fault(&NdrError::NoRules), RulesFault::NoRules);
    Ok(())
}


fn state_in(dir: &Path) -> Result<StateDir, Box<dyn std::error::Error>> {
    Ok(StateDir { handle: File::open(dir)? })
}


#[test]
fn the_work_directory_is_made_private_through_the_state_handle_and_reused() -> TestResult {
    let state_dir = rules_dir()?;
    let state = state_in(state_dir.path())?;
    let yr = scan_yr(state_dir.path());
    prepare_work_dir(&state, &yr)?;
    let mode = fs::metadata(state_dir.path().join(WORK_DIR_NAME))?.permissions().mode() & MODE_MASK;
    assert_eq!(mode, MODE_PRIVATE);
    prepare_work_dir(&state, &yr)?;
    Ok(())
}


#[test]
fn a_group_writable_or_symlinked_work_directory_is_refused() -> TestResult {
    let state_dir = rules_dir()?;
    let state = state_in(state_dir.path())?;
    let yr = scan_yr(state_dir.path());
    fs::create_dir(state_dir.path().join(WORK_DIR_NAME))?;
    fs::set_permissions(state_dir.path().join(WORK_DIR_NAME), fs::Permissions::from_mode(MODE_OPEN))?;
    assert_eq!(
        prepare_work_dir(&state, &yr).map(|_| ()),
        Err(RulesFault::WorkDirRefused(REASON_WORK_DIR))
    );
    let linked = rules_dir()?;
    let other = rules_dir()?;
    symlink(other.path(), linked.path().join(WORK_DIR_NAME))?;
    let linked_state = state_in(linked.path())?;
    assert_eq!(
        prepare_work_dir(&linked_state, &scan_yr(linked.path())).map(|_| ()),
        Err(RulesFault::RulesRefused(REASON_UNREADABLE))
    );
    Ok(())
}


#[test]
fn a_path_that_names_another_directory_than_the_state_handle_is_refused() -> TestResult {
    let state_dir = rules_dir()?;
    let elsewhere = rules_dir()?;
    let state = state_in(state_dir.path())?;
    let yr = Yr {
        program: PathBuf::from(YR_PATH),
        work_dir: elsewhere.path().to_path_buf(),
    };
    assert_eq!(
        prepare_work_dir(&state, &yr).map(|_| ()),
        Err(RulesFault::WorkDirRefused(REASON_WORK_DIR))
    );
    Ok(())
}


#[test]
fn a_state_handle_that_is_not_a_directory_cannot_make_the_work_directory() -> TestResult {
    let scratch = rules_dir()?;
    put(scratch.path(), "file", "x")?;
    let state = StateDir {
        handle: File::open(scratch.path().join("file"))?,
    };
    assert_eq!(
        prepare_work_dir(&state, &scan_yr(scratch.path())).map(|_| ()),
        Err(RulesFault::RulesRefused(REASON_UNREADABLE))
    );
    Ok(())
}


#[test]
fn leftover_workspaces_are_removed_and_everything_else_stays() -> TestResult {
    let work = rules_dir()?;
    let full = work.path().join("ndr-rules-full");
    fs::create_dir(&full)?;
    put(&full, "rule-00000.yar", GOOD_RULE)?;
    put(&full, "rules.yarc", "x")?;
    fs::create_dir(work.path().join("ndr-rules-empty"))?;
    let outside = rules_dir()?;
    put(outside.path(), "precious", "keep")?;
    symlink(outside.path(), work.path().join("ndr-rules-link"))?;
    put(work.path(), "ndr-rules-file", "x")?;
    fs::create_dir(work.path().join("other"))?;
    fs::create_dir_all(work.path().join("ndr-rules-nested/deeper"))?;
    let foreign = work.path().join("ndr-rules-foreign");
    fs::create_dir(&foreign)?;
    chown(&foreign, Some(NOBODY), None)?;
    let handle = handle_of(work.path())?;
    let counts = clean_leftovers(&handle)?;
    assert_eq!(
        counts,
        Leftovers {
            removed: REMOVED_WORKSPACES,
            kept: KEPT_WORKSPACES,
            omitted: false
        }
    );
    assert!(!work.path().join("ndr-rules-full").exists());
    assert!(!work.path().join("ndr-rules-empty").exists());
    assert!(work.path().join("other").is_dir());
    assert!(work.path().join("ndr-rules-file").is_file());
    assert!(work.path().join("ndr-rules-nested/deeper").is_dir());
    assert!(work.path().join("ndr-rules-foreign").is_dir());
    assert!(outside.path().join("precious").is_file());
    assert!(fs::symlink_metadata(work.path().join("ndr-rules-link"))?.is_symlink());
    Ok(())
}


#[test]
fn a_symlink_leftover_is_refused_by_its_own_stat_not_the_target() -> TestResult {
    let work = rules_dir()?;
    let target = rules_dir()?;
    symlink(target.path(), work.path().join("ndr-rules-link"))?;
    let handle = handle_of(work.path())?;
    let name = CString::new("ndr-rules-link")?;
    assert_eq!(remove_leftover(&handle, &name, no_between), Err(rustix::io::Errno::PERM));
    assert!(target.path().is_dir());
    Ok(())
}


fn swap_workspace(work: &OwnedFd, name: &CStr) {
    if name.to_bytes() == b"ndr-rules-swapped" {
        let moved = renameat(work, "spare", work, name);
        if moved.is_err() {
            tracing::warn!("the swap did not happen");
        }
    }
}


#[test]
fn a_workspace_swapped_after_the_listing_is_kept() -> TestResult {
    let work = rules_dir()?;
    fs::create_dir(work.path().join("ndr-rules-swapped"))?;
    fs::create_dir(work.path().join("spare"))?;
    put(&work.path().join("spare"), "mine", "x")?;
    let handle = handle_of(work.path())?;
    let counts = clean_leftovers_with(&handle, swap_workspace)?;
    assert_eq!(counts.removed, 0);
    assert_eq!(counts.kept, 1);
    assert!(work.path().join("ndr-rules-swapped/mine").is_file());
    Ok(())
}


#[test]
fn a_crowd_of_workspaces_is_cut_at_the_cap_and_says_so() -> TestResult {
    let work = rules_dir()?;
    (0..CROWD).try_for_each(|index| fs::create_dir(work.path().join(format!("ndr-rules-{index:05}"))))?;
    let handle = handle_of(work.path())?;
    let counts = clean_leftovers(&handle)?;
    assert_eq!(counts.removed, MAX_LEFTOVER_ENTRIES as u64);
    assert_eq!(counts.kept, 0);
    assert!(counts.omitted);
    let again = clean_leftovers(&handle)?;
    assert!(!again.omitted);
    assert_eq!(again.removed, (CROWD - MAX_LEFTOVER_ENTRIES) as u64);
    Ok(())
}


#[test]
fn a_work_handle_that_is_not_a_directory_cannot_be_cleaned() -> TestResult {
    let scratch = rules_dir()?;
    put(scratch.path(), "file", "x")?;
    let handle = handle_of(&scratch.path().join("file"))?;
    assert_eq!(clean_leftovers(&handle), Err(RulesFault::RulesRefused(REASON_UNREADABLE)));
    Ok(())
}
