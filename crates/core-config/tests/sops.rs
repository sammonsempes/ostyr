#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use core_config::secret::SecretRef;
use core_config::secret_check::{run, run_reporting, CheckError, USAGE};
use core_config::secret_file::SecretFileError;
use core_config::sops::{
    extract_expression, is_yaml_name, parse_reference, resolve_secret, resolve_secret_with, sops_settings, SopsError, SopsFailure, SopsSettings,
    MAX_CONCURRENT_SOPS, MAX_FILE_NAME_BYTES, MAX_KEY_SEGMENTS, MAX_SEGMENT_BYTES,
};
use core_config::sops_document::{
    check_metadata, check_target, identity_lines, is_age_recipient, key_file_failure, parse_document_text, read_identity, MAX_AGE_KEY_BYTES,
    NOT_STRICT,
};
use core_config::sops_file::{
    descend, directory_failure, errno_failure, judge_file, judge_stat, read_capped, read_sops_file, read_step, DIRECTORY_FLAGS, LINK_REASON,
    MAX_SOPS_FILE_BYTES, STICKY_PARENT,
};
use core_config::sops_run::{
    acquire, build_command, check_home, ensure_same, gather_step, note_failure, production_run, program_failure, take_pipe, wait_exit, Gathered,
    Piece, SopsRun, EMPTY_HOME, MAX_STDOUT_BYTES, SOPS_DEADLINE, SOPS_PROGRAM,
};
use core_config::trusted_dir::TrustedDirError;
use core_config::trusted_program::TrustedProgramError;
use rustix::fs::{openat, Mode};
use rustix::io::Errno;
use secrecy::ExposeSecret;
use serde_json::Value;
use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use types::TestResult;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const LONE_BYTE: [u8; 1] = [0xff];


const SMALL_CAP: usize = 2;


const MODE_644: u32 = 0o644;


const MODE_620: u32 = 0o620;


const MODE_602: u32 = 0o602;


const FAIL_EXIT: i32 = 3;


const HOME_NAME: &str = "home";


const PRIVATE_DIRECTORY: u32 = 0o700;


const PRIVATE_FILE: u32 = 0o600;


const EXECUTABLE: u32 = 0o755;


const GROUP_WRITABLE: u32 = 0o775;


const GROUP_READABLE_FILE: u32 = 0o640;


const OTHER_OWNER: u32 = 4242;


const SHORT_DEADLINE: Duration = Duration::from_millis(400);


const LONG_DEADLINE: Duration = Duration::from_secs(120);


const RECIPIENT_BODY_BYTES: usize = 58;


const IDENTITY: &str = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ";


const MARKER: &str = "MARKERVALUE";


const ENC_VALUE: &str = "ENC[AES256_GCM,data:abc,iv:abc,tag:abc,type:str]";


const STDOUT_CAP: usize = 65_536;


const BIG_VALUE_BYTES: usize = 200_000;


const SCRIPTS: [(&str, &str); 13] = [
    ("ok.sh", "#!/bin/sh\n/bin/cat >/dev/null\nprintf 's3cr3t\\n'\n"),
    ("bare.sh", "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'bare'\n"),
    (
        "args.sh",
        "#!/bin/sh\n/bin/cat >/dev/null\nfor argument in \"$@\"; do printf '%s\\n' \"$argument\"; done\n",
    ),
    ("env.sh", "#!/bin/sh\n/bin/cat >/dev/null\n/usr/bin/env\n"),
    ("stdin.sh", "#!/bin/sh\n/bin/cat\n"),
    (
        "fail.sh",
        "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'MARKERVALUE' >&2\nprintf 'MARKERVALUE'\nexit 3\n",
    ),
    ("sleep.sh", "#!/bin/sh\nexec /bin/sleep 1000\n"),
    ("flood.sh", "#!/bin/sh\nexec /usr/bin/yes\n"),
    ("quiet.sh", "#!/bin/sh\nexec 1>&- 2>&-\nexec /bin/sleep 1000\n"),
    ("binary.sh", "#!/bin/sh\n/bin/cat >/dev/null\nprintf '\\377'\n"),
    (
        "noisy.sh",
        "#!/bin/sh\n/bin/cat >/dev/null\n/usr/bin/head -c 100000 /dev/zero >&2\nprintf 'ok'\n",
    ),
    ("closed.sh", "#!/bin/sh\nexec 0<&-\nprintf 'ok'\n"),
    ("empty.sh", "#!/bin/sh\n/bin/cat >/dev/null\n"),
];


static SHARED: LazyLock<Result<TempDir, String>> = LazyLock::new(|| {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).map_err(|error| error.to_string())?;
    let home = directory.path().join(HOME_NAME);
    fs::create_dir(&home).map_err(|error| error.to_string())?;
    fs::set_permissions(&home, fs::Permissions::from_mode(EXECUTABLE)).map_err(|error| error.to_string())?;
    SCRIPTS.iter().try_for_each(|(name, text)| {
        let path = directory.path().join(name);
        fs::write(&path, text).map_err(|error| error.to_string())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(EXECUTABLE)).map_err(|error| error.to_string())
    })?;
    Ok(directory)
});


fn shared_home() -> Result<PathBuf, Box<dyn Error>> {
    let directory = SHARED.as_ref().map_err(|error| error.clone())?;
    Ok(directory.path().join(HOME_NAME))
}


fn tool(name: &str, deadline: Duration) -> Result<SopsRun, Box<dyn Error>> {
    let directory = SHARED.as_ref().map_err(|error| error.clone())?;
    Ok(SopsRun {
        program: directory.path().join(name),
        home: shared_home()?,
        deadline,
    })
}


struct Lab {
    root: TempDir,
    settings: SopsSettings,
}


fn recipient() -> String {
    format!("age1{}", "q".repeat(RECIPIENT_BODY_BYTES))
}


const EMPTY_SOURCES: &str = "    kms: []\n    gcp_kms: []\n    azure_kv: []\n    hc_vault: []\n    pgp: []\n";


fn document_with(sources: &str, extra_sops: &str, body: &str) -> String {
    format!(
        "{body}sops:\n{sources}    age:\n        - recipient: {}\n          enc: |\n            -----BEGIN AGE ENCRYPTED FILE-----\n            abc\n            -----END AGE ENCRYPTED FILE-----\n    lastmodified: \"2024-01-01T00:00:00Z\"\n    mac: {ENC_VALUE}\n    version: 3.9.0\n{extra_sops}",
        recipient()
    )
}


fn document(extra_sops: &str, body: &str) -> String {
    document_with(EMPTY_SOURCES, extra_sops, body)
}


fn standard_body() -> String {
    format!("db:\n    password: {ENC_VALUE}\n    plain: hello\n    number: 3\n")
}


fn lab() -> Result<Lab, Box<dyn Error>> {
    SHARED.as_ref().map_err(|error| error.clone())?;
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let secrets = root.path().join("secrets");
    fs::create_dir(&secrets)?;
    fs::set_permissions(&secrets, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    let key = root.path().join("age.key");
    fs::write(&key, format!("# created\n\n{IDENTITY}\n"))?;
    fs::set_permissions(&key, fs::Permissions::from_mode(PRIVATE_FILE))?;
    fs::write(secrets.join("app.enc.yaml"), document("", &standard_body()))?;
    Ok(Lab {
        settings: sops_settings(secrets, key, Arc::default()),
        root,
    })
}


fn reference(text: &str) -> SecretRef {
    SecretRef(text.to_owned())
}


fn app_reference() -> SecretRef {
    reference("sops:app.enc.yaml#db.password")
}


fn failure<Value>(result: Result<Value, SopsError>) -> Result<SopsFailure, Box<dyn Error>> {
    match result {
        Err(error) => Ok(error.kind),
        Ok(_) => Err("the call was not refused".into()),
    }
}


fn kind_of<Value>(result: Result<Value, SopsFailure>) -> Result<SopsFailure, Box<dyn Error>> {
    match result {
        Err(kind) => Ok(kind),
        Ok(_) => Err("the call was not refused".into()),
    }
}


fn resolved(lab: &Lab, script: &str) -> Result<String, Box<dyn Error>> {
    let secret = resolve_secret_with(&app_reference(), &lab.settings, &tool(script, LONG_DEADLINE)?)?;
    Ok(secret.expose_secret().to_owned())
}


#[test]
fn the_grammar_accepts_a_relative_file_and_a_key_path() -> TestResult {
    let parsed = parse_reference(&reference("sops:tls/app-1.enc.yml#db.pass_word.x9"))?;
    assert_eq!(parsed.file, "tls/app-1.enc.yml");
    assert_eq!(parsed.key_path, ["db", "pass_word", "x9"]);
    assert!(is_yaml_name("a.yaml") && is_yaml_name("a.yml"));
    assert!(!is_yaml_name("a.txt") && !is_yaml_name("a.json"));
    Ok(())
}


#[test]
fn the_grammar_refuses_everything_else() -> TestResult {
    let long_file = format!("sops:{}.yaml#a", "a".repeat(MAX_FILE_NAME_BYTES));
    let many_segments = format!("sops:a.yaml#{}", ["k"; MAX_KEY_SEGMENTS + 1].join("."));
    let long_segment = format!("sops:a.yaml#{}", "k".repeat(MAX_SEGMENT_BYTES + 1));
    let samples = [
        "sops:../x.yaml#a",
        "sops:a/../x.yaml#a",
        "sops:-x.yaml#a",
        "sops:a/-x.yaml#a",
        "sops:a.yaml#",
        "sops:a.yaml",
        "sops:#a",
        "sops:.yaml#a.",
        "sops:a.yaml#a.",
        "sops:a.yaml#a..b",
        "sops:a.yaml#a\"b",
        "sops:a.yaml#a]",
        "sops:a.yaml#a[0]",
        "sops:a.txt#a",
        "sops:a.json#a",
        "sops:tls/a.enc.json#a.b",
        "sops:/abs.yaml#a",
        "sops:a//b.yaml#a",
        "sops:./a.yaml#a",
        "sops:a/./b.yaml#a",
        "sops:a b.yaml#a",
        "sops:a.yaml#a-b",
        "sops:a.yaml#caf\u{e9}",
        "sops:a.yaml#a#b",
        long_file.as_str(),
        many_segments.as_str(),
        long_segment.as_str(),
    ];
    samples.iter().try_for_each(|sample| {
        let kind = failure(parse_reference(&reference(sample)))?;
        assert!(matches!(kind, SopsFailure::Grammar), "{sample}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    let vault = failure(parse_reference(&reference("vault://kv/x")))?;
    assert!(matches!(vault, SopsFailure::VaultUnsupported));
    assert!(matches!(failure(parse_reference(&reference("hunter2")))?, SopsFailure::Grammar));
    Ok(())
}


#[test]
fn the_extract_expression_quotes_each_segment() -> TestResult {
    assert_eq!(extract_expression(&["a".to_owned(), "b_1".to_owned()]), "[\"a\"][\"b_1\"]");
    Ok(())
}


#[test]
fn a_recipient_is_a_bech32_looking_age1_key() -> TestResult {
    assert!(is_age_recipient(&recipient()));
    assert!(!is_age_recipient("age1short"));
    assert!(!is_age_recipient(&format!("age2{}", "q".repeat(RECIPIENT_BODY_BYTES))));
    assert!(!is_age_recipient(&format!("age1{}", "Q".repeat(RECIPIENT_BODY_BYTES))));
    Ok(())
}


fn parse_yaml(text: &str) -> Result<Value, SopsFailure> {
    parse_document_text(text.as_bytes())
}


#[test]
fn a_real_shaped_document_passes_and_its_target_is_found() -> TestResult {
    let value = parse_yaml(&document("", &standard_body()))?;
    check_target(&value, &["db".to_owned(), "password".to_owned()])?;
    Ok(())
}


const SOURCE_NAMES: [&str; 5] = ["kms", "gcp_kms", "azure_kv", "hc_vault", "pgp"];


fn sources_with(name: &str, written: &str) -> String {
    SOURCE_NAMES
        .iter()
        .map(|other| {
            if *other == name {
                format!("    {name}:{written}\n")
            } else {
                format!("    {other}: []\n")
            }
        })
        .collect()
}


#[test]
fn the_real_empty_key_sources_pass_and_nothing_else_does() -> TestResult {
    parse_yaml(&document("", &standard_body()))?;
    let absent = document_with("", "", &standard_body());
    parse_yaml(&absent)?;
    SOURCE_NAMES.iter().try_for_each(|name| {
        let refused = ["\n        - vault_address: http://127.0.0.1:1", "\n        - arn: x", " null", "", " ~"];
        refused.iter().try_for_each(|written| {
            let kind = kind_of(parse_yaml(&document_with(&sources_with(name, written), "", &standard_body())))?;
            assert!(matches!(kind, SopsFailure::KeySourceRefused(_)), "{name}{written}");
            Ok::<(), Box<dyn Error>>(())
        })?;
        let not_plain_empty = [" [ ]", " {}", " [a]", " []\n    x: [\n    ]", " [\n    ]"];
        not_plain_empty.iter().try_for_each(|written| {
            let kind = kind_of(parse_yaml(&document_with(&sources_with(name, written), "", &standard_body())))?;
            assert!(matches!(kind, SopsFailure::File(NOT_STRICT)), "{name}{written}");
            Ok::<(), Box<dyn Error>>(())
        })
    })?;
    let extras = [
        "    key_groups:\n        - hc_vault:\n            - vault_address: http://127.0.0.1:1\n",
        "    key_groups: []\n",
        "    shamir_threshold: 2\n",
        "    future_key: x\n",
    ];
    extras.iter().try_for_each(|extra| {
        let kind = kind_of(parse_yaml(&document(extra, &standard_body())))?;
        assert!(
            matches!(kind, SopsFailure::KeySourceRefused(_) | SopsFailure::File(NOT_STRICT)),
            "{extra}"
        );
        Ok::<(), Box<dyn Error>>(())
    })
}


#[test]
fn the_metadata_must_hold_a_well_formed_age_list_and_a_mac() -> TestResult {
    let no_age = "db:\n    password: x\nsops:\n    mac: x\n    version: 3.9.0\n";
    let empty_age = "db:\n    password: x\nsops:\n    age: []\n    mac: x\n";
    let no_mac = format!(
        "db:\n    password: x\nsops:\n    age:\n        - recipient: {}\n          enc: x\n",
        recipient()
    );
    let bad_recipient = "db:\n    password: x\nsops:\n    age:\n        - recipient: age1short\n          enc: x\n    mac: x\n";
    let empty_enc = format!(
        "db:\n    password: x\nsops:\n    age:\n        - recipient: {}\n          enc: \"\"\n    mac: x\n",
        recipient()
    );
    let none = "db:\n    password: x\n";
    let tail_json = Value::Null;
    assert!(matches!(
        kind_of(check_metadata(&tail_json))?,
        SopsFailure::KeySourceRefused("no sops metadata")
    ));
    assert!(matches!(kind_of(parse_yaml(no_age))?, SopsFailure::KeySourceRefused(_)));
    assert!(matches!(
        kind_of(parse_document_text(empty_age.as_bytes()))?,
        SopsFailure::KeySourceRefused("no age recipient")
    ));
    assert!(matches!(kind_of(parse_yaml(&no_mac))?, SopsFailure::KeySourceRefused(_)));
    assert!(matches!(
        kind_of(parse_yaml(bad_recipient))?,
        SopsFailure::KeySourceRefused("malformed age recipient")
    ));
    assert!(matches!(
        kind_of(parse_yaml(&empty_enc))?,
        SopsFailure::KeySourceRefused("malformed age recipient")
    ));
    assert!(matches!(kind_of(parse_yaml(none))?, SopsFailure::KeySourceRefused(_)));
    assert!(matches!(
        kind_of(parse_yaml(empty_age))?,
        SopsFailure::KeySourceRefused("no age recipient")
    ));
    let spaced_empty = "db:\n    password: x\nsops:\n    age: [ ]\n    mac: x\n";
    assert!(matches!(kind_of(parse_yaml(spaced_empty))?, SopsFailure::File(NOT_STRICT)));
    let empty_block = "db:\n    password: x\nsops:\n    age:\n    mac: x\n";
    assert!(matches!(kind_of(parse_yaml(empty_block))?, SopsFailure::KeySourceRefused(_)));
    Ok(())
}


#[test]
fn a_hostile_document_shape_is_refused_before_any_tool_runs() -> TestResult {
    let good = document("", &standard_body());
    let duplicate_sops = format!("{good}sops:\n    age:\n        - recipient: x\n");
    let tagged = good.replace("plain: hello", "plain: !!str hello");
    let anchored = good.replace("plain: hello", "plain: &a hello");
    let aliased = format!("{}other: *a\n", good.replace("plain: hello", "plain: &a hello"));
    let merged = format!("base: &b\n    x: 1\n{}", good.replace("db:\n", "db:\n    <<: *b\n"));
    let escaped = good.replace("plain: hello", "plain: \"he\\x41llo\"");
    let non_ascii = good.replace("plain: hello", "plain: h\u{e9}llo");
    let duplicate_key = good.replace("number: 3", "plain: again");
    [duplicate_sops, tagged, anchored, aliased, merged, escaped, non_ascii, duplicate_key]
        .iter()
        .try_for_each(|text| {
            let kind = kind_of(parse_yaml(text))?;
            assert!(matches!(kind, SopsFailure::File(_)), "{text}");
            Ok::<(), Box<dyn Error>>(())
        })?;
    assert!(matches!(kind_of(parse_document_text(&NOT_UTF8))?, SopsFailure::NotUtf8));
    Ok(())
}


#[test]
fn a_target_must_be_an_encrypted_string_outside_the_metadata() -> TestResult {
    let body = format!(
        "{}other: {}\nlist:\n    - a\nclear: \"ENC[AES256_GCM,data:abc,iv:abc,tag:abc,type:int]\"\n",
        standard_body(),
        ENC_VALUE.replace("type:str", "type:int")
    );
    let value = parse_yaml(&document("", &body))?;
    let path = |text: &str| text.split('.').map(str::to_owned).collect::<Vec<String>>();
    [
        "db",
        "list",
        "missing.x",
        "db.plain",
        "db.number",
        "other",
        "clear",
        "sops.mac",
        "sops.age",
        "sops",
    ]
    .iter()
    .try_for_each(|text| {
        let kind = kind_of(check_target(&value, &path(text)))?;
        assert!(matches!(kind, SopsFailure::Target(_)), "{text}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    check_target(&value, &path("db.password"))?;
    Ok(())
}


#[test]
fn an_identity_file_holds_only_age_identities_and_comments() -> TestResult {
    assert_eq!(
        identity_lines(&format!("# c\n\n{IDENTITY}\n{IDENTITY}\n"))?.as_str(),
        format!("{IDENTITY}\n{IDENTITY}")
    );
    assert_eq!(identity_lines("AGE-SECRET-KEY-1Q0Q9\n")?.as_str(), "AGE-SECRET-KEY-1Q0Q9");
    [
        "# only a comment\n",
        "",
        "AGE-PLUGIN-YUBIKEY-1ABC\n",
        "AGE-SECRET-KEY-1\n",
        "AGE-SECRET-KEY-1abc\n",
        "x\n",
    ]
    .iter()
    .try_for_each(|text| {
        assert!(matches!(kind_of(identity_lines(text))?, SopsFailure::Key(_)), "{text}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    Ok(())
}


#[test]
fn the_identity_file_goes_through_open_secret_and_a_cap() -> TestResult {
    let lab = lab()?;
    assert_eq!(read_identity(&lab.settings.age_key_file)?.as_str(), IDENTITY);
    let key = &lab.settings.age_key_file;
    fs::set_permissions(key, fs::Permissions::from_mode(GROUP_READABLE_FILE))?;
    assert!(matches!(kind_of(read_identity(key))?, SopsFailure::Key(_)));
    fs::set_permissions(key, fs::Permissions::from_mode(PRIVATE_FILE))?;
    fs::write(key, "x".repeat(MAX_AGE_KEY_BYTES + 1))?;
    assert!(matches!(kind_of(read_identity(key))?, SopsFailure::TooLarge));
    fs::write(key, LONE_BYTE)?;
    assert!(matches!(kind_of(read_identity(key))?, SopsFailure::Key("not UTF-8")));
    assert!(matches!(
        kind_of(read_identity(&lab.root.path().join("missing")))?,
        SopsFailure::Io { .. }
    ));
    Ok(())
}


#[test]
fn every_key_file_refusal_has_fixed_text() -> TestResult {
    let named = || "x".to_owned();
    let cases = [
        SecretFileError::NotRegular { file: named() },
        SecretFileError::Symlink { file: named() },
        SecretFileError::Mode { file: named() },
        SecretFileError::Owner { file: named() },
    ];
    cases.into_iter().try_for_each(|case| {
        assert!(matches!(key_file_failure(case), SopsFailure::Key(_)));
        Ok::<(), Box<dyn Error>>(())
    })?;
    let io_case = SecretFileError::Io {
        file: named(),
        source: io::Error::from(io::ErrorKind::NotFound),
    };
    assert!(matches!(key_file_failure(io_case), SopsFailure::Io { .. }));
    Ok(())
}


#[test]
fn a_file_is_read_once_from_below_the_secrets_directory() -> TestResult {
    let lab = lab()?;
    let secrets = &lab.settings.secrets_dir;
    fs::create_dir_all(secrets.join("sub/deep"))?;
    fs::write(secrets.join("sub/deep/x.yaml"), "k: v\n")?;
    assert_eq!(read_sops_file(secrets, "sub/deep/x.yaml")?.as_slice(), b"k: v\n");
    assert!(read_sops_file(secrets, "app.enc.yaml")?.starts_with(b"db:"));
    assert!(matches!(kind_of(read_sops_file(secrets, "missing.yaml"))?, SopsFailure::Io { .. }));
    assert!(matches!(kind_of(read_sops_file(secrets, "nodir/x.yaml"))?, SopsFailure::Io { .. }));
    Ok(())
}


#[test]
fn a_symlink_a_fifo_or_a_writable_path_is_refused() -> TestResult {
    let lab = lab()?;
    let secrets = &lab.settings.secrets_dir;
    symlink(secrets.join("app.enc.yaml"), secrets.join("link.yaml"))?;
    assert!(matches!(kind_of(read_sops_file(secrets, "link.yaml"))?, SopsFailure::File(LINK_REASON)));
    fs::create_dir(secrets.join("real"))?;
    symlink(secrets.join("real"), secrets.join("dirlink"))?;
    assert!(matches!(
        kind_of(read_sops_file(secrets, "dirlink/x.yaml"))?,
        SopsFailure::File(LINK_REASON)
    ));
    let fifo = secrets.join("fifo.yaml");
    rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, Mode::from_raw_mode(PRIVATE_FILE), 0)?;
    assert!(matches!(
        kind_of(read_sops_file(secrets, "fifo.yaml"))?,
        SopsFailure::File("not a regular file")
    ));
    fs::set_permissions(secrets.join("real"), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    fs::write(secrets.join("real/x.yaml"), "k: v\n")?;
    assert!(matches!(kind_of(read_sops_file(secrets, "real/x.yaml"))?, SopsFailure::File(_)));
    fs::set_permissions(secrets.join("real"), fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    fs::set_permissions(secrets.join("app.enc.yaml"), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(
        kind_of(read_sops_file(secrets, "app.enc.yaml"))?,
        SopsFailure::File("writable by group or others")
    ));
    fs::set_permissions(secrets.join("real/x.yaml"), fs::Permissions::from_mode(MODE_644))?;
    chown(secrets.join("real/x.yaml"), Some(OTHER_OWNER), None)?;
    assert!(matches!(kind_of(read_sops_file(secrets, "real/x.yaml"))?, SopsFailure::File(_)));
    Ok(())
}


#[test]
fn the_secrets_directory_itself_is_judged() -> TestResult {
    let lab = lab()?;
    let secrets = &lab.settings.secrets_dir;
    fs::set_permissions(secrets, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(kind_of(read_sops_file(secrets, "app.enc.yaml"))?, SopsFailure::File(_)));
    fs::set_permissions(secrets, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    let link = lab.root.path().join("secrets-link");
    symlink(secrets, &link)?;
    assert!(matches!(kind_of(read_sops_file(&link, "app.enc.yaml"))?, SopsFailure::Io { .. }));
    assert!(matches!(
        kind_of(read_sops_file(Path::new("relative"), "app.enc.yaml"))?,
        SopsFailure::File(_)
    ));
    Ok(())
}


#[test]
fn a_subdirectory_owned_by_someone_else_is_refused() -> TestResult {
    let lab = lab()?;
    let secrets = &lab.settings.secrets_dir;
    fs::create_dir(secrets.join("other"))?;
    fs::write(secrets.join("other/x.yaml"), "k: v\n")?;
    chown(secrets.join("other"), Some(OTHER_OWNER), None)?;
    assert!(matches!(kind_of(read_sops_file(secrets, "other/x.yaml"))?, SopsFailure::File(_)));
    Ok(())
}


#[test]
fn a_file_over_the_cap_is_too_large() -> TestResult {
    let lab = lab()?;
    let secrets = &lab.settings.secrets_dir;
    fs::write(secrets.join("big.yaml"), vec![b'a'; MAX_SOPS_FILE_BYTES + 1])?;
    assert!(matches!(kind_of(read_sops_file(secrets, "big.yaml"))?, SopsFailure::TooLarge));
    fs::write(secrets.join("exact.yaml"), vec![b'a'; MAX_SOPS_FILE_BYTES])?;
    assert_eq!(read_sops_file(secrets, "exact.yaml")?.len(), MAX_SOPS_FILE_BYTES);
    Ok(())
}


struct FailingReader;


impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }
}


#[test]
fn the_helpers_report_each_case() -> TestResult {
    assert!(read_capped(&mut FailingReader, 1).is_err());
    assert!(matches!(
        read_step(&mut FailingReader, 1, "x").err(),
        Some(SopsFailure::Io { step: "x", .. })
    ));
    assert!(matches!(judge_stat(Err(Errno::BADF), 0), Err(SopsFailure::Io { .. })));
    let (bytes, over) = read_capped(&mut &b"abc"[..], SMALL_CAP)?;
    assert!((bytes.len(), over) == (SMALL_CAP + 1, true));
    assert!(judge_file(true, 0, MODE_644, OTHER_OWNER).is_ok());
    assert!(judge_file(true, OTHER_OWNER, PRIVATE_FILE, OTHER_OWNER).is_ok());
    assert!(judge_file(false, 0, PRIVATE_FILE, 0).is_err());
    assert!(judge_file(true, 1, PRIVATE_FILE, 0).is_err());
    assert!(judge_file(true, 0, MODE_620, 0).is_err());
    assert!(judge_file(true, 0, MODE_602, 0).is_err());
    assert!(matches!(
        directory_failure(TrustedDirError::Io(io::Error::from(io::ErrorKind::NotFound))),
        SopsFailure::Io { .. }
    ));
    assert!(matches!(directory_failure(TrustedDirError::Refused("x")), SopsFailure::File("x")));
    assert!(matches!(errno_failure(Errno::LOOP), SopsFailure::File(LINK_REASON)));
    assert!(matches!(errno_failure(Errno::NOTDIR), SopsFailure::File(LINK_REASON)));
    assert!(matches!(errno_failure(Errno::ACCESS), SopsFailure::Io { .. }));
    let root = openat(rustix::fs::CWD, "/", DIRECTORY_FLAGS, Mode::empty())?;
    assert!(descend(root, "", 0).is_ok());
    Ok(())
}


#[test]
fn the_production_run_names_the_constants() -> TestResult {
    let run = production_run();
    assert_eq!(run.program, Path::new(SOPS_PROGRAM));
    assert_eq!(run.home, Path::new(EMPTY_HOME));
    assert_eq!(run.deadline, SOPS_DEADLINE);
    assert_eq!(SOPS_PROGRAM, "/usr/bin/sops");
    Ok(())
}


#[test]
fn the_tool_value_comes_back_byte_for_byte() -> TestResult {
    let lab = lab()?;
    assert_eq!(resolved(&lab, "ok.sh")?, "s3cr3t\n");
    assert_eq!(resolved(&lab, "bare.sh")?, "bare");
    assert_eq!(resolved(&lab, "noisy.sh")?, "ok");
    assert_eq!(lab.settings.running.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn the_tool_gets_exactly_the_arguments_and_no_other() -> TestResult {
    let lab = lab()?;
    assert_eq!(
        resolved(&lab, "args.sh")?,
        "decrypt\n--input-type\nyaml\n--output-type\nyaml\n--extract\n[\"db\"][\"password\"]\n/dev/stdin\n"
    );
    fs::write(lab.settings.secrets_dir.join("a.json"), document("", &standard_body()))?;
    let json = failure(resolve_secret_with(
        &reference("sops:a.json#db.password"),
        &lab.settings,
        &tool("args.sh", LONG_DEADLINE)?,
    ))?;
    assert!(matches!(json, SopsFailure::Grammar));
    Ok(())
}


#[test]
fn the_child_environment_is_cleared_to_three_variables() -> TestResult {
    let lab = lab()?;
    let text = resolved(&lab, "env.sh")?;
    let names: Vec<&str> = text.lines().filter_map(|line| line.split_once('=')).map(|(name, _)| name).collect();
    ["SOPS_AGE_KEY", "HOME", "XDG_CONFIG_HOME"]
        .iter()
        .for_each(|name| assert!(names.contains(name), "{name}"));
    assert!(!names.contains(&"PATH"));
    assert!(
        names.iter().all(|name| ["SOPS_AGE_KEY", "HOME", "XDG_CONFIG_HOME", "PWD"].contains(name)),
        "{names:?}"
    );
    assert!(text.contains(&format!("SOPS_AGE_KEY={IDENTITY}\n")));
    assert!(text.contains(&format!("HOME={}\n", shared_home()?.display())));
    Ok(())
}


#[test]
fn the_file_reaches_the_tool_on_stdin_unchanged() -> TestResult {
    let lab = lab()?;
    assert_eq!(
        resolved(&lab, "stdin.sh")?,
        fs::read_to_string(lab.settings.secrets_dir.join("app.enc.yaml"))?
    );
    Ok(())
}


#[test]
fn a_failing_tool_is_decrypt_with_the_exit_code_and_no_output() -> TestResult {
    let lab = lab()?;
    let error = resolve_secret_with(&app_reference(), &lab.settings, &tool("fail.sh", LONG_DEADLINE)?)
        .err()
        .ok_or("not refused")?;
    assert!(matches!(error.kind, SopsFailure::Decrypt { exit: Some(FAIL_EXIT) }));
    let causes: Vec<String> = std::iter::successors(error.source(), |cause: &&dyn Error| (*cause).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect();
    let shown = format!("{error} {error:?} {}", causes.join(" "));
    assert!(!shown.contains(MARKER), "{shown}");
    assert!(shown.contains("sops:app.enc.yaml#db.password"));
    Ok(())
}


#[test]
fn a_tool_that_never_exits_is_killed_at_the_deadline() -> TestResult {
    let lab = lab()?;
    let kind = failure(resolve_secret_with(&app_reference(), &lab.settings, &tool("sleep.sh", SHORT_DEADLINE)?))?;
    assert!(matches!(kind, SopsFailure::Timeout));
    let quiet = failure(resolve_secret_with(&app_reference(), &lab.settings, &tool("quiet.sh", SHORT_DEADLINE)?))?;
    assert!(matches!(quiet, SopsFailure::Timeout));
    assert_eq!(lab.settings.running.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_tool_that_floods_stdout_is_cut_at_the_cap() -> TestResult {
    let lab = lab()?;
    let kind = failure(resolve_secret_with(&app_reference(), &lab.settings, &tool("flood.sh", LONG_DEADLINE)?))?;
    assert!(matches!(kind, SopsFailure::TooLarge));
    assert_eq!(MAX_STDOUT_BYTES, STDOUT_CAP);
    Ok(())
}


#[test]
fn a_tool_that_is_not_utf8_gives_no_bytes() -> TestResult {
    let lab = lab()?;
    let error = resolve_secret_with(&app_reference(), &lab.settings, &tool("binary.sh", LONG_DEADLINE)?)
        .err()
        .ok_or("not refused")?;
    assert!(matches!(error.kind, SopsFailure::NotUtf8));
    Ok(())
}


#[test]
fn a_tool_that_closes_stdin_early_is_decrypt() -> TestResult {
    let lab = lab()?;
    let big = format!("{}    big: {}\n", standard_body(), "a".repeat(BIG_VALUE_BYTES));
    fs::write(lab.settings.secrets_dir.join("app.enc.yaml"), document("", &big))?;
    let kind = failure(resolve_secret_with(&app_reference(), &lab.settings, &tool("closed.sh", LONG_DEADLINE)?))?;
    assert!(matches!(kind, SopsFailure::Decrypt { exit: Some(0) }));
    Ok(())
}


#[test]
fn a_program_that_cannot_be_started_or_trusted_is_refused() -> TestResult {
    let lab = lab()?;
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let broken = directory.path().join("broken.sh");
    fs::write(&broken, "#!/nonexistent/interpreter\n")?;
    fs::set_permissions(&broken, fs::Permissions::from_mode(EXECUTABLE))?;
    let home = shared_home()?;
    let run = |program: PathBuf| SopsRun {
        program,
        home: home.clone(),
        deadline: LONG_DEADLINE,
    };
    let spawn = failure(resolve_secret_with(&app_reference(), &lab.settings, &run(broken)))?;
    assert!(matches!(spawn, SopsFailure::Spawn(_)));
    let missing = failure(resolve_secret_with(
        &app_reference(),
        &lab.settings,
        &run(directory.path().join("missing")),
    ))?;
    assert!(matches!(missing, SopsFailure::Io { .. }));
    let writable = directory.path().join("writable");
    fs::create_dir(&writable)?;
    fs::set_permissions(&writable, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    let planted = writable.join("sops");
    fs::write(&planted, "#!/bin/sh\n")?;
    fs::set_permissions(&planted, fs::Permissions::from_mode(EXECUTABLE))?;
    let refused = failure(resolve_secret_with(&app_reference(), &lab.settings, &run(planted)))?;
    assert!(matches!(refused, SopsFailure::ToolRefused(_)));
    Ok(())
}


#[test]
fn the_real_program_path_is_judged_and_absent_here() -> TestResult {
    let lab = lab()?;
    let kind = failure(resolve_secret(&app_reference(), &lab.settings))?;
    assert!(matches!(
        kind,
        SopsFailure::Io { .. } | SopsFailure::ToolRefused(_) | SopsFailure::Spawn(_) | SopsFailure::Decrypt { .. }
    ));
    Ok(())
}


#[test]
fn a_refusal_before_the_tool_never_starts_it() -> TestResult {
    let lab = lab()?;
    let marker = lab.root.path().join("started");
    let script = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let program = script.path().join("sops");
    fs::write(
        &program,
        format!("#!/bin/sh\n/bin/cat >/dev/null\n/usr/bin/touch {}\nprintf x\n", marker.display()),
    )?;
    fs::set_permissions(&program, fs::Permissions::from_mode(EXECUTABLE))?;
    let run = SopsRun {
        program,
        home: shared_home()?,
        deadline: LONG_DEADLINE,
    };
    let secrets = &lab.settings.secrets_dir;
    let hostile = document_with(
        &sources_with("hc_vault", "\n        - vault_address: http://127.0.0.1:1"),
        "",
        &standard_body(),
    );
    fs::write(secrets.join("vault.yaml"), hostile)?;
    let kind = failure(resolve_secret_with(&reference("sops:vault.yaml#db.password"), &lab.settings, &run))?;
    assert!(matches!(kind, SopsFailure::KeySourceRefused(_)));
    let target = failure(resolve_secret_with(&reference("sops:app.enc.yaml#db.plain"), &lab.settings, &run))?;
    assert!(matches!(target, SopsFailure::Target(_)));
    let grammar = failure(resolve_secret_with(&reference("sops:../x.yaml#a"), &lab.settings, &run))?;
    assert!(matches!(grammar, SopsFailure::Grammar));
    assert!(!marker.exists());
    resolve_secret_with(&app_reference(), &lab.settings, &run)?;
    assert!(marker.exists());
    Ok(())
}


#[test]
fn a_missing_key_file_or_file_is_named_without_a_value() -> TestResult {
    let lab = lab()?;
    fs::remove_file(&lab.settings.age_key_file)?;
    let error = resolve_secret_with(&app_reference(), &lab.settings, &tool("ok.sh", LONG_DEADLINE)?)
        .err()
        .ok_or("not refused")?;
    assert!(matches!(error.kind, SopsFailure::Io { .. }));
    let missing = failure(resolve_secret_with(
        &reference("sops:none.yaml#a"),
        &lab.settings,
        &tool("ok.sh", LONG_DEADLINE)?,
    ))?;
    assert!(matches!(missing, SopsFailure::Io { .. }));
    Ok(())
}


#[test]
fn only_a_few_runs_are_in_flight_at_once() -> TestResult {
    let lab = lab()?;
    lab.settings.running.store(MAX_CONCURRENT_SOPS, Ordering::SeqCst);
    let kind = failure(resolve_secret_with(&app_reference(), &lab.settings, &tool("ok.sh", LONG_DEADLINE)?))?;
    assert!(matches!(kind, SopsFailure::Busy));
    assert_eq!(lab.settings.running.load(Ordering::SeqCst), MAX_CONCURRENT_SOPS);
    lab.settings.running.store(MAX_CONCURRENT_SOPS - 1, Ordering::SeqCst);
    let permit = acquire(&lab.settings.running)?;
    assert_eq!(lab.settings.running.load(Ordering::SeqCst), MAX_CONCURRENT_SOPS);
    drop(permit);
    assert_eq!(lab.settings.running.load(Ordering::SeqCst), MAX_CONCURRENT_SOPS - 1);
    Ok(())
}


#[test]
fn the_run_helpers_report_each_case() -> TestResult {
    assert!(matches!(take_pipe::<bool>(None), Err(SopsFailure::Io { .. })));
    assert!(take_pipe(Some(true))?);
    assert!(ensure_same(true).is_ok());
    assert!(matches!(ensure_same(false), Err(SopsFailure::ToolRefused(_))));
    assert!(matches!(
        program_failure(TrustedProgramError::Refused("x")),
        SopsFailure::ToolRefused("x")
    ));
    assert!(matches!(
        program_failure(TrustedProgramError::Io(io::Error::from(io::ErrorKind::NotFound))),
        SopsFailure::Io { .. }
    ));
    note_failure("test", Err(io::Error::from(io::ErrorKind::NotFound)));
    note_failure("test", Ok(()));
    let first = gather_step(Gathered::default(), Piece::Stdin(Err(io::Error::from(io::ErrorKind::BrokenPipe))))?;
    assert!(first.stdin_failed);
    let second = gather_step(first, Piece::Stdout(Ok((zeroize::Zeroizing::new(b"x".to_vec()), false))))?;
    assert_eq!(second.stdout.as_slice(), b"x");
    assert!(gather_step(second, Piece::Stderr(Ok(1))).is_ok());
    let cases = [
        Piece::Stdout(Ok((zeroize::Zeroizing::new(Vec::new()), true))),
        Piece::Stdout(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        Piece::Stderr(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
    ];
    let kinds: Vec<SopsFailure> = cases
        .into_iter()
        .filter_map(|piece| gather_step(Gathered::default(), piece).err())
        .collect();
    assert!(matches!(
        kinds.as_slice(),
        [SopsFailure::TooLarge, SopsFailure::Io { .. }, SopsFailure::Io { .. }]
    ));
    Ok(())
}


#[test]
fn waiting_ends_on_exit_failure_or_deadline() -> TestResult {
    let past = Instant::now();
    let exited = ExitStatus::from_raw(0);
    assert!(wait_exit(&mut || Ok(Some(exited)), past)?.success());
    assert!(matches!(wait_exit(&mut || Ok(None), past), Err(SopsFailure::Timeout)));
    assert!(matches!(
        wait_exit(&mut || Err(io::Error::from(io::ErrorKind::NotFound)), past),
        Err(SopsFailure::Io { .. })
    ));
    let mut polled = false;
    let later = Instant::now() + SHORT_DEADLINE;
    assert!(wait_exit(
        &mut || {
            let ready = polled;
            polled = true;
            Ok(ready.then_some(exited))
        },
        later
    )
    .is_ok());
    Ok(())
}


#[test]
fn the_command_is_built_with_a_cleared_environment() -> TestResult {
    let run = production_run();
    let command = build_command(&run, IDENTITY, "[\"a\"]");
    let envs: Vec<String> = command.get_envs().map(|(name, _)| name.to_string_lossy().into_owned()).collect();
    assert_eq!(envs, ["HOME", "SOPS_AGE_KEY", "XDG_CONFIG_HOME"]);
    assert_eq!(command.get_current_dir(), Some(Path::new("/")));
    Ok(())
}


#[test]
fn the_home_must_be_a_real_empty_directory_of_the_right_owner() -> TestResult {
    let uid = rustix::process::geteuid().as_raw();
    let base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let home = base.path().join("home");
    fs::create_dir(&home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(EXECUTABLE))?;
    check_home(&home, uid)?;
    assert!(matches!(kind_of(check_home(&base.path().join("missing"), uid))?, SopsFailure::Io { .. }));
    let file = base.path().join("file");
    fs::write(&file, "x")?;
    assert!(matches!(
        kind_of(check_home(&file, uid))?,
        SopsFailure::Io { .. } | SopsFailure::ToolRefused("home is not a directory")
    ));
    let link = base.path().join("link");
    symlink(&home, &link)?;
    assert!(matches!(
        kind_of(check_home(&link, uid))?,
        SopsFailure::ToolRefused("home is not a directory")
    ));
    fs::set_permissions(&home, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(
        kind_of(check_home(&home, uid))?,
        SopsFailure::ToolRefused("home is writable by group or others")
    ));
    fs::set_permissions(&home, fs::Permissions::from_mode(EXECUTABLE))?;
    fs::write(home.join("planted"), "x")?;
    assert!(matches!(kind_of(check_home(&home, uid))?, SopsFailure::ToolRefused("home is not empty")));
    chown(&home, Some(OTHER_OWNER), None)?;
    assert!(matches!(
        kind_of(check_home(&home, OTHER_OWNER))?,
        SopsFailure::ToolRefused("home is not empty")
    ));
    assert!(matches!(
        kind_of(check_home(&home, uid))?,
        SopsFailure::ToolRefused("home has another owner")
    ));
    Ok(())
}


#[test]
fn a_missing_or_planted_home_stops_the_run_before_any_tool() -> TestResult {
    let lab = lab()?;
    let base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let mut run = tool("ok.sh", LONG_DEADLINE)?;
    run.home = base.path().join("absent");
    assert!(matches!(
        failure(resolve_secret_with(&app_reference(), &lab.settings, &run))?,
        SopsFailure::Io { .. }
    ));
    run.home = base.path().to_path_buf();
    fs::write(base.path().join("planted"), "x")?;
    assert!(matches!(
        failure(resolve_secret_with(&app_reference(), &lab.settings, &run))?,
        SopsFailure::ToolRefused("home is not empty")
    ));
    Ok(())
}


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn settings_file(lab: &Lab) -> Result<String, Box<dyn Error>> {
    let path = lab.root.path().join("settings.yaml");
    fs::write(
        &path,
        format!(
            "secrets_dir: {}\nage_key_file: {}\n",
            lab.settings.secrets_dir.display(),
            lab.settings.age_key_file.display()
        ),
    )?;
    Ok(path.display().to_string())
}


#[test]
fn the_example_prints_ok_and_never_the_value() -> TestResult {
    let lab = lab()?;
    let settings = settings_file(&lab)?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_reporting(
        &[&settings, "sops:app.enc.yaml#db.password"],
        &mut out,
        &mut err,
        &tool("ok.sh", LONG_DEADLINE)?,
    )?;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(out, b"ok\n");
    assert!(err.is_empty());
    Ok(())
}


#[test]
fn the_example_reports_each_refusal_with_fixed_text() -> TestResult {
    let lab = lab()?;
    let settings = settings_file(&lab)?;
    let run_with = |args: &[&str]| -> Result<(ExitCode, String), Box<dyn Error>> {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_reporting(args, &mut out, &mut err, &tool("fail.sh", LONG_DEADLINE)?)?;
        assert!(out.is_empty());
        Ok((code, String::from_utf8(err)?))
    };
    let (code, usage_text) = run_with(&[])?;
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(usage_text, format!("{USAGE}\n"));
    let (_, plain_text) = run_with(&[&settings, "hunter2"])?;
    assert!(!plain_text.contains("hunter2"));
    let (_, missing_text) = run_with(&["/nonexistent/settings.yaml", "sops:a.yaml#b"])?;
    assert!(!missing_text.is_empty());
    let (_, text) = run_with(&[&settings, "sops:app.enc.yaml#db.password"])?;
    assert!(text.contains("sops failed (exit Some(3))"), "{text}");
    assert!(!text.contains(MARKER));
    Ok(())
}


#[test]
fn the_example_names_a_failing_output() -> TestResult {
    let lab = lab()?;
    let settings = settings_file(&lab)?;
    let mut out = FailingWriter;
    let args = [settings.as_str(), "sops:app.enc.yaml#db.password"];
    let error = run(&args, &mut out, &tool("ok.sh", LONG_DEADLINE)?).err().ok_or("not refused")?;
    assert!(matches!(error, CheckError::Output(_)));
    let mut err = FailingWriter;
    assert!(run_reporting(&[], &mut Vec::new(), &mut err, &tool("ok.sh", LONG_DEADLINE)?).is_err());
    Ok(())
}


const STICKY_MODE: u32 = 0o1700;


const SPLIT: usize = 2;


const HALF_CAP: usize = MAX_CONCURRENT_SOPS / SPLIT;


#[test]
fn a_sticky_directory_holding_the_file_is_refused_but_a_sticky_ancestor_is_not() -> TestResult {
    let lab = lab()?;
    let secrets = &lab.settings.secrets_dir;
    fs::create_dir_all(secrets.join("up/down"))?;
    fs::write(secrets.join("up/down/x.yaml"), "k: v\n")?;
    fs::set_permissions(secrets.join("up"), fs::Permissions::from_mode(STICKY_MODE))?;
    assert_eq!(read_sops_file(secrets, "up/down/x.yaml")?.as_slice(), b"k: v\n");
    fs::set_permissions(secrets.join("up/down"), fs::Permissions::from_mode(STICKY_MODE))?;
    assert!(matches!(
        kind_of(read_sops_file(secrets, "up/down/x.yaml"))?,
        SopsFailure::File(STICKY_PARENT)
    ));
    fs::set_permissions(secrets, fs::Permissions::from_mode(STICKY_MODE))?;
    assert!(matches!(
        kind_of(read_sops_file(secrets, "app.enc.yaml"))?,
        SopsFailure::File(STICKY_PARENT)
    ));
    Ok(())
}


#[test]
fn an_empty_answer_from_a_tool_that_exits_zero_is_refused() -> TestResult {
    let lab = lab()?;
    let kind = failure(resolve_secret_with(&app_reference(), &lab.settings, &tool("empty.sh", LONG_DEADLINE)?))?;
    assert!(matches!(kind, SopsFailure::Empty));
    assert_eq!(kind.to_string(), "sops returned an empty value");
    Ok(())
}


#[test]
fn two_snapshots_sharing_a_counter_cannot_exceed_one_cap() -> TestResult {
    let lab = lab()?;
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first = sops_settings(lab.settings.secrets_dir.clone(), lab.settings.age_key_file.clone(), Arc::clone(&counter));
    let second = sops_settings(lab.settings.secrets_dir.clone(), lab.settings.age_key_file.clone(), Arc::clone(&counter));
    let permits = (0..HALF_CAP)
        .map(|_| acquire(&first.running))
        .chain((0..HALF_CAP).map(|_| acquire(&second.running)))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(counter.load(Ordering::SeqCst), MAX_CONCURRENT_SOPS);
    let kind = failure(resolve_secret_with(&app_reference(), &second, &tool("ok.sh", LONG_DEADLINE)?))?;
    assert!(matches!(kind, SopsFailure::Busy));
    drop(permits);
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    Ok(())
}
