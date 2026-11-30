#![cfg(unix)]
#[path = "common/fake.rs"]
mod fake;
#[path = "common/types.rs"]
mod types;


use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cloud_posture::access::CheckLimits;
use cloud_posture::credential::Credential;
use cloud_posture::error::{AccessFault, ParseError, ScanError};
use cloud_posture::kubeconfig::MAX_KUBECONFIG_BYTES;
use cloud_posture::limits::Limits;
use cloud_posture::model::{Cluster, KubeconfigFault};
use cloud_posture::run::{
    cluster_scan_with, fault_of_errno, kubeconfig_fault, log_removal, open_output, remove_directory, scan_error_of, STDOUT_CAP_BYTES,
};
use core_config::secret_file::SecretFileError;
use fake::{install_script, scratch};
use net_topology::model::RunFailure;
use std::error::Error;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use types::TestResult;


const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/prowler-k3s-ocsf.json");


const TENANT: &str = "lab";


const CA_PEM: &str = include_str!("fixtures/posture-ca.pem");


const PATIENT: Duration = Duration::from_secs(120);


const IMPATIENT: Duration = Duration::from_millis(300);


const NOBODY: &str = "65534";


const OTHER_USER_MODE: u32 = 0o604;


const OWNER_ONLY_MODE: u32 = 0o600;


const GROUP_READ_MODE: u32 = 0o640;


const GROUP_WRITABLE_MODE: u32 = 0o775;


const DIRECTORY_LINE: usize = 8;


const KUBECONFIG_LINE: usize = 2;


const NAMED_VARIABLES: usize = 3;


const EXIT_THREE: i32 = 3;


const EXIT_TWO: i32 = 2;


const NINE_BYTES: u64 = 9;


const OWNER_FIELD: usize = 1;


const EUID_FIELD: usize = 2;


const MARKER_REPEATS: usize = 20;


fn pass(_: &Credential, _: &CheckLimits) -> Result<(), AccessFault> {
    Ok(())
}


fn kube_body(context: &str) -> Result<String, Box<dyn Error>> {
    let ca = STANDARD.encode(CA_PEM);
    Ok(format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: default\n  cluster:\n    server: https://127.0.0.1:6443\n    certificate-authority-data: {ca}\n\
users:\n- name: default\n  user:\n    token: TOKEN-IN-KUBECONFIG\n\
contexts:\n- name: {context}\n  context:\n    cluster: default\n    user: default\ncurrent-context: {context}\n"
    ))
}


struct Setup {
    body: String,
    root: tempfile::TempDir,
    work: PathBuf,
    kubeconfig: PathBuf,
    cluster: Cluster,
}


fn setup(context: &str) -> Result<Setup, Box<dyn Error>> {
    let root = scratch()?;
    let work = root.path().join("work");
    std::fs::create_dir(&work)?;
    let kubeconfig = root.path().join("kubeconfig");
    let body = kube_body(context)?;
    std::fs::write(&kubeconfig, &body)?;
    std::fs::set_permissions(&kubeconfig, std::fs::Permissions::from_mode(OWNER_ONLY_MODE))?;
    let cluster = Cluster {
        name: "lab-cluster".to_owned(),
        tenant_directory: root.path().to_path_buf(),
        kubeconfig_file: PathBuf::from("kubeconfig"),
        context: context.to_owned(),
    };
    Ok(Setup {
        body,
        root,
        work,
        kubeconfig,
        cluster,
    })
}


fn find_directory(body: &str) -> String {
    format!("dir=\"\"; while [ $# -gt 0 ]; do case \"$1\" in --output-directory) dir=\"$2\";; esac; shift; done\n{body}")
}


fn scan(setup: &Setup, program: &Path, deadline: Duration) -> Result<cloud_posture::model::Findings, ScanError> {
    cluster_scan_with(pass, program, TENANT, &setup.cluster, &setup.work, &Limits::default(), deadline)
}


fn scan_in(setup: &Setup, program: &Path, workdir: &Path) -> Result<cloud_posture::model::Findings, ScanError> {
    cluster_scan_with(pass, program, TENANT, &setup.cluster, workdir, &Limits::default(), PATIENT)
}


fn work_is_empty(setup: &Setup) -> Result<bool, Box<dyn Error>> {
    Ok(std::fs::read_dir(&setup.work)?.next().is_none())
}


fn recording_prowler(setup: &Setup, record: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let copy = find_directory(&format!("cp {FIXTURE} \"$dir/posture.ocsf.json\""));
    let body = format!(
        "printf '%s\\n' \"$@\" > {record}\nprintenv | cut -d= -f1 | sort > {record}.env\nprintenv HOME > {record}.home\nprintenv TMPDIR > {record}.tmp\n\
         for arg in \"$@\"; do case \"$arg\" in /proc/*) cat \"$arg\" > {record}.kube;; esac; done\n{copy}",
        record = record.display()
    );
    install_script(setup.root.path(), "prowler", &body)
}


#[test]
fn a_good_run_passes_the_fixed_arguments_and_cleans_up() -> TestResult {
    let setup = setup("default")?;
    let record = setup.root.path().join("record");
    let program = recording_prowler(&setup, &record)?;
    let findings = scan(&setup, &program, PATIENT)?;
    assert!(!findings.items.is_empty());
    assert_eq!(findings.skipped.foreign_account, 0);
    assert_eq!(findings.account, "default");
    let arguments = std::fs::read_to_string(&record)?;
    let lines = arguments.lines().collect::<Vec<_>>();
    let directory = lines.get(DIRECTORY_LINE).ok_or("no directory")?;
    assert!(directory.starts_with(setup.work.to_str().ok_or("path")?));
    let kubeconfig = lines.get(KUBECONFIG_LINE).ok_or("no kubeconfig")?;
    assert_eq!(*kubeconfig, "/proc/self/fd/0");
    assert_eq!(
        lines,
        vec![
            "kubernetes",
            "--kubeconfig-file",
            kubeconfig,
            "--context",
            "default",
            "--output-formats",
            "json-ocsf",
            "--output-directory",
            directory,
            "--output-filename",
            "posture",
            "--ignore-exit-code-3"
        ]
    );
    assert_eq!(std::fs::read_to_string(format!("{}.kube", record.display()))?, setup.body);
    assert_eq!(
        std::fs::read_to_string(format!("{}.env", record.display()))?
            .lines()
            .filter(|name| ["HOME", "TMPDIR", "PATH"].contains(name))
            .count(),
        NAMED_VARIABLES
    );
    let names = std::fs::read_to_string(format!("{}.env", record.display()))?;
    assert!(names
        .lines()
        .all(|name| ["HOME", "TMPDIR", "PATH", "PWD", "SHLVL", "_", "OLDPWD"].contains(&name)));
    assert!(std::fs::read_to_string(format!("{}.home", record.display()))?
        .trim()
        .starts_with(setup.work.to_str().ok_or("path")?));
    assert_eq!(
        std::fs::read_to_string(format!("{}.tmp", record.display()))?,
        std::fs::read_to_string(format!("{}.home", record.display()))?
    );
    assert!(work_is_empty(&setup)?);
    Ok(())
}


#[test]
fn findings_of_another_context_are_foreign() -> TestResult {
    let setup = setup("another")?;
    let program = recording_prowler(&setup, &setup.root.path().join("record"))?;
    let findings = scan(&setup, &program, PATIENT)?;
    assert!(findings.items.is_empty());
    assert!(findings.skipped.foreign_account > 0);
    Ok(())
}


#[test]
fn a_run_past_the_deadline_is_a_timeout_and_the_directory_is_gone() -> TestResult {
    let setup = setup("default")?;
    let program = install_script(setup.root.path(), "prowler", "sleep 60")?;
    assert!(matches!(scan(&setup, &program, IMPATIENT), Err(ScanError::Timeout)));
    assert!(work_is_empty(&setup)?);
    Ok(())
}


#[test]
fn no_output_file_is_no_output() -> TestResult {
    let setup = setup("default")?;
    let program = install_script(setup.root.path(), "prowler", "exit 0")?;
    assert!(matches!(scan(&setup, &program, PATIENT), Err(ScanError::NoOutput)));
    assert!(work_is_empty(&setup)?);
    Ok(())
}


#[test]
fn a_symlink_at_the_output_name_is_refused_and_its_target_not_read() -> TestResult {
    let setup = setup("default")?;
    let body = find_directory(&format!("ln -s {FIXTURE} \"$dir/posture.ocsf.json\""));
    let program = install_script(setup.root.path(), "prowler", &body)?;
    assert!(matches!(scan(&setup, &program, PATIENT), Err(ScanError::BadOutputFile)));
    assert!(work_is_empty(&setup)?);
    Ok(())
}


#[test]
fn a_fifo_at_the_output_name_is_refused() -> TestResult {
    let setup = setup("default")?;
    let body = find_directory("mkfifo \"$dir/posture.ocsf.json\"");
    let program = install_script(setup.root.path(), "prowler", &body)?;
    assert!(matches!(scan(&setup, &program, PATIENT), Err(ScanError::BadOutputFile)));
    Ok(())
}


#[test]
fn an_output_file_of_another_user_is_refused() -> TestResult {
    let setup = setup("default")?;
    let body = find_directory(&format!(
        "cp {FIXTURE} \"$dir/posture.ocsf.json\"\nchown {NOBODY} \"$dir/posture.ocsf.json\""
    ));
    let program = install_script(setup.root.path(), "prowler", &body)?;
    assert!(matches!(scan(&setup, &program, PATIENT), Err(ScanError::BadOutputFile)));
    Ok(())
}


#[test]
fn a_failing_prowler_leaks_nothing_it_printed() -> TestResult {
    let setup = setup("default")?;
    let program = install_script(setup.root.path(), "prowler", "echo token=SECRET-TOKEN >&2\necho SECRET-TOKEN\nexit 1")?;
    let error = scan(&setup, &program, PATIENT).err().ok_or("accepted")?;
    assert!(matches!(error, ScanError::Failed { code: Some(1) }));
    let text = format!("{error} {error:?}");
    assert!(!text.contains("SECRET-TOKEN"));
    assert!(!text.contains(setup.kubeconfig.to_str().ok_or("path")?));
    let exit_three = install_script(setup.root.path(), "prowler3", "exit 3")?;
    assert!(matches!(
        scan(&setup, &exit_three, PATIENT),
        Err(ScanError::Failed { code: Some(EXIT_THREE) })
    ));
    Ok(())
}


#[test]
fn a_flood_on_stdout_and_a_missing_program_are_typed() -> TestResult {
    let setup = setup("default")?;
    let flood = install_script(setup.root.path(), "flood", &format!("head -c {} /dev/zero", STDOUT_CAP_BYTES + 1))?;
    assert!(matches!(scan(&setup, &flood, PATIENT), Err(ScanError::Failed { code: None })));
    assert!(matches!(scan(&setup, &setup.root.path().join("absent"), PATIENT), Err(ScanError::Spawn)));
    Ok(())
}


#[test]
fn the_failure_mapping_is_total() -> TestResult {
    assert!(matches!(scan_error_of(RunFailure::TimedOut), ScanError::Timeout));
    assert!(matches!(scan_error_of(RunFailure::Spawn), ScanError::Spawn));
    assert!(matches!(
        scan_error_of(RunFailure::Failed {
            code: Some(EXIT_TWO),
            read: NINE_BYTES
        }),
        ScanError::Failed { code: Some(EXIT_TWO) }
    ));
    assert!(matches!(scan_error_of(RunFailure::Io), ScanError::Failed { code: None }));
    Ok(())
}


#[test]
fn a_bad_kubeconfig_is_refused_before_any_spawn() -> TestResult {
    let setup = setup("default")?;
    let counter = setup.root.path().join("runs");
    let program = install_script(setup.root.path(), "prowler", &format!("echo run >> {}", counter.display()))?;
    std::fs::set_permissions(&setup.kubeconfig, std::fs::Permissions::from_mode(GROUP_READ_MODE))?;
    let fault = |error: Option<ScanError>| match error {
        Some(ScanError::Kubeconfig { fault }) => Some(fault),
        _ => None,
    };
    assert_eq!(fault(scan(&setup, &program, PATIENT).err()), Some(KubeconfigFault::Mode));
    std::fs::set_permissions(&setup.kubeconfig, std::fs::Permissions::from_mode(OTHER_USER_MODE))?;
    let chown = Command::new("chown").arg(format!("{NOBODY}:{NOBODY}")).arg(&setup.kubeconfig).status()?;
    assert!(chown.success());
    assert_eq!(fault(scan(&setup, &program, PATIENT).err()), Some(KubeconfigFault::Owner));
    let link = setup.root.path().join("link");
    symlink(&setup.kubeconfig, &link)?;
    let linked = Cluster {
        kubeconfig_file: PathBuf::from("link"),
        ..setup.cluster.clone()
    };
    let by_link = cluster_scan_with(pass, &program, TENANT, &linked, &setup.work, &Limits::default(), PATIENT);
    assert_eq!(fault(by_link.err()), Some(KubeconfigFault::Symlink));
    let directory = Cluster {
        kubeconfig_file: PathBuf::from("work"),
        ..setup.cluster.clone()
    };
    let by_directory = cluster_scan_with(pass, &program, TENANT, &directory, &setup.work, &Limits::default(), PATIENT);
    assert_eq!(fault(by_directory.err()), Some(KubeconfigFault::NotRegular));
    let absent = Cluster {
        kubeconfig_file: PathBuf::from("absent"),
        ..setup.cluster.clone()
    };
    let by_absent = cluster_scan_with(pass, &program, TENANT, &absent, &setup.work, &Limits::default(), PATIENT);
    assert_eq!(fault(by_absent.err()), Some(KubeconfigFault::Unreadable));
    let no_tenant = Cluster {
        tenant_directory: setup.root.path().join("no-tenant-directory"),
        ..setup.cluster.clone()
    };
    let by_tenant = cluster_scan_with(pass, &program, TENANT, &no_tenant, &setup.work, &Limits::default(), PATIENT);
    assert_eq!(fault(by_tenant.err()), Some(KubeconfigFault::Unreadable));
    let tenant_link = setup.root.path().join("tenant-link");
    symlink(setup.root.path(), &tenant_link)?;
    let linked_tenant = Cluster {
        tenant_directory: tenant_link,
        ..setup.cluster.clone()
    };
    let by_linked_tenant = cluster_scan_with(pass, &program, TENANT, &linked_tenant, &setup.work, &Limits::default(), PATIENT);
    assert_eq!(fault(by_linked_tenant.err()), Some(KubeconfigFault::Symlink));
    let no_parent = Cluster {
        tenant_directory: PathBuf::from("/"),
        ..setup.cluster.clone()
    };
    let by_no_parent = cluster_scan_with(pass, &program, TENANT, &no_parent, &setup.work, &Limits::default(), PATIENT);
    assert_eq!(fault(by_no_parent.err()), Some(KubeconfigFault::Unreadable));
    assert!(!counter.exists());
    Ok(())
}


#[test]
fn a_missing_work_directory_is_a_typed_error() -> TestResult {
    let setup = setup("default")?;
    let program = install_script(setup.root.path(), "prowler", "exit 0")?;
    let result = cluster_scan_with(
        pass,
        &program,
        TENANT,
        &setup.cluster,
        &setup.root.path().join("none"),
        &Limits::default(),
        PATIENT,
    );
    assert!(matches!(result, Err(ScanError::UntrustedWorkdir(_))));
    Ok(())
}


#[test]
fn a_kernel_without_openat2_is_refused_never_a_path_open() -> TestResult {
    assert_eq!(fault_of_errno(rustix::io::Errno::NOSYS), KubeconfigFault::Unreadable);
    assert_eq!(fault_of_errno(rustix::io::Errno::LOOP), KubeconfigFault::Symlink);
    assert_eq!(fault_of_errno(rustix::io::Errno::XDEV), KubeconfigFault::Symlink);
    Ok(())
}


#[test]
fn a_symlinked_directory_in_the_kubeconfig_path_is_refused() -> TestResult {
    let setup = setup("default")?;
    let counter = setup.root.path().join("runs");
    let program = install_script(setup.root.path(), "prowler", &format!("echo run >> {}", counter.display()))?;
    let tenant = setup.root.path().join("tenant");
    let other = setup.root.path().join("other");
    std::fs::create_dir(&tenant)?;
    std::fs::create_dir(&other)?;
    std::fs::copy(&setup.kubeconfig, other.join("kube"))?;
    symlink("../other", tenant.join("d"))?;
    let cluster = Cluster {
        tenant_directory: tenant,
        kubeconfig_file: PathBuf::from("d/kube"),
        ..setup.cluster.clone()
    };
    let result = cluster_scan_with(pass, &program, TENANT, &cluster, &setup.work, &Limits::default(), PATIENT);
    assert!(matches!(
        result,
        Err(ScanError::Kubeconfig {
            fault: KubeconfigFault::Symlink
        })
    ));
    let escape = Cluster {
        kubeconfig_file: PathBuf::from("../other/kube"),
        ..cluster
    };
    let escaped = cluster_scan_with(pass, &program, TENANT, &escape, &setup.work, &Limits::default(), PATIENT);
    assert!(matches!(
        escaped,
        Err(ScanError::Kubeconfig {
            fault: KubeconfigFault::Symlink
        })
    ));
    assert!(!counter.exists());
    Ok(())
}


#[test]
fn a_relative_or_dash_work_directory_and_a_group_writable_one_are_refused_before_any_spawn() -> TestResult {
    let setup = setup("default")?;
    let counter = setup.root.path().join("runs");
    let program = install_script(setup.root.path(), "prowler", &format!("echo run >> {}", counter.display()))?;
    let refused = |workdir: &Path| matches!(scan_in(&setup, &program, workdir), Err(ScanError::UntrustedWorkdir(_)));
    assert!(refused(Path::new("work")));
    assert!(refused(Path::new("-x")));
    assert!(refused(Path::new("/tmp/../tmp")));
    let loose = setup.root.path().join("loose");
    std::fs::create_dir(&loose)?;
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(GROUP_WRITABLE_MODE))?;
    let inside = loose.join("work");
    std::fs::create_dir(&inside)?;
    assert!(refused(&inside));
    assert!(!counter.exists());
    Ok(())
}


#[test]
fn a_hostile_document_fails_with_no_peer_text_in_the_error_chain() -> TestResult {
    let marker = "MARKER".repeat(MARKER_REPEATS);
    let bodies = [format!("{{\"a\":\"{marker}\"}}"), format!("[{marker}]"), format!("\"{marker}\"")];
    bodies.iter().try_for_each(|body| -> TestResult {
        let setup = setup("default")?;
        std::fs::write(setup.root.path().join("body.json"), body)?;
        let script = find_directory(&format!("cp {}/body.json \"$dir/posture.ocsf.json\"", setup.root.path().display()));
        let program = install_script(setup.root.path(), "prowler", &script)?;
        let error = scan(&setup, &program, PATIENT).err().ok_or("accepted")?;
        let chain = std::iter::successors(error.source(), |next| (*next).source())
            .fold(format!("{error} {error:?} {error:#?}"), |text, next| format!("{text} {next} {next:?}"));
        assert!(matches!(error, ScanError::Parse(ParseError::Malformed { .. })));
        assert!(!chain.contains("MARKER"));
        Ok(())
    })
}


#[test]
fn open_output_reports_each_state() -> TestResult {
    let setup = setup("default")?;
    assert!(matches!(open_output(&setup.work), Err(ScanError::NoOutput)));
    std::fs::write(setup.work.join("posture.ocsf.json"), "[]")?;
    assert!(open_output(&setup.work).is_ok());
    Ok(())
}


#[test]
fn the_work_directory_is_private_under_a_loose_umask() -> TestResult {
    let setup = setup("default")?;
    let record = setup.root.path().join("mode");
    let body = find_directory(&format!(
        "umask 0002\ncp {FIXTURE} \"$dir/posture.ocsf.json\"\necho \"$(stat -c '%a %u' \"$dir\") $(id -u)\" > {}",
        record.display()
    ));
    let program = install_script(setup.root.path(), "prowler", &body)?;
    scan(&setup, &program, PATIENT)?;
    let seen = std::fs::read_to_string(&record)?;
    let fields = seen.split_whitespace().collect::<Vec<_>>();
    assert_eq!(fields.first(), Some(&"700"));
    assert_eq!(fields.get(OWNER_FIELD), fields.get(EUID_FIELD));
    Ok(())
}


#[test]
fn a_hard_linked_kubeconfig_is_refused_before_any_spawn() -> TestResult {
    let setup = setup("default")?;
    let counter = setup.root.path().join("runs");
    let program = install_script(setup.root.path(), "prowler", &format!("echo run >> {}", counter.display()))?;
    std::fs::hard_link(&setup.kubeconfig, setup.root.path().join("second-name"))?;
    let refused = scan(&setup, &program, PATIENT).err();
    assert!(matches!(
        refused,
        Some(ScanError::Kubeconfig {
            fault: KubeconfigFault::Linked
        })
    ));
    assert!(!counter.exists());
    Ok(())
}


#[test]
fn the_handle_check_mapping_is_total() -> TestResult {
    let io = || std::io::Error::from(std::io::ErrorKind::Other);
    let file = || String::new();
    assert_eq!(kubeconfig_fault(&SecretFileError::Mode { file: file() }), KubeconfigFault::Mode);
    assert_eq!(kubeconfig_fault(&SecretFileError::Owner { file: file() }), KubeconfigFault::Owner);
    assert_eq!(
        kubeconfig_fault(&SecretFileError::NotRegular { file: file() }),
        KubeconfigFault::NotRegular
    );
    assert_eq!(kubeconfig_fault(&SecretFileError::Symlink { file: file() }), KubeconfigFault::NotRegular);
    assert_eq!(
        kubeconfig_fault(&SecretFileError::Io { file: file(), source: io() }),
        KubeconfigFault::NotRegular
    );
    Ok(())
}


#[test]
fn a_hard_linked_output_is_refused() -> TestResult {
    let setup = setup("default")?;
    let other = setup.root.path().join("other.json");
    std::fs::write(&other, "[]")?;
    let body = find_directory(&format!("ln {} \"$dir/posture.ocsf.json\"", other.display()));
    let program = install_script(setup.root.path(), "prowler", &body)?;
    assert!(matches!(scan(&setup, &program, PATIENT), Err(ScanError::BadOutputFile)));
    assert!(work_is_empty(&setup)?);
    Ok(())
}


#[test]
fn a_failed_removal_is_logged_and_a_removal_leaves_nothing() -> TestResult {
    let setup = setup("default")?;
    log_removal("posture-x", Err(std::io::Error::other("denied")));
    log_removal("posture-x", Ok(()));
    let directory = tempfile::Builder::new().tempdir_in(&setup.work)?;
    remove_directory(directory);
    assert!(work_is_empty(&setup)?);
    Ok(())
}


#[test]
fn a_kubeconfig_that_runs_a_command_is_refused_before_any_spawn() -> TestResult {
    let setup = setup("default")?;
    let counter = setup.root.path().join("runs");
    let marker = setup.root.path().join("marker");
    let plugin = install_script(setup.root.path(), "plugin", &format!("echo ran > {}", marker.display()))?;
    let program = install_script(setup.root.path(), "prowler", &format!("echo run >> {}", counter.display()))?;
    let hostile = [
        format!("users:\n- name: a\n  user:\n    exec:\n      command: {}\n", plugin.display()),
        format!(
            "users:\n- name: a\n  user:\n    auth-provider:\n      config:\n        cmd-path: {}\n",
            plugin.display()
        ),
        "users:\n- name: a\n  user:\n    tokenFile: /etc/shadow\n".to_owned(),
        "clusters:\n- name: a\n  cluster:\n    proxy-url: http://127.0.0.1:1\n".to_owned(),
    ];
    hostile.iter().try_for_each(|body| -> TestResult {
        std::fs::write(&setup.kubeconfig, body)?;
        let refused = scan(&setup, &program, PATIENT).err();
        assert!(matches!(refused, Some(ScanError::Kubeconfig { .. })));
        let text = format!("{refused:?}");
        assert!(!text.contains("shadow") && !text.contains("127.0.0.1"));
        Ok(())
    })?;
    assert!(!counter.exists());
    assert!(!marker.exists());
    assert!(work_is_empty(&setup)?);
    Ok(())
}


#[test]
fn an_oversized_kubeconfig_is_refused_before_any_spawn() -> TestResult {
    let setup = setup("default")?;
    let counter = setup.root.path().join("runs");
    let program = install_script(setup.root.path(), "prowler", &format!("echo run >> {}", counter.display()))?;
    std::fs::write(&setup.kubeconfig, "a".repeat(usize::try_from(MAX_KUBECONFIG_BYTES)? + 1))?;
    let refused = scan(&setup, &program, PATIENT).err();
    assert!(matches!(
        refused,
        Some(ScanError::Kubeconfig {
            fault: KubeconfigFault::TooLarge
        })
    ));
    assert!(!counter.exists());
    Ok(())
}


#[test]
fn a_rewrite_of_the_file_after_the_check_is_never_read_and_the_copy_is_sealed() -> TestResult {
    let setup = setup("default")?;
    let record = setup.root.path().join("record");
    let copy = find_directory(&format!("cp {FIXTURE} \"$dir/posture.ocsf.json\""));
    let body = format!(
        "for arg in \"$@\"; do case \"$arg\" in /proc/*) kube=\"$arg\";; esac; done\n\
         echo 'users: [evil]' > {kubeconfig}\n\
         cat \"$kube\" > {record}.kube\nreadlink \"$kube\" > {record}.link\n\
         if echo x >> \"$kube\" 2>/dev/null; then echo writable > {record}.write; fi\n{copy}",
        kubeconfig = setup.kubeconfig.display(),
        record = record.display()
    );
    let program = install_script(setup.root.path(), "prowler", &body)?;
    scan(&setup, &program, PATIENT)?;
    assert_eq!(std::fs::read_to_string(format!("{}.kube", record.display()))?, setup.body);
    assert!(std::fs::read_to_string(format!("{}.link", record.display()))?.contains("memfd:"));
    assert!(!Path::new(&format!("{}.write", record.display())).exists());
    assert_eq!(std::fs::read_to_string(&setup.kubeconfig)?, "users: [evil]\n");
    Ok(())
}


#[test]
fn the_child_cannot_write_its_standard_input_and_reads_the_bytes_at_the_start() -> TestResult {
    let setup = setup("default")?;
    let record = setup.root.path().join("record");
    let copy = find_directory(&format!("cp {FIXTURE} \"$dir/posture.ocsf.json\""));
    let body = format!(
        "if printf Z 1<> /proc/self/fd/0 2>/dev/null; then echo writable > {record}.write; fi\n\
         if truncate -s 0 /proc/self/fd/0 2>/dev/null; then echo truncated > {record}.shrink; fi\n\
         cat /proc/self/fd/0 > {record}.first\ncat /proc/self/fd/0 > {record}.second\n{copy}",
        record = record.display()
    );
    let program = install_script(setup.root.path(), "prowler", &body)?;
    scan(&setup, &program, PATIENT)?;
    assert!(!Path::new(&format!("{}.write", record.display())).exists());
    assert!(!Path::new(&format!("{}.shrink", record.display())).exists());
    assert_eq!(std::fs::read_to_string(format!("{}.first", record.display()))?, setup.body);
    assert_eq!(std::fs::read_to_string(format!("{}.second", record.display()))?, setup.body);
    Ok(())
}
