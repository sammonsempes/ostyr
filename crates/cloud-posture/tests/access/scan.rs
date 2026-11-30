use crate::fake::{install_script, scratch};
use crate::tls::{cluster, edit_rules, kubeconfig, material, seen_of, start, token_user, view_rules, Material, Stub};
use crate::types::TestResult;
use cloud_posture::error::{AccessFault, ScanError};
use cloud_posture::limits::Limits;
use cloud_posture::model::{Cluster, CredentialFault};
use cloud_posture::run::cluster_scan;
use k8s_rbac::error::RbacError;
use serde_json::Value;
use std::error::Error;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;


const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/prowler-k3s-ocsf.json");


const CONTEXT: &str = "default";


const PATIENT: Duration = Duration::from_secs(120);


const OWNER_ONLY_MODE: u32 = 0o600;


struct Setup {
    root: tempfile::TempDir,
    work: PathBuf,
    counter: PathBuf,
    program: PathBuf,
    cluster: Cluster,
    material: Material,
    stub: Stub,
}


fn setup(rules: Value) -> Result<Setup, Box<dyn Error>> {
    let material = material(false)?;
    let stub = start(std::sync::Arc::clone(&material.server), cluster(rules))?;
    let root = scratch()?;
    let work = root.path().join("work");
    std::fs::create_dir(&work)?;
    let counter = root.path().join("runs");
    let body = format!(
        "dir=\"\"; while [ $# -gt 0 ]; do case \"$1\" in --output-directory) dir=\"$2\";; esac; shift; done\necho run >> {}\ncp {FIXTURE} \"$dir/posture.ocsf.json\"",
        counter.display()
    );
    let program = install_script(root.path(), "prowler", &body)?;
    let declared = Cluster {
        name: "lab-cluster".to_owned(),
        tenant_directory: root.path().to_path_buf(),
        kubeconfig_file: PathBuf::from("kubeconfig"),
        context: CONTEXT.to_owned(),
    };
    let setup = Setup {
        root,
        work,
        counter,
        program,
        cluster: declared,
        material,
        stub,
    };
    write_kubeconfig(
        &setup,
        &kubeconfig(
            &format!("https://localhost:{}", setup.stub.port),
            &setup.material.ca_pem,
            &token_user(),
            CONTEXT,
        ),
    )?;
    Ok(setup)
}


fn write_kubeconfig(setup: &Setup, text: &str) -> Result<(), Box<dyn Error>> {
    let path = setup.root.path().join("kubeconfig");
    std::fs::write(&path, text)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(OWNER_ONLY_MODE))?;
    Ok(())
}


fn scan(setup: &Setup) -> Result<cloud_posture::model::Findings, ScanError> {
    cluster_scan(&setup.program, "lab", &setup.cluster, &setup.work, &Limits::default(), PATIENT)
}


fn spawned(counter: &Path) -> bool {
    counter.exists()
}


#[test]
fn a_read_only_cluster_is_checked_then_scanned() -> TestResult {
    let setup = setup(view_rules())?;
    let findings = scan(&setup)?;
    assert!(!findings.items.is_empty());
    assert_eq!(std::fs::read_to_string(&setup.counter)?.lines().count(), 1);
    assert!(!seen_of(&setup.stub)?.is_empty());
    Ok(())
}


#[test]
fn a_writable_cluster_is_refused_before_prowler_is_spawned() -> TestResult {
    let setup = setup(edit_rules())?;
    let refused = scan(&setup).err().ok_or("scanned")?;
    assert!(
        matches!(
            refused,
            ScanError::Access(AccessFault::Rbac {
                cause: RbacError::Writable { .. },
                ..
            })
        ),
        "{refused}"
    );
    assert!(!spawned(&setup.counter));
    assert!(std::fs::read_dir(&setup.work)?.next().is_none());
    Ok(())
}


#[test]
fn a_kubeconfig_with_two_users_or_an_unreachable_server_is_refused_before_a_spawn() -> TestResult {
    let setup = setup(view_rules())?;
    let good = std::fs::read_to_string(setup.root.path().join("kubeconfig"))?;
    write_kubeconfig(&setup, &good.replace("contexts:", "- name: v\n  user: {token: abc}\ncontexts:"))?;
    let refused = scan(&setup).err().ok_or("scanned")?;
    assert!(
        matches!(
            refused,
            ScanError::Credential {
                fault: CredentialFault::Count
            }
        ),
        "{refused}"
    );
    write_kubeconfig(&setup, &good.replace("https://localhost", "https://localhost.invalid"))?;
    let unreachable = scan(&setup).err().ok_or("scanned")?;
    assert!(matches!(unreachable, ScanError::Access(AccessFault::Transport { .. })), "{unreachable}");
    assert!(!spawned(&setup.counter));
    Ok(())
}
