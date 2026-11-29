use crate::types::TestResult;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use sys_windows::native::read_descriptor;
use sys_windows::service_native::{create_protected_directory, install_executable, register_service, run_service};
use sys_windows::types::{DirAclError, ServiceControl, ServiceError, ServiceSpec};


const PROGRAM_DATA: &str = "C:\\ProgramData";


const PROGRAM_FILES: &str = "C:\\Program Files";


const BACKUP_SEMANTICS: u32 = 0x0200_0000;


const INHERITED_ACE: u8 = 0x10;


const INHERIT_BOTH: u8 = 0x3;


const SID_ADMINISTRATORS: &str = "S-1-5-32-544";


const SID_SYSTEM: &str = "S-1-5-18";


const SID_USERS: &str = "S-1-5-32-545";


struct Cleanup {
    directories: Vec<PathBuf>,
    service: Option<String>,
}


impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(name) = &self.service {
            if let Err(error) = Command::new("sc.exe").args(["delete", name]).output() {
                tracing::warn!(%error, "service cleanup failed");
            }
        }
        self.directories.iter().for_each(|directory| {
            if let Err(error) = std::fs::remove_dir_all(directory) {
                tracing::warn!(%error, "directory cleanup failed");
            }
        });
    }
}


fn unique(prefix: &str) -> String {
    format!("{prefix}{}", std::process::id())
}


fn descriptor_of(path: &Path) -> Result<sys_windows::types::ParsedDescriptor, Box<dyn std::error::Error>> {
    let handle = OpenOptions::new().read(true).custom_flags(BACKUP_SEMANTICS).open(path)?;
    Ok(read_descriptor(&handle)?)
}


const BUDGET: Duration = Duration::from_secs(60);


fn dummy_body(_control: ServiceControl) -> u32 {
    0
}


#[test]
fn a_protected_directory_is_created_judged_and_reused() -> TestResult {
    let path = Path::new(PROGRAM_DATA).join(unique("OstyrT952AData"));
    let _cleanup = Cleanup {
        directories: vec![path.clone()],
        service: None,
    };
    let created = create_protected_directory(&path)?;
    assert_eq!(created.path, path);
    let descriptor = descriptor_of(&path)?;
    assert_eq!(descriptor.owner, SID_ADMINISTRATORS);
    let aces = descriptor.dacl.ok_or("NULL DACL")?;
    let sids = aces.iter().map(|ace| ace.sid.as_str()).collect::<Vec<_>>();
    assert_eq!(sids, [SID_SYSTEM, SID_ADMINISTRATORS]);
    assert!(
        aces.iter()
            .all(|ace| ace.flags & INHERITED_ACE == 0 && ace.flags & INHERIT_BOTH == INHERIT_BOTH),
        "{aces:?}"
    );
    let again = create_protected_directory(&path)?;
    assert_eq!(again.path, path);
    Ok(())
}


#[test]
fn an_existing_directory_with_inherited_grants_is_refused_and_never_fixed() -> TestResult {
    let path = Path::new(PROGRAM_DATA).join(unique("OstyrT952AExisting"));
    let _cleanup = Cleanup {
        directories: vec![path.clone()],
        service: None,
    };
    std::fs::create_dir(&path)?;
    let before = descriptor_of(&path)?;
    let verdict = create_protected_directory(&path);
    assert!(
        matches!(&verdict, Err(ServiceError::ExistingRefused { path: named, .. }) if Path::new(named) == path),
        "{verdict:?}"
    );
    assert_eq!(descriptor_of(&path)?, before);
    assert!(before.dacl.ok_or("NULL DACL")?.iter().any(|ace| ace.sid == SID_USERS));
    Ok(())
}


#[test]
fn a_missing_parent_and_a_bad_path_are_named() -> TestResult {
    let missing = Path::new(PROGRAM_DATA).join(unique("OstyrT952AAbsent")).join("child");
    assert!(matches!(create_protected_directory(&missing), Err(ServiceError::ParentMissing { .. })));
    assert!(matches!(
        create_protected_directory(Path::new("relative\\dir")),
        Err(ServiceError::Judge(DirAclError::BadPath { .. }))
    ));
    Ok(())
}


#[test]
fn an_executable_is_installed_once_with_the_program_dacl() -> TestResult {
    let path = Path::new(PROGRAM_FILES).join(unique("OstyrT952AProgram"));
    let _cleanup = Cleanup {
        directories: vec![path.clone()],
        service: None,
    };
    let directory = create_protected_directory(&path)?;
    let installed = install_executable(&std::env::current_exe()?, &directory)?;
    assert!(installed.starts_with(&path));
    let descriptor = descriptor_of(&installed)?;
    assert_eq!(descriptor.owner, SID_ADMINISTRATORS);
    let sids = descriptor.dacl.ok_or("NULL DACL")?.iter().map(|ace| ace.sid.clone()).collect::<Vec<_>>();
    assert_eq!(sids, [SID_SYSTEM, SID_ADMINISTRATORS, SID_USERS]);
    let second = install_executable(&std::env::current_exe()?, &directory);
    assert!(matches!(second, Err(ServiceError::BinaryRefused { .. })), "{second:?}");
    Ok(())
}


#[test]
fn a_service_is_registered_once_and_an_executable_others_can_write_is_refused() -> TestResult {
    let name = unique("OstyrT952AService");
    let program = Path::new(PROGRAM_FILES).join(unique("OstyrT952ABin"));
    let data = Path::new(PROGRAM_DATA).join(unique("OstyrT952ADir"));
    let writable = Path::new(PROGRAM_DATA).join(unique("OstyrT952AWritable"));
    let mut cleanup = Cleanup {
        directories: vec![program.clone(), data.clone(), writable.clone()],
        service: None,
    };
    let program_dir = create_protected_directory(&program)?;
    let data_dir = create_protected_directory(&data)?;
    let installed = install_executable(&std::env::current_exe()?, &program_dir)?;
    let spec = ServiceSpec {
        name: name.clone(),
        executable: installed.display().to_string(),
        arguments: vec![data_dir.path.display().to_string()],
    };
    register_service(&spec)?;
    cleanup.service = Some(name.clone());
    let query = Command::new("sc.exe").args(["qc", &name]).output()?;
    let text = String::from_utf8_lossy(&query.stdout).to_string();
    assert!(text.contains(&format!("\"{}\"", installed.display())), "{text}");
    let again = register_service(&spec);
    assert!(matches!(again, Err(ServiceError::AlreadyInstalled)), "{again:?}");
    std::fs::create_dir(&writable)?;
    let loose = writable.join("loose.exe");
    std::fs::copy(std::env::current_exe()?, &loose)?;
    let refused = register_service(&ServiceSpec {
        name: unique("OstyrT952ALoose"),
        executable: loose.display().to_string(),
        arguments: vec![data_dir.path.display().to_string()],
    });
    assert!(matches!(refused, Err(ServiceError::BinaryRefused { .. })), "{refused:?}");
    Ok(())
}


#[test]
fn the_dispatcher_refuses_a_console_run_and_a_second_start() -> TestResult {
    let first = run_service("OstyrT952A", dummy_body, BUDGET);
    assert!(matches!(first, Err(ServiceError::NotUnderScm)), "{first:?}");
    let second = run_service("OstyrT952A", dummy_body, BUDGET);
    assert!(matches!(second, Err(ServiceError::AlreadyStarted)), "{second:?}");
    assert!(matches!(run_service("-x", dummy_body, BUDGET), Err(ServiceError::BadName { .. })));
    assert!(matches!(
        run_service("OstyrT952A", dummy_body, Duration::ZERO),
        Err(ServiceError::BadStopBudget { .. })
    ));
    Ok(())
}
