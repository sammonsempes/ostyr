#![cfg(target_os = "linux")]
use connector_manifest::code_dir::create_code_dir;
use connector_manifest::writer::create_private_entry;
use rustix::fs::fstat;
use rustix::fs::Mode;
use rustix::process::{geteuid, umask};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;


const PERMISSION_MASK: u32 = 0o777;


const OPEN_MODE: u32 = 0o755;


const FILL_MODE: u32 = 0o700;


const PRIVATE_FILE_MODE: u32 = 0o600;


const UMASKS: [u32; 3] = [0, 0o022, 0o277];


fn first_name() -> std::io::Result<String> {
    Ok("code".to_owned())
}


#[test]
fn a_native_entry_is_private_whatever_the_umask_in_the_only_test_of_this_binary() -> Result<(), Box<dyn Error>> {
    let root = TempDir::new()?;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(OPEN_MODE))?;
    let previous = umask(Mode::from_raw_mode(0));
    let modes = UMASKS
        .iter()
        .enumerate()
        .map(|(index, mask)| -> Result<u32, Box<dyn Error>> {
            umask(Mode::from_raw_mode(*mask));
            let mut code = create_code_dir(root.path(), geteuid().as_raw(), first_name)?;
            let held = create_private_entry(&mut code, &format!("entry-{index}"))?;
            let mode = fstat(&held)?.st_mode & PERMISSION_MASK;
            assert_eq!(fstat(&code.handle)?.st_mode & PERMISSION_MASK, FILL_MODE);
            drop(held);
            drop(code);
            Ok(mode)
        })
        .collect::<Result<Vec<u32>, _>>();
    umask(previous);
    assert_eq!(modes?, vec![PRIVATE_FILE_MODE; UMASKS.len()]);
    Ok(())
}
