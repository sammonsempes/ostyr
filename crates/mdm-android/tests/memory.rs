#![cfg(unix)]
use mdm_android::inventory::{parse_inventory, MAX_INVENTORY_BYTES, MAX_PACKAGES};
use std::error::Error;


const CHILD_ENV: &str = "T1138B_MEMORY_CHILD";


const ADDRESS_SPACE_BYTES: &str = "--as=30000000";


const PREFIX: &str = r#"{"v":1,"seq":1,"model":"P","manufacturer":"A","android_release":"15","sdk_int":37,"security_patch":"2026-11-05","encryption_status":3,"device_owner":true,"packages":["#;


const SUFFIX: &str = "]}";


const ELEMENT: &str = "0,";


fn flood_is_refused_at_the_count() -> Result<(), Box<dyn Error>> {
    let items = (MAX_INVENTORY_BYTES - PREFIX.len() - SUFFIX.len()) / ELEMENT.len();
    let body = format!("{PREFIX}{}0{SUFFIX}", ELEMENT.repeat(items - 1));
    assert!(body.len() <= MAX_INVENTORY_BYTES);
    let inventory = parse_inventory(body.as_bytes())?;
    assert_eq!(inventory.packages_over_limit, Some(items));
    assert!(items > MAX_PACKAGES);
    assert!(inventory.packages.is_empty());
    Ok(())
}


#[test]
fn memory_limited_child_refuses_the_flood() -> Result<(), Box<dyn Error>> {
    std::env::var(CHILD_ENV).map_or(Ok(()), |_marker| flood_is_refused_at_the_count())
}


#[test]
fn a_maximal_flood_of_tiny_packages_is_counted_before_it_is_materialised() -> Result<(), Box<dyn Error>> {
    let output = std::process::Command::new("prlimit")
        .arg(ADDRESS_SPACE_BYTES)
        .arg("--")
        .arg(std::env::current_exe()?)
        .args(["--exact", "memory_limited_child_refuses_the_flood", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .output()?;
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"), "the child test did not run");
    Ok(())
}
