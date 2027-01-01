use mdm_android::asset::asset_of;
use mdm_android::fields::EncryptionStatus;
use mdm_android::inventory::parse_inventory;
use std::error::Error;


const PACKAGES: usize = 2;


const STATUS_ACTIVE: u8 = 3;


const STATUS_DEFAULT_KEY: u8 = 4;


const STATUS_UNKNOWN: u8 = 9;


fn body(status: u8, model: &str) -> String {
    format!(
        r#"{{"v":1,"seq":1,"model":"{model}","manufacturer":"Acme","android_release":"17","sdk_int":37,"security_patch":"2026-11-05","encryption_status":{status},"device_owner":true,"packages":[{{"name":"a.b","version_code":1,"system":false}},{{"name":"a.b","version_code":2,"system":false}},{{"name":"c.d","version_code":2,"version_name":"ㅤ","system":true}},{{"name":"1","version_code":2,"system":true}}]}}"#
    )
}


#[test]
fn the_record_is_keyed_by_the_platform_id_alone() -> Result<(), Box<dyn Error>> {
    let inventory = parse_inventory(body(STATUS_ACTIVE, "android:other").as_bytes())?;
    let record = asset_of("dev-1", &inventory);
    assert_eq!(record.name, "android:dev-1");
    assert_eq!(record.model.as_deref(), Some("android:other"));
    assert_eq!(record.manufacturer.as_deref(), Some("Acme"));
    assert_eq!(record.os, "Android 17");
    assert_eq!(record.security_patch.map(|date| date.to_string()).as_deref(), Some("2026-11-05"));
    assert!(record.encrypted && record.device_owner);
    assert_eq!(record.package_count, PACKAGES);
    assert_eq!(record.packages.len(), PACKAGES);
    assert_eq!(
        (record.skipped_packages, record.duplicate_packages, record.version_names_refused),
        (1, 1, 1)
    );
    assert_eq!(record.packages_over_limit, None);
    Ok(())
}


#[test]
fn active_default_key_is_encrypted_and_unknown_is_not() -> Result<(), Box<dyn Error>> {
    let default_key = asset_of("d", &parse_inventory(body(STATUS_DEFAULT_KEY, "m").as_bytes())?);
    assert!(default_key.encrypted);
    assert_eq!(default_key.encryption_status, EncryptionStatus::ActiveDefaultKey);
    let unknown = asset_of("d", &parse_inventory(body(STATUS_UNKNOWN, "m").as_bytes())?);
    assert!(!unknown.encrypted);
    let inactive = asset_of("d", &parse_inventory(body(1, "m").as_bytes())?);
    assert!(!inactive.encrypted);
    Ok(())
}
