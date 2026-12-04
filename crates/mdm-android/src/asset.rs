use crate::fields::{is_encrypted, EncryptionStatus};
use crate::inventory::{Inventory, Package};
use time::Date;


/// The CMDB-ready record of an Android device; the only key is the platform-issued id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRecord {
    pub name: String,
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub os: String,
    pub sdk_int: u32,
    pub security_patch: Option<Date>,
    pub encryption_status: EncryptionStatus,
    pub encrypted: bool,
    pub device_owner: bool,
    pub package_count: usize,
    pub packages: Vec<Package>,
    pub skipped_packages: usize,
    pub duplicate_packages: usize,
    pub version_names_refused: usize,
    pub packages_over_limit: Option<usize>,
}


/// Maps an inventory to its asset record: pure, no I/O, no device-sent field becomes an identity.
pub fn asset_of(device_id: &str, inventory: &Inventory) -> AssetRecord {
    AssetRecord {
        name: format!("android:{device_id}"),
        model: inventory.model.clone(),
        manufacturer: inventory.manufacturer.clone(),
        os: format!("Android {}", inventory.android_release),
        sdk_int: inventory.sdk_int,
        security_patch: inventory.security_patch,
        encryption_status: inventory.encryption_status,
        encrypted: is_encrypted(inventory.encryption_status),
        device_owner: inventory.device_owner,
        package_count: inventory.packages.len(),
        packages: inventory.packages.clone(),
        skipped_packages: inventory.skipped_packages.len(),
        duplicate_packages: inventory.duplicate_packages,
        version_names_refused: inventory.version_names_refused,
        packages_over_limit: inventory.packages_over_limit,
    }
}
