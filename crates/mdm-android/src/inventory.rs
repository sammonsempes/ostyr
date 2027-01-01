use crate::error::ReportError;
use crate::fields::{
    category_of, digest_prefix, display_text, encryption_of, name_problem, patch_date, release_problem, EncryptionStatus, FieldRefusal,
};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::HashSet;
use time::Date;


pub const PROTOCOL_VERSION: u32 = 1;


pub const MAX_PACKAGES: usize = 4096;


pub const MAX_INVENTORY_BYTES: usize = 4_194_304;


pub const MAX_HEARTBEAT_BYTES: usize = 4096;


/// A liveness report; `sent_at` is the device clock, display only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub seq: u64,
    pub sent_at: i64,
}


/// One installed package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version_code: i64,
    pub version_name: Option<String>,
    pub system: bool,
}


/// A package skipped alone: a fixed reason and the digest prefix of what was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPackage {
    pub reason: &'static str,
    pub digest: String,
}


/// A parsed inventory report: refused parts are named, never silently dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub seq: u64,
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub android_release: String,
    pub sdk_int: u32,
    pub security_patch: Option<Date>,
    pub encryption_status: EncryptionStatus,
    pub device_owner: bool,
    pub packages: Vec<Package>,
    pub skipped_packages: Vec<SkippedPackage>,
    pub duplicate_packages: usize,
    pub version_names_refused: usize,
    pub packages_over_limit: Option<usize>,
    pub field_refusals: Vec<FieldRefusal>,
}


/// The elements of a JSON array, or their count when above the maximum.
#[derive(Debug)]
pub enum Items<'text> {
    Within(Vec<&'text RawValue>),
    Over(usize),
}


/// What the package pass found.
#[derive(Debug, Default)]
pub struct PackageScan {
    pub packages: Vec<Package>,
    pub skipped: Vec<SkippedPackage>,
    pub duplicates: usize,
    pub version_names_refused: usize,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHeartbeat {
    #[serde(rename = "v")]
    version: u32,
    seq: u64,
    sent_at: i64,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireInventory<'text> {
    #[serde(rename = "v")]
    version: u32,
    seq: u64,
    #[serde(borrow)]
    model: Option<&'text RawValue>,
    #[serde(borrow)]
    manufacturer: Option<&'text RawValue>,
    android_release: String,
    sdk_int: u32,
    #[serde(borrow)]
    security_patch: Option<&'text RawValue>,
    encryption_status: u8,
    device_owner: bool,
    #[serde(borrow)]
    packages: &'text RawValue,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePackage<'text> {
    name: String,
    version_code: i64,
    #[serde(borrow)]
    version_name: Option<&'text RawValue>,
    system: bool,
}


/// A serde error as a fixed category, line and column: its text can repeat the peer's bytes.
pub fn malformed(error: &serde_json::Error) -> ReportError {
    ReportError::Malformed {
        category: category_of(error.classify()),
        line: error.line(),
        column: error.column(),
    }
}


/// Only protocol version 1 is accepted.
pub fn check_version(version: u32) -> Result<(), ReportError> {
    if version == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(ReportError::BadVersion)
    }
}


/// A heartbeat body, refused when over its cap or not exactly the schema.
pub fn parse_heartbeat(body: &[u8]) -> Result<Heartbeat, ReportError> {
    if body.len() > MAX_HEARTBEAT_BYTES {
        Err(ReportError::TooLarge { bytes: body.len() })
    } else {
        let wire: WireHeartbeat = serde_json::from_slice(body).map_err(|source| malformed(&source))?;
        check_version(wire.version)?;
        Ok(Heartbeat {
            seq: wire.seq,
            sent_at: wire.sent_at,
        })
    }
}


/// The elements of a JSON array, counted before anything is built; a list over `max` keeps only its count.
pub fn bounded_items(text: &str, max: usize) -> Result<Items<'_>, serde_json::Error> {
    let count = serde_json::from_str::<Vec<IgnoredAny>>(text)?.len();
    if count > max {
        Ok(Items::Over(count))
    } else {
        serde_json::from_str(text).map(Items::Within)
    }
}


/// A field refused alone: `None`, with the reason recorded.
pub fn refusal_or<Value>(field: &'static str, result: Result<Value, &'static str>, refusals: &mut Vec<FieldRefusal>) -> Option<Value> {
    match result {
        Ok(value) => Some(value),
        Err(reason) => {
            refusals.push(FieldRefusal { field, reason });
            None
        }
    }
}


/// The Android release, or the refusal of the whole report.
pub fn release_of(release: String) -> Result<String, ReportError> {
    match release_problem(&release) {
        Some(reason) => Err(ReportError::BadField {
            field: "android_release",
            reason,
        }),
        None => Ok(release),
    }
}


/// A version name: absent stays absent, a refused one is `Err` so the caller counts it.
pub fn version_name_of(raw: Option<&RawValue>) -> Result<Option<String>, &'static str> {
    match raw {
        None => Ok(None),
        Some(_) => display_text(raw).map(Some),
    }
}


/// Folds one package into the scan: a malformed name skips it alone, a repeated name keeps the first.
pub fn absorb_package(scan: &mut PackageScan, seen: &mut HashSet<String>, item: &RawValue) {
    match serde_json::from_str::<WirePackage>(item.get()) {
        Err(_) => scan.skipped.push(SkippedPackage {
            reason: "wrong shape",
            digest: digest_prefix(item.get()),
        }),
        Ok(wire) => match name_problem(&wire.name) {
            Some(reason) => scan.skipped.push(SkippedPackage {
                reason,
                digest: digest_prefix(&wire.name),
            }),
            None if seen.contains(&wire.name) => scan.duplicates += 1,
            None => {
                let version_name = version_name_of(wire.version_name).unwrap_or_else(|_| {
                    scan.version_names_refused += 1;
                    None
                });
                seen.insert(wire.name.clone());
                scan.packages.push(Package {
                    name: wire.name,
                    version_code: wire.version_code,
                    version_name,
                    system: wire.system,
                });
            }
        },
    }
}


/// The package pass over already counted elements.
pub fn scan_packages(items: &[&RawValue]) -> PackageScan {
    let mut scan = PackageScan::default();
    let mut seen = HashSet::new();
    for item in items {
        absorb_package(&mut scan, &mut seen, item);
    }
    scan
}


/// An inventory body, refused when over its cap or when a whole-report field is wrong; one bad package or display field is refused alone.
pub fn parse_inventory(body: &[u8]) -> Result<Inventory, ReportError> {
    if body.len() > MAX_INVENTORY_BYTES {
        Err(ReportError::TooLarge { bytes: body.len() })
    } else {
        let wire: WireInventory = serde_json::from_slice(body).map_err(|source| malformed(&source))?;
        check_version(wire.version)?;
        let android_release = release_of(wire.android_release)?;
        let items = bounded_items(wire.packages.get(), MAX_PACKAGES).map_err(|source| malformed(&source))?;
        let (scan, packages_over_limit) = match items {
            Items::Within(list) => (scan_packages(&list), None),
            Items::Over(count) => (PackageScan::default(), Some(count)),
        };
        let mut field_refusals = Vec::new();
        let model = refusal_or("model", display_text(wire.model), &mut field_refusals);
        let manufacturer = refusal_or("manufacturer", display_text(wire.manufacturer), &mut field_refusals);
        let security_patch = refusal_or("security_patch", patch_date(wire.security_patch), &mut field_refusals);
        Ok(Inventory {
            seq: wire.seq,
            model,
            manufacturer,
            android_release,
            sdk_int: wire.sdk_int,
            security_patch,
            encryption_status: encryption_of(wire.encryption_status),
            device_owner: wire.device_owner,
            packages: scan.packages,
            skipped_packages: scan.skipped,
            duplicate_packages: scan.duplicates,
            version_names_refused: scan.version_names_refused,
            packages_over_limit,
            field_refusals,
        })
    }
}
