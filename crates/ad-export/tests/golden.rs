#![cfg(target_os = "linux")]
#[path = "common/ldif.rs"]
mod ldif;
#[path = "common/types.rs"]
mod types;


use ad_export::entry::Counts;
use ad_posture::checks::assess;
use ad_posture::limits::Limits;
use ad_posture::model::{Snapshot, Thresholds};
use ad_posture::snapshot::read_snapshot;
use ldif::{blocks_of, entry_texts};
use types::TestResult;


const SAMBA_SNAPSHOT: &str = include_str!("fixtures/samba.snapshot.json");


const LDAPSEARCH_LDIF: &str = include_str!("fixtures/ldapsearch.ldif");


const NOW: i64 = 1_800_000_000;


const KRBTGT_DAYS: u32 = 180;


const MAX_MEMBERS: usize = 10;


const INACTIVE_DAYS: u32 = 90;


fn sorted(snapshot: Snapshot) -> Snapshot {
    let mut entries = snapshot.entries;
    entries.sort_by(|left, right| left.dn.cmp(&right.dn));
    Snapshot { entries, ..snapshot }
}


fn thresholds() -> Thresholds {
    Thresholds {
        krbtgt_max_age_days: KRBTGT_DAYS,
        privileged_max_members: MAX_MEMBERS,
        inactive_days: INACTIVE_DAYS,
    }
}


#[test]
fn the_mapped_ldapsearch_output_reads_like_the_samba_snapshot() -> TestResult {
    let mapped_entries = blocks_of(LDAPSEARCH_LDIF)?
        .iter()
        .map(|block| entry_texts(block))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(mapped_entries.iter().all(|(_, counts)| *counts
        == Counts {
            dropped_attributes: 1,
            ..Counts::default()
        }));
    let texts: Vec<&str> = mapped_entries.iter().map(|(text, _)| text.as_str()).collect();
    let mapped_raw = read_snapshot(format!("[{}]", texts.join(",")).as_bytes(), &Limits::default())?;
    let samba_raw = read_snapshot(SAMBA_SNAPSHOT.as_bytes(), &Limits::default())?;
    assert!(mapped_raw.unreadable.is_empty() && mapped_raw.bounds.is_empty());
    assert!(!samba_raw.entries.is_empty());
    let (mapped, samba) = (sorted(mapped_raw), sorted(samba_raw));
    assert_eq!(mapped, samba);
    let (mapped_report, samba_report) = (assess(&mapped, &thresholds(), NOW), assess(&samba, &thresholds(), NOW));
    let mut mapped_findings = mapped_report.findings.clone();
    let mut samba_findings = samba_report.findings.clone();
    mapped_findings.sort_by(|left, right| (&left.object, left.check).cmp(&(&right.object, right.check)));
    samba_findings.sort_by(|left, right| (&left.object, left.check).cmp(&(&right.object, right.check)));
    assert_eq!(mapped_findings, samba_findings);
    assert_eq!(mapped_report.score, samba_report.score);
    ["svc-roast", "nopre", "srvdeleg"]
        .iter()
        .for_each(|name| assert_eq!(mapped_findings.iter().filter(|found| found.object.contains(name)).count(), 1, "{name}"));
    Ok(())
}
