use crate::error::SourceError;
use agent_channel::blocking::start_on_thread;
use agent_channel::error::BlockingError;
use agent_channel::types::SpawnFn;


pub const STATE_SITE: &str = "open_state_dir";


pub const STATE_THREAD: &str = "open-state";


pub const CURSOR_SITE: &str = "load_cursor";


pub const CURSOR_THREAD: &str = "load-cursor";


pub const POLL_SITE: &str = "poll";


pub const POLL_THREAD: &str = "export-poll";


pub const METRICS_SITE: &str = "metrics_round";


pub const METRICS_THREAD: &str = "metrics-round";


pub const PACKAGES_SITE: &str = "packages_publish";


pub const PACKAGES_THREAD: &str = "packages-pub";


pub const JOURNAL_SITE: &str = "journal_round";


pub const JOURNAL_THREAD: &str = "journal-round";


pub const SURICATA_SITE: &str = "suricata_round";


pub const SURICATA_THREAD: &str = "suricata-round";


pub const REMOTE_SITE: &str = "remote_addresses";


pub const REMOTE_THREAD: &str = "remote-round";


pub const WATCH_UNITS_SITE: &str = "watched_units";


pub const WATCH_UNITS_THREAD: &str = "watched-units";


pub const RAID_SITE: &str = "raid_arrays";


pub const RAID_THREAD: &str = "raid-arrays";


pub const DISK_HEALTH_SITE: &str = "disk_health";


pub const DISK_HEALTH_THREAD: &str = "disk-health";


pub const CLAMAV_STATE_SITE: &str = "clamav_state";


pub const CLAMAV_STATE_THREAD: &str = "clamav-state";


pub const RULES_SITE: &str = "suricata_rules";


pub const RULES_THREAD: &str = "suricata-rules";


pub const UPDATES_SITE: &str = "updates_publish";


pub const UPDATES_THREAD: &str = "updates-pub";


pub const CREDENTIALS_SITE: &str = "credentials_fault";


pub const CREDENTIALS_THREAD: &str = "credentials";


pub const SENSOR_EVENT_SITE: &str = "sensor_event";


pub const SENSOR_EVENT_THREAD: &str = "sensor-event";


pub const RELEASE_SITE: &str = "osquery_release";


pub const PRE_RELEASE_THREAD: &str = "osquery-prerel";


pub const POST_RELEASE_THREAD: &str = "osquery-postrel";


pub const SITE_SITE: &str = "site_drain";


pub const SITE_THREAD: &str = "site-drain";


pub const OUTCOME_SITE: &str = "outcome_append";


pub const OUTCOME_THREAD: &str = "outcome-line";


/// The failure of one site as the crate's error, with the site name.
pub fn blocking_error(site: &'static str, source: BlockingError) -> SourceError {
    SourceError::Blocking { site, source }
}


/// Runs `work` on its own named thread, started at once; a refused start or a lost result is the named error of `site`.
pub async fn on_thread<Output: Send + 'static>(
    spawn: SpawnFn,
    site: &'static str,
    name: &'static str,
    work: impl FnOnce() -> Output + Send + 'static,
) -> Result<Output, SourceError> {
    let started = start_on_thread(spawn, name, work).map_err(|source| blocking_error(site, source))?;
    started.await.map_err(|source| blocking_error(site, source))
}


pub const OBSERVE_SITE: &str = "relay_observe";


pub const OBSERVE_THREAD: &str = "relay-observe";


pub const LANES_SITE: &str = "lane_round";


pub const LANES_THREAD: &str = "lane-refill";


pub const DOCKER_SITE: &str = "docker_logs_round";


pub const DOCKER_THREAD: &str = "docker-logs-round";


pub const MOUNT_SCAN_SITE: &str = "mount_scan";


pub const MOUNT_SCAN_THREAD: &str = "mount-scan";
