mod cmdb_sync;
mod degraded;
mod diff;
mod fetch;
mod fixture_files;
#[path = "../common/fixtures.rs"]
mod fixtures;
mod heartbeat;
mod heartbeat_paths;
mod heartbeat_pause;
mod identity;
#[path = "../common/inventory.rs"]
mod inventory;
#[path = "../common/memory.rs"]
mod memory;
mod parse;
#[cfg(unix)]
#[path = "../common/payloads.rs"]
mod payloads;
mod permissions;
#[path = "../common/perms.rs"]
mod perms;
#[path = "../common/reader.rs"]
mod reader;
mod service;
mod settings;
#[cfg(unix)]
#[path = "../common/site.rs"]
mod site;
#[path = "../common/stand_in.rs"]
mod stand_in;
mod stop_bound;
mod trusted;
#[path = "../common/types.rs"]
mod types;
mod vsphere;
mod vsphere_check;
mod vsphere_fetch;
mod vsphere_log;
mod vsphere_verdict;
mod watch;
