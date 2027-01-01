use network_devices::load::load_devices;
use network_devices::plan::polling_plan;
use network_devices::snmp_client::{poll_entry, PollSettings};
use network_devices::snmp_credentials::read_credentials;
use std::error::Error;
use std::io::{stdout, Write};
use std::path::Path;


const USAGE: &str = "usage: snmp_get <devices dir> <secrets dir> <tenant> <device name>";


fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().collect();
    let (devices_dir, secrets_dir, tenant, name) = match arguments.as_slice() {
        [_, devices_dir, secrets_dir, tenant, name] => Ok((devices_dir, secrets_dir, tenant, name)),
        _ => Err(USAGE),
    }?;
    let loaded = load_devices(Path::new(devices_dir))?;
    let plan = polling_plan(&loaded.devices);
    let entry = plan
        .iter()
        .find(|entry| &entry.tenant == tenant && &entry.name == name)
        .ok_or("no such polled device for this tenant")?;
    let credentials = read_credentials(Path::new(secrets_dir), entry)?;
    let reading = poll_entry(entry, &credentials, &PollSettings::default())?;
    let mut out = stdout();
    writeln!(out, "sysUpTime.0 {}", reading.uptime_ticks)?;
    writeln!(out, "sysName.0 {}", reading.name)?;
    writeln!(out, "sysDescr.0 {}", reading.description)?;
    Ok(())
}
