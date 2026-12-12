use core_pg::scope::tenant_scope;
use hardware_health::limits::default_redfish_limits;
use hardware_health::redfish_fetch::poll_device;
use site_collector::redfish_events::{load_devices, redfish_cycle};
use std::error::Error;
use std::fs;
use std::io::{stdout, Write};
use std::path::Path;
use time::OffsetDateTime;


const USAGE: &str = "usage: redfish_events <devices.yaml> <tenant> <spool file>";


fn main() -> Result<(), Box<dyn Error>> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let (file, tenant, spool) = match arguments.as_slice() {
        [file, tenant, spool] => Ok((file, tenant, spool)),
        _ => Err(USAGE),
    }?;
    let devices = load_devices(&fs::read_to_string(file)?)?;
    let cycle = redfish_cycle(
        &devices,
        0,
        &tenant_scope(tenant)?,
        &default_redfish_limits(),
        Path::new(spool),
        OffsetDateTime::now_utc(),
        poll_device,
    )?;
    writeln!(stdout(), "{cycle:?}")?;
    Ok(())
}
