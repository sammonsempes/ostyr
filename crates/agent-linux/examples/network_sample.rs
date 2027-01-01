//! Usage: `network_sample`. Prints the four `system.network.*` keys of one host metrics line read from the real `/sys` and `/proc`, and the survey counts. Unix only.
#[cfg(unix)]
use agent_linux::capabilities::{read_bounded, SYSTEM_ROOT};
#[cfg(unix)]
use agent_linux::hostmetrics::{list_names, path_exists, read_interfaces};
#[cfg(unix)]
use agent_linux::metrics::metrics_line;
#[cfg(unix)]
use agent_linux::model::{HostIdentity, HostSample};
#[cfg(unix)]
use std::error::Error;
#[cfg(unix)]
use std::io::{stdout, Write};
#[cfg(unix)]
use std::path::Path;


#[cfg(unix)]
fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let network = read_interfaces(Path::new(SYSTEM_ROOT), read_bounded, path_exists, list_names);
    let sample = HostSample {
        network: network.clone(),
        ..HostSample::default()
    };
    writeln!(stdout(), "survey={network:?}")?;
    writeln!(stdout(), "line={}", metrics_line(&sample, &HostIdentity::default(), None))?;
    Ok(())
}


#[cfg(not(unix))]
fn main() {}
