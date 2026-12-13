//! Usage: ostyr-egress-relay start <listen address> <proxy socket>, run inside a connector's own network namespace.


#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    connector_manifest::relay::relay_exit(&arguments, &mut std::io::stderr())
}


#[cfg(not(target_os = "linux"))]
fn main() {}
