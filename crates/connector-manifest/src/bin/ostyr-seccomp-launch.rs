//! Usage: ostyr-seccomp-launch -- <program> <arguments...>, installs the namespace and mount filters and replaces itself with the program.


#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    connector_manifest::launcher::launcher_exit(&arguments, &mut std::io::stderr())
}


#[cfg(not(target_os = "linux"))]
fn main() {}
