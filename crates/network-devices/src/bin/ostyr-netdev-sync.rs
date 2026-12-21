//! Usage: ostyr-netdev-sync <devices directory> <module.yaml>.


#[tokio::main]
async fn main() -> std::process::ExitCode {
    network_devices::sync::main_exit(std::env::args().skip(1).collect()).await
}
