//! Lab only. Usage: `isolation_probe isolate <ip:port>...` applies the isolation, `status <ip:port>...` prints the verdict and findings, `release` removes it. Windows only.
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
fn endpoints(arguments: &[String]) -> Result<sys_windows::isolation_types::IsolationPlan, Box<dyn Error>> {
    let parsed = arguments
        .iter()
        .map(|argument| argument.parse::<std::net::SocketAddr>())
        .collect::<Result<Vec<_>, _>>()?;
    Ok(sys_windows::isolation_types::IsolationPlan { endpoints: parsed })
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use sys_windows::isolation_native::{isolate, isolation_status_of, release};
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = arguments
        .split_first()
        .ok_or("usage: isolation_probe isolate|status <ip:port>... | release")?;
    let mut out = stdout();
    match command.as_str() {
        "isolate" => {
            isolate(&endpoints(rest)?)?;
            writeln!(out, "isolated")?;
        }
        "status" => {
            let status = isolation_status_of(&endpoints(rest)?)?;
            writeln!(out, "{status:?}")?;
        }
        "release" => {
            let outcome = release()?;
            writeln!(out, "{outcome:?}")?;
        }
        other => Err(format!("unknown command {other}"))?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "isolation_probe runs on Windows only")?;
    Ok(())
}
