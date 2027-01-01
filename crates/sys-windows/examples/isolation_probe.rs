//! Lab only. Usage: `isolation_probe isolate <ip:port>...` applies the isolation, `status <ip:port>...` prints the verdict and findings, `status-listing <ip:port>...` the same without reading the machine's port range, `status-capped <deadline-seconds> <reads> <cap>` reads that range `reads` times under a cap of `cap` abandoned workers and prints each answer and the thread count before and after, `release` removes it. Windows only.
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
fn thread_count() -> Result<String, Box<dyn Error>> {
    let script = std::env::temp_dir().join("isolation-probe-threads.ps1");
    std::fs::write(&script, "param([int]$ProcessId)\r\n(Get-Process -Id $ProcessId).Threads.Count\r\n")?;
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .arg(std::process::id().to_string())
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}


#[cfg(windows)]
fn capped_reads(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    use sys_windows::port_range_native::read_port_ranges_capped;
    use sys_windows::range_workers::range_workers;
    let [deadline_text, reads_text, cap_text] = arguments else {
        Err("usage: isolation_probe status-capped <deadline-seconds> <reads> <cap>")?
    };
    let deadline = std::time::Duration::from_secs(deadline_text.parse()?);
    let workers = range_workers(cap_text.parse()?);
    let mut out = stdout();
    writeln!(out, "threads before: {}", thread_count()?)?;
    (0..reads_text.parse::<usize>()?).try_for_each(|read| -> Result<(), Box<dyn Error>> {
        let started = std::time::Instant::now();
        let answer = read_port_ranges_capped(deadline, &workers);
        writeln!(out, "read {read}: {answer:?} after {:?}", started.elapsed())?;
        Ok(())
    })?;
    writeln!(out, "threads after: {}", thread_count()?)?;
    Ok(())
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use sys_windows::isolation_native::{isolate, isolation_listing, isolation_status_of, release};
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
        "status-listing" => {
            let listed = isolation_listing(&endpoints(rest)?, None)?;
            writeln!(out, "{listed:?}")?;
        }
        "status-capped" => capped_reads(rest)?,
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
