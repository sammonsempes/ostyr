//! Usage: `judge_secret <secret|trusted> <file-path>`. Opens the file through its judged handle and prints the verdict and the byte count (Windows only).
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use std::path::Path;
    use sys_windows::native::{read_judged_secret, read_judged_trusted};
    const MAX_BYTES: u64 = 1_048_576;
    const ARGUMENT_PATH: usize = 2;
    let kind = std::env::args().nth(1).ok_or("usage: judge_secret <secret|trusted> <file-path>")?;
    let path = std::env::args()
        .nth(ARGUMENT_PATH)
        .ok_or("usage: judge_secret <secret|trusted> <file-path>")?;
    let read = if kind == "secret" { read_judged_secret } else { read_judged_trusted };
    match read(Path::new(&path), MAX_BYTES) {
        Ok(bytes) => writeln!(stdout(), "verdict accepted, {} bytes", bytes.len())?,
        Err(error) => writeln!(stdout(), "verdict refused: {error}")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "judge_secret runs on Windows only")?;
    Ok(())
}
