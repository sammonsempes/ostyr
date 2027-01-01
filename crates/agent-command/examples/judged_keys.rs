//! Usage: `judged_keys <keys-file>`. Loads the keys file as every start and reload of the Windows agent does and prints the verdict (Windows only).
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use agent_command::keys::keys_loader_judged;
    use agent_command::types::SeenDigest;
    let path = std::env::args().nth(1).ok_or("usage: judged_keys <keys-file>")?;
    match keys_loader_judged(path.into(), SeenDigest::default())() {
        Ok(keys) => writeln!(stdout(), "verdict accepted, {} keys", keys.keys.len())?,
        Err(error) => writeln!(stdout(), "verdict refused: {error}")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "judged_keys runs on Windows only")?;
    Ok(())
}
