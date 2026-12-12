//! Usage: `seal_demo <key-file> <line>`. Loads or creates the key file, prints whether it was created, the sealed line and its opened form.
use agent_channel::seal::{load_or_create_key, open_line, seal_line, system_random};
use std::error::Error;
use std::io::{stdout, Write};
use std::path::Path;


fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let path = arguments.next().ok_or("usage: seal_demo <key-file> <line>")?;
    let line = arguments.next().ok_or("usage: seal_demo <key-file> <line>")?;
    match load_or_create_key(Path::new(&path), system_random) {
        Ok(loaded) => {
            let sealed = seal_line(&loaded.key, system_random, &line)?;
            let opened = open_line(&loaded.key, &sealed)?;
            writeln!(stdout(), "created={}", loaded.created)?;
            writeln!(stdout(), "sealed={sealed}")?;
            writeln!(stdout(), "opened={opened:?}")?;
        }
        Err(error) => writeln!(stdout(), "key refused: {error}")?,
    }
    Ok(())
}
