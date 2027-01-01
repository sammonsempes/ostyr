//! Usage: `shell_mounted <dir>`: opens the recordings directory once and says whether it is a mount; then an empty line on stdin asks again, `many` asks 1 000 times and counts the open handles, and a session id makes its file.
use remote_shell::recording_files::{create_recording, open_recording_dir, recordings_mounted};
use remote_shell::recording_files_model::RecordingDir;
use std::io::{stdin, stdout, BufRead, Write};
use std::path::Path;


const USAGE: &str = "usage: shell_mounted <dir>";


const MANY: u32 = 1_000;


const MAX_LINES: usize = 100;


fn answer(dir: &RecordingDir) -> String {
    match recordings_mounted(dir) {
        Ok(mounted) => format!("mounted={mounted}"),
        Err(error) => format!("mounted=unknown ({error})"),
    }
}


fn open_handles() -> std::io::Result<usize> {
    Ok(std::fs::read_dir("/proc/self/fd")?.count())
}


fn ask_many(dir: &RecordingDir) -> std::io::Result<String> {
    let before = open_handles()?;
    let mounted = (0..MANY).filter(|_turn| recordings_mounted(dir) == Ok(true)).count();
    let after = open_handles()?;
    Ok(format!("{mounted} of {MANY} answers say mounted, open handles {before} then {after}"))
}


fn main() -> std::io::Result<()> {
    let path = std::env::args().nth(1).ok_or_else(|| std::io::Error::other(USAGE))?;
    match open_recording_dir(Path::new(&path)) {
        Err(error) => writeln!(stdout(), "mounted=refused ({error})"),
        Ok(dir) => {
            writeln!(stdout(), "{}", answer(&dir))?;
            stdin().lock().lines().take(MAX_LINES).try_for_each(|line| {
                let said = match line?.as_str() {
                    "" => answer(&dir),
                    "many" => ask_many(&dir)?,
                    id => format!("create: {:?}", create_recording(&dir, id).map(|_file| ())),
                };
                writeln!(stdout(), "{said}")
            })
        }
    }
}
