use std::error::Error;


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use agent_windows::desktop_session::session_user;
    use agent_windows::desktop_switch::{read_switch_judged, switch_word};
    use std::io::Write;
    use std::path::Path;
    let mut arguments = std::env::args().skip(1);
    let mode = arguments.next().ok_or("usage: desktop_switch_probe switch <state-dir> | session")?;
    let mut stdout = std::io::stdout();
    if mode == "switch" {
        let directory = arguments.next().ok_or("usage: desktop_switch_probe switch <state-dir>")?;
        let verdict = read_switch_judged(Path::new(&directory));
        writeln!(stdout, "switch: {verdict:?} word={:?}", switch_word(verdict))?;
    } else {
        writeln!(stdout, "session: {:?}", session_user(sys_windows::active_session::active_user_session))?;
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    Err("desktop_switch_probe runs on Windows only".into())
}
