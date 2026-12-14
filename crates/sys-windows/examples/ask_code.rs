//! Usage: `ask_code <title> <text> <code>`. Shows the code-entry dialog and prints the answer (Windows only; live proof tool).
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use sys_windows::code_dialog_native::ask_code;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [title, text, code] => writeln!(stdout(), "answer {:?}", ask_code(title, text, code))?,
        _ => writeln!(stdout(), "usage: ask_code <title> <text> <code>")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "ask_code runs on Windows only")?;
    Ok(())
}
