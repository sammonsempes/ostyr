use agent_windows::desktop_unit::{capability_text, SERVICE_READ_FN};
use std::error::Error;
use std::io::Write;


fn main() -> Result<(), Box<dyn Error>> {
    writeln!(std::io::stdout(), "{}", capability_text(SERVICE_READ_FN))?;
    Ok(())
}
