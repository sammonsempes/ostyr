use siem_schema::ttl_args::run;
use std::ffi::OsString;


fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    run(&args, &mut std::io::stdout())?;
    Ok(())
}
