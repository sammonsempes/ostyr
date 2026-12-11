use std::error::Error;
use std::io::Write;


const PROTO_DIR: &str = "proto";


const PROTO_FILE: &str = "proto/agent_channel.proto";


const DESKTOP_GRANT_PATH: &str = "ostyr.agent.v1.DesktopGrant";


fn main() -> Result<(), Box<dyn Error>> {
    let descriptors = protox::compile([PROTO_FILE], [PROTO_DIR])?;
    prost_build::Config::new().skip_debug([DESKTOP_GRANT_PATH]).compile_fds(descriptors)?;
    writeln!(std::io::stdout(), "cargo:rerun-if-changed={PROTO_FILE}")?;
    Ok(())
}
