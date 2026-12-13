use cert_inventory::types::InterruptWait;
use std::fs;
use std::future::{ready, Future};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;


const OWNER_ONLY: u32 = 0o600;


pub const OS_MARKER: &str = "OS-TEXT-MARKER";


pub fn at_once() -> io::Result<InterruptWait> {
    Ok(Box::pin(ready(Ok(()))))
}


pub fn instant(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(ready(()))
}


pub fn refuse(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    Err(io::Error::new(io::ErrorKind::WouldBlock, OS_MARKER))
}


pub fn write_site(base: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::write(base.join("pg.pass"), "p")?;
    fs::set_permissions(base.join("pg.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(base.join("ca.pem"), "x")?;
    fs::write(
        base.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            base.join("pg.pass").display(),
            base.join("ca.pem").display()
        ),
    )?;
    fs::create_dir_all(base.join("certs"))?;
    let settings_file = base.join("certs.yaml");
    fs::write(
        &settings_file,
        format!(
            "tenant: acme\npg_settings: {}\naudit_file: {}\nroots: [{}]\nhost: scanner-1.lab\ninterval_seconds: 3600\nmax_depth: 4\ndeadline_seconds: 5\nmax_certs: 1000\n",
            base.join("pg.yaml").display(),
            base.join("audit.log").display(),
            base.join("certs").display()
        ),
    )?;
    Ok(settings_file)
}
