//! Usage: ostyr-ad-export <settings.yaml>. With the child argument it is the isolated child of its own search.

#[cfg(target_os = "linux")]
mod linux {
    use ad_export::serve::{main_code, start_logging, Environment};
    use core_config::sops_run::production_run;
    use rustix::process::geteuid;
    use std::io::{stdin, stdout};
    use std::process::ExitCode;

    pub fn effective_user() -> u32 {
        geteuid().as_raw()
    }

    pub fn launch() -> ExitCode {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let environment = Environment {
            current: std::env::current_exe(),
            euid: effective_user,
            sops: production_run(),
        };
        ExitCode::from(main_code(&arguments, (&mut stdin().lock(), &mut stdout()), environment, start_logging))
    }
}


#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::launch()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
