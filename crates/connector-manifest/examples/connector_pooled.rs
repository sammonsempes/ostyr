#[cfg(target_os = "linux")]
mod linux {
    use connector_manifest::cli::epoch_seconds;
    use connector_manifest::egress_run::check_netns_support;
    use connector_manifest::keys::load_trusted_keys;
    use connector_manifest::pool::{open_pool, system_pool_config};
    use connector_manifest::pooled::{run_pooled, system_pooled_host, PooledSpec};
    use connector_manifest::secrets::RunSecret;
    use connector_manifest::verify::verify_package;
    use script_library::model::Limits;
    use secrecy::SecretString;
    use serde_json::value::RawValue;
    use std::io::{stderr, stdin, stdout, BufRead, Write};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};


    const STDERR_BROKEN: u8 = 2;


    const USAGE: &str = "connector_pooled <package> <keys.yaml> <code-root> <cgroup-root> <work-root> <lease-dir> <action> <params-json> <deadline-seconds> (secrets as name=value lines on stdin)";


    fn secrets_from_stdin() -> Result<Vec<RunSecret>, Box<dyn std::error::Error>> {
        stdin()
            .lock()
            .lines()
            .map(|line| {
                let text = line?;
                text.split_once('=')
                    .map(|(name, value)| RunSecret {
                        name: name.to_owned(),
                        value: SecretString::from(value),
                    })
                    .ok_or_else(|| "a secret line is not name=value".into())
            })
            .collect()
    }


    fn runner(words: &[String]) -> Result<String, Box<dyn std::error::Error>> {
        match words {
            [package, keys, code_root, cgroup_root, work_root, lease_dir, action, params, deadline] => {
                let paths = (package, keys, code_root, cgroup_root);
                run_with(paths, (work_root, lease_dir), (action, params, deadline))
            }
            _ => Err(USAGE.into()),
        }
    }


    fn run_with(
        (package, keys, code_root, cgroup_root): (&String, &String, &String, &String),
        (work_root, lease_dir): (&String, &String),
        (action, params, deadline): (&String, &String, &String),
    ) -> Result<String, Box<dyn std::error::Error>> {
        let now = epoch_seconds(SystemTime::now().duration_since(UNIX_EPOCH))?;
        let verified = verify_package(Path::new(package), &load_trusted_keys(Path::new(keys))?, now)?;
        let value = RawValue::from_string(params.to_owned())?;
        let secrets = secrets_from_stdin()?;
        let runner_uid = rustix::process::geteuid().as_raw();
        let mut config = system_pool_config();
        config.work_root = PathBuf::from(work_root);
        config.lease_dir = PathBuf::from(lease_dir);
        let pool = open_pool(config, runner_uid, rustix::process::getegid().as_raw())?;
        let spec = PooledSpec {
            verified: &verified,
            package: Path::new(package),
            code_root: Path::new(code_root),
            cgroup_root: Path::new(cgroup_root),
            limits: Limits::default(),
            deadline: Duration::from_secs(deadline.parse()?),
            action,
            params: &value,
            secrets: &secrets,
        };
        let host = system_pooled_host(runner_uid)?;
        if let Some(netns) = &host.run.netns {
            check_netns_support(host.run.launch, netns, &host.run.programs.setpriv, &host.run.kill, &pool)?;
        }
        Ok(format!("{:?}", run_pooled(&spec, &host, &pool)?))
    }


    pub fn run_example() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match runner(&args) {
            Ok(line) => match writeln!(stdout(), "{line}") {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(STDERR_BROKEN),
            },
            Err(error) => match writeln!(stderr(), "{error}") {
                Ok(()) => ExitCode::FAILURE,
                Err(_) => ExitCode::from(STDERR_BROKEN),
            },
        }
    }
}


#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::run_example()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
