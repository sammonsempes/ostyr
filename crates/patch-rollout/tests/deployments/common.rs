use patch_rollout::deploy_file::parse_deployments;
use patch_rollout::types::{Deployment, DeploymentFile};
use std::io;


pub const EXAMPLE: &str = "tenant: acme
deployments:
  - name: nginx-security
    manager: apt
    package: nginx
    version: 1.26.3-3+deb13u1
    service: nginx.service
    settle_seconds: 30
    stop_after_failures: 1
    waves:
      - devices:
          - pilot-1
          - pilot-2
        soak_seconds: 3600
      - devices:
          - srv-1
          - srv-2
          - srv-3
  - name: 7zip
    manager: winget
    package: 7zip.7zip
    version: \"24.09\"
    waves:
      - devices:
          - PC01
";


/// `EXAMPLE` with one text replaced; the text must be there.
pub fn with(from: &str, to: &str) -> Result<String, io::Error> {
    if EXAMPLE.contains(from) {
        Ok(EXAMPLE.replacen(from, to, 1))
    } else {
        Err(io::Error::other("the example does not hold the replaced text"))
    }
}


pub fn refusal(text: &str) -> Result<String, io::Error> {
    parse_deployments(text.as_bytes())
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| io::Error::other("the file was accepted"))
}


pub fn entry(file: &DeploymentFile, index: usize) -> Result<&Deployment, io::Error> {
    file.deployments.get(index).ok_or_else(|| io::Error::other("no such deployment"))
}


pub fn device_lines(prefix: &str, count: usize) -> String {
    (0..count).map(|index| format!("          - {prefix}{index}\n")).collect()
}


pub fn wave_of(prefix: &str, count: usize) -> String {
    format!("      - devices:\n{}", device_lines(prefix, count))
}


pub fn deployment_of(name: &str, waves: &[String]) -> String {
    format!(
        "  - name: {name}\n    manager: apt\n    package: nginx\n    version: 1.2.3\n    waves:\n{}",
        waves.concat()
    )
}


pub fn file_of(deployments: &[String]) -> String {
    format!("tenant: acme\ndeployments:\n{}", deployments.concat())
}
