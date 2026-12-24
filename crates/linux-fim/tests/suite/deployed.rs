use crate::support::DEFAULT_TABLE;
use crate::types::TestResult;
use linux_fim::limits::default_limits;
use linux_fim::model::{Role, TracingPolicy};
use linux_fim::policy::build_policies;
use linux_fim::roles::load_roles;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;


const DEPLOYED_POLICIES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/agent-linux/file-integrity/policies");


const DEPLOYED_ROLE: &str = "homelab";


const ROOT_DIRECTORIES: [&str; 8] = [
    "/etc",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/ssh/sshd_config.d",
    "/etc/systemd/system",
    "/etc/cron.d",
    "/root/.ssh",
    "/usr/bin",
];


fn roles() -> Result<Vec<Role>, Box<dyn Error>> {
    Ok(load_roles(&fs::read_to_string(DEFAULT_TABLE)?, &default_limits())?.roles)
}


fn deployed_role() -> Result<Role, Box<dyn Error>> {
    roles()?
        .into_iter()
        .find(|role| role.name == DEPLOYED_ROLE)
        .ok_or_else(|| "no deployed role".into())
}


fn directory_of_watched(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(directory, _)| directory)
}


#[test]
fn the_deployed_policies_are_the_rendered_ones() -> TestResult {
    let rendered = build_policies(&deployed_role()?, &default_limits())?
        .iter()
        .map(|policy| {
            Ok((
                format!("{}.yaml", policy.metadata.name),
                serde_saphyr::to_string::<TracingPolicy>(policy)?,
            ))
        })
        .collect::<Result<BTreeMap<String, String>, Box<dyn Error>>>()?;
    let deployed = fs::read_dir(DEPLOYED_POLICIES)?
        .map(|entry| {
            let path = entry?.path();
            let name = path.file_name().and_then(|name| name.to_str()).ok_or("a name that is not text")?;
            Ok((name.to_string(), fs::read_to_string(&path)?))
        })
        .collect::<Result<BTreeMap<String, String>, Box<dyn Error>>>()?;
    assert_eq!(
        deployed.keys().collect::<Vec<&String>>(),
        rendered.keys().collect::<Vec<&String>>(),
        "render again with `ostyr-fim render`"
    );
    rendered.iter().for_each(|(name, text)| {
        assert_eq!(deployed.get(name), Some(text), "{name}: render again with `ostyr-fim render`");
    });
    Ok(())
}


#[test]
fn the_deployed_role_has_no_honeytoken() -> TestResult {
    assert!(
        deployed_role()?.honeytokens.is_empty(),
        "file-integrity.sh installs an empty planted list: a honeytoken must be planted on the host before the policies are loaded"
    );
    Ok(())
}


#[test]
fn every_watched_directory_belongs_to_root() -> TestResult {
    roles()?.iter().flat_map(|role| role.watched.iter().map(move |watched| (role, watched))).for_each(|(role, watched)| {
        let directory = directory_of_watched(&watched.path);
        assert!(
            ROOT_DIRECTORIES.contains(&directory),
            "{}: {directory} is not a known directory of root: the policies report only what root (fsuid 0) changes there, a change by another owner would not be seen",
            role.name
        );
    });
    Ok(())
}
