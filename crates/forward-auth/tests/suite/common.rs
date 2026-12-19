use forward_auth::rights::parse_rights_text;
use forward_auth::types::Rights;
use std::error::Error;
use std::io;


pub fn service(name: &str, hosts: &[&str], paths: &[&str], groups: &[&str]) -> String {
    let list = |key: &str, items: &[&str]| -> String {
        if items.is_empty() {
            String::new()
        } else {
            format!("    {key}:\n{}", items.iter().map(|item| format!("      - {item}\n")).collect::<String>())
        }
    };
    format!(
        "  - name: {name}\n{}{}{}",
        list("hosts", hosts),
        list("paths", paths),
        list("groups", groups)
    )
}


pub fn file(services: &[String]) -> String {
    format!("services:\n{}", services.concat())
}


pub fn base() -> String {
    file(&[
        service("wiki", &["wiki.example.org"], &[], &["staff"]),
        service("wiki-admin", &["wiki.example.org"], &["/admin"], &["admins"]),
        service("api", &["Api.Example.Org", "api2.example.org"], &["/api", "/v1/"], &["dev", "ops"]),
    ])
}


pub fn rights(text: &str) -> Result<Rights, Box<dyn Error>> {
    Ok(parse_rights_text(text)?)
}


pub fn refusal(text: &str) -> Result<String, io::Error> {
    parse_rights_text(text)
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| io::Error::other("the file was accepted"))
}


pub fn names(groups: &[&str]) -> Vec<String> {
    groups.iter().map(|group| (*group).to_owned()).collect()
}
