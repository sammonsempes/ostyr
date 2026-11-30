#[path = "common/types.rs"]
mod types;


use std::error::Error;
use types::TestResult;
use virt_inventory::error::{FetchError, VsphereReadOnlyError};
use virt_inventory::vsphere_entities::{absorb_page, Entities};
use virt_inventory::vsphere_roles::parse_roles;


const GROWTH_SLACK_KIB: u64 = 2_048;


const KIB: u64 = 1_024;


const INPUT_BYTES: usize = 4_194_304;


fn peak_kib() -> Result<u64, Box<dyn Error>> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:")).ok_or("no VmHWM")?;
    Ok(line.split_whitespace().nth(1).ok_or("no value")?.parse()?)
}


fn repeated(head: &str, unit: &str, tail: &str) -> String {
    let count = (INPUT_BYTES - head.len() - tail.len()) / unit.len();
    format!("{head}{}{tail}", unit.repeat(count))
}


fn growth_of(label: &str, input: &str, run: fn(&[u8]) -> bool) -> Result<(String, u64), Box<dyn Error>> {
    let before = peak_kib()?;
    assert!(run(input.as_bytes()), "{label} was not handled as expected");
    Ok((label.to_owned(), peak_kib()?.saturating_sub(before)))
}


fn page_refused(input: &[u8]) -> bool {
    matches!(
        absorb_page(&mut Entities::default(), input),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyEntities { .. }))
    )
}


fn role_values_refused(input: &[u8]) -> bool {
    matches!(
        absorb_page(&mut Entities::default(), input),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyEntityRoles { .. }))
    )
}


fn privileges_refused(input: &[u8]) -> bool {
    matches!(
        parse_roles(input),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyRolePrivileges { .. }))
    )
}


fn roles_refused(input: &[u8]) -> bool {
    matches!(
        parse_roles(input),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyRoles { .. }))
    )
}


#[test]
fn hostile_counts_are_refused_without_building_what_they_count() -> TestResult {
    let page = repeated("{\"objects\":[", "{},", "{}]}");
    let values = repeated(
        "{\"objects\":[{\"obj\":{\"type\":\"VirtualMachine\",\"value\":\"vm-1\"},\"propSet\":[{\"name\":\"effectiveRole\",\"val\":{\"_typeName\":\"ArrayOfInt\",\"_value\":[",
        "1,",
        "1]}}]}]}",
    );
    let privileges = repeated("[{\"roleId\":1,\"privilege\":[", "\"a\",", "\"a\"]}]");
    let roles = repeated("[", "{\"roleId\":1},", "{\"roleId\":1}]");
    let growths = [
        growth_of("entity page", &page, page_refused)?,
        growth_of("entity role values", &values, role_values_refused)?,
        growth_of("role privileges", &privileges, privileges_refused)?,
        growth_of("role list", &roles, roles_refused)?,
    ];
    let allowed = u64::try_from(INPUT_BYTES)? / KIB + GROWTH_SLACK_KIB;
    growths
        .iter()
        .for_each(|(label, growth)| assert!(*growth <= allowed, "{label} grew by {growth} KiB, allowed {allowed}"));
    Ok(())
}
