use crate::deploy_machine::policy_text;
use crate::types::TestResult;
use agent_linux::deploy_policy::{offered_versions, POLICY_CAP_BYTES};


/// As apt 2.6, 2.8 and 3.2 print it: a phased version, one offered twice, one only dpkg records.
const TABLE: &str = "tree:
  Installed: 1.0
  Candidate: 1.0
  Version table:
     2.0 500 (phased 10%)
        500 file:/srv/repo ./ Packages
 *** 1.0 1001
        500 file:/srv/repo ./ Packages
        100 /var/lib/dpkg/status
     1.0 1001
        500 file:/srv/repo2 ./ Packages
     0.9 -1
        500 file:/srv/repo ./ Packages
     0.8 100
        100 /var/lib/dpkg/status
";


const MIB: usize = 1_048_576;


fn names(versions: &[&str]) -> Option<Vec<String>> {
    Some(versions.iter().map(|version| (*version).to_owned()).collect())
}


#[test]
fn a_version_is_offered_by_any_source_but_the_records_of_dpkg() -> TestResult {
    assert_eq!(offered_versions(TABLE, "tree"), names(&["2.0", "1.0", "1.0", "0.9"]));
    let installed_deb = policy_text("tree", &[("1.0", &["/var/lib/dpkg/status"])]);
    assert_eq!(offered_versions(&installed_deb, "tree"), names(&[]));
    let near = policy_text("tree", &[("1.0", &["/var/lib/dpkg/status2"]), ("2.0", &["file:/var/lib/dpkg/status"])]);
    assert_eq!(offered_versions(&near, "tree"), names(&["1.0", "2.0"]));
    assert_eq!(offered_versions(&policy_text("tree", &[]), "tree"), names(&[]));
    assert_eq!(POLICY_CAP_BYTES, MIB);
    Ok(())
}


#[test]
fn a_table_with_one_line_apt_does_not_print_is_unreadable() -> TestResult {
    let after = |line: &str| format!("{TABLE}{line}\n");
    for text in [
        String::new(),
        "\n".to_owned(),
        "tree:\n".to_owned(),
        "tree:\n  Installed: 1.0\n".to_owned(),
        "tree:\n  Installed: 1.0\n  Candidate: 1.0\n".to_owned(),
        TABLE.trim_end().to_owned(),
        format!("W: a warning\n{TABLE}"),
        TABLE.replace("tree:", "treeline:"),
        TABLE.replace("tree:", "tree"),
        TABLE.replace("  Installed: ", "  Installé : "),
        TABLE.replace("  Candidate: ", "  Kandidat: "),
        TABLE.replace("  Version table:", "  Versions:"),
        TABLE.replace("  Version table:\n", "  Version table:\n        500 file:/srv/orphan ./ Packages\n"),
        after(""),
        after("N: a notice"),
        after("     3.0"),
        after("     3.0 high"),
        after("     3.0 500 kept"),
        after("     3.0 500 (phased 10%"),
        after("     3.0 500 (phased ten%)"),
        after("     3.0 500 (phased 300%)"),
        after(" +++ 3.0 500"),
        after("    3.0 500"),
        after("        500"),
        after("        500 "),
        after("        high file:/srv/repo ./ Packages"),
        after("other:"),
    ] {
        assert_eq!(offered_versions(&text, "tree"), None, "{text}");
    }
    Ok(())
}
