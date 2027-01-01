use crate::types;
use core_config::error::ConfigError;
use std::path::Path;
use time::macros::date;
use time::Date;
use types::TestResult;
use vuln_match::eol::{eol_findings, load_eol_table, parse_eol_table};
use vuln_match::error::EolError;
use vuln_match::limits::MAX_EOL_ENTRIES;
use vuln_match::model::Package;


const TABLE: &str = "checked: 2024-01-01
entries:
  - product: python
    cycle: \"3.8\"
    end_date: 2024-10-07
    source: https://devguide.python.org/versions/
  - product: nginx
    cycle: \"1.2\"
    end_date: 2030-01-01
    source: https://nginx.org/
";


const DAY_BEFORE: Date = date!(2024 - 10 - 06);


const END_DAY: Date = date!(2024 - 10 - 07);


const DAY_AFTER: Date = date!(2024 - 10 - 08);


const LATER: Date = date!(2025 - 01 - 01);


const TWO_ENTRIES: usize = 2;


const HEAD: &str = "checked: 2026-12-24\nentries:\n";


const CHECKED: time::Date = date!(2026 - 12 - 24);


const MARKER: &str = "zqmarkerqz";


const FILE_BYTES: usize = 65_536;


const NAME_BYTES: usize = 32;


const SOURCE_BYTES: usize = 200;


const SHIPPED_ENTRIES: usize = 256;


fn package(name: &str, version: &str) -> Package {
    Package {
        ecosystem: "Debian".into(),
        name: name.into(),
        version: version.into(),
    }
}


#[test]
fn date_boundary() -> TestResult {
    let table = parse_eol_table(TABLE, "eol.yaml")?;
    let packages = [package("python", "3.8.10")];
    assert!(eol_findings(&packages, &table, DAY_BEFORE).is_empty());
    let on_date = eol_findings(&packages, &table, END_DAY);
    assert_eq!(on_date.len(), 1);
    assert_eq!(on_date.first().map(|finding| finding.cycle.as_str()), Some("3.8"));
    assert_eq!(eol_findings(&packages, &table, DAY_AFTER).len(), 1);
    Ok(())
}


#[test]
fn cycle_and_product_must_match() -> TestResult {
    let table = parse_eol_table(TABLE, "eol.yaml")?;
    let packages = [
        package("python", "3.8"),
        package("python", "3.80.1"),
        package("python", "3.9.1"),
        package("ruby", "3.8.1"),
        package("nginx", "1.2.3"),
        package("python", "3.8"),
    ];
    assert_eq!(eol_findings(&packages, &table, LATER).len(), 1);
    Ok(())
}


fn row(product: &str, cycle: &str, end_date: &str, source: &str) -> String {
    format!("  - product: {product}\n    cycle: {cycle}\n    end_date: {end_date}\n    source: {source}\n")
}


fn good_row(cycle: usize) -> String {
    row("debian", &format!("\"{cycle}\""), "2030-06-30", "https://d.org/")
}


/// The whole text of a refusal: `Display`, `Debug` and every cause; the marker of the file must be in none.
fn refusal(text: &str) -> Result<String, Box<dyn std::error::Error>> {
    let error = parse_eol_table(text, "eol.yaml").err().ok_or_else(|| format!("accepted: {text}"))?;
    let causes: Vec<String> = std::iter::successors(std::error::Error::source(&error), |cause| cause.source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect();
    let whole = format!("{error} {error:?} {}", causes.join(" "));
    assert!(!whole.contains(MARKER), "{whole}");
    Ok(error.to_string())
}


#[test]
fn a_file_is_read_once_and_up_to_its_bound() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("eol.yaml");
    let padded = format!("{TABLE}{}", "\n".repeat(FILE_BYTES - TABLE.len()));
    std::fs::write(&path, &padded)?;
    assert_eq!(load_eol_table(&path)?.entries.len(), TWO_ENTRIES);
    std::fs::write(&path, format!("{padded}\n"))?;
    assert!(matches!(load_eol_table(&path), Err(EolError::Config(ConfigError::TooLarge { .. }))));
    assert!(matches!(load_eol_table(&directory.path().join("missing.yaml")), Err(EolError::Config(_))));
    assert!(matches!(load_eol_table(directory.path()), Err(EolError::Config(_))));
    Ok(())
}


#[test]
fn each_field_out_of_its_bounds_is_refused_by_number_and_name() -> TestResult {
    let first = good_row(1);
    let good_source = "https://d.org/";
    let long_name = "a".repeat(NAME_BYTES + 1);
    let long_source = format!("{good_source}{}", "a".repeat(SOURCE_BYTES + 1 - good_source.len()));
    let cases = [
        (row("Debian", "\"12\"", "2030-06-30", good_source), "product"),
        (row("\"\"", "\"12\"", "2030-06-30", good_source), "product"),
        (row(&long_name, "\"12\"", "2030-06-30", good_source), "product"),
        (row(&format!("{MARKER}_"), "\"12\"", "2030-06-30", good_source), "product"),
        (row("11", "\"12\"", "2030-06-30", good_source), "product"),
        (row("debian", "\"1 2\"", "2030-06-30", good_source), "cycle"),
        (row("debian", "24.10", "2030-06-30", good_source), "cycle"),
        (row("debian", "12", "2030-06-30", good_source), "cycle"),
        (row("debian", "true", "2030-06-30", good_source), "cycle"),
        (row("debian", "", "2030-06-30", good_source), "cycle"),
        (row("debian", "\"12\"", "1999-12-31", good_source), "end_date"),
        (row("debian", "\"12\"", "2101-01-01", good_source), "end_date"),
        (row("debian", "\"12\"", "2030-13-01", good_source), "end_date"),
        (row("debian", "\"12\"", MARKER, good_source), "end_date"),
        (row("debian", "\"12\"", "2030-06-30", "http://d.org/"), "source"),
        (row("debian", "\"12\"", "2030-06-30", "https://"), "source"),
        (row("debian", "\"12\"", "2030-06-30", &format!("https://d.org/{MARKER} x")), "source"),
        (row("debian", "\"12\"", "2030-06-30", &long_source), "source"),
    ];
    cases.iter().try_for_each(|(second, field)| -> TestResult {
        let text = refusal(&format!("{HEAD}{first}{second}"))?;
        assert!(text.contains(&format!("entries[1].{field}")), "{field}: {text}");
        Ok(())
    })
}


#[test]
fn the_values_at_their_bounds_are_kept() -> TestResult {
    let longest = "a".repeat(NAME_BYTES);
    let source = format!("https://{}", "a".repeat(SOURCE_BYTES - "https://".len()));
    let rows = [
        row(&longest, &format!("\"{longest}\""), "2100-12-31", &source),
        row("debian", "\"24.10\"", "2000-01-01", &source),
    ];
    let table = parse_eol_table(&format!("{HEAD}{}", rows.concat()), "x")?;
    assert_eq!(
        table.entries.iter().map(|entry| entry.cycle.as_str()).collect::<Vec<_>>(),
        [longest.as_str(), "24.10"]
    );
    assert_eq!(table.checked, CHECKED);
    Ok(())
}


#[test]
fn a_table_is_refused_whole_for_its_form() -> TestResult {
    let same = refusal(&format!("{HEAD}{}{}{}", good_row(1), good_row(TWO_ENTRIES), good_row(1)))?;
    assert!(same.contains("entries[2].cycle repeats the product and cycle of entries[0]"), "{same}");
    let one = good_row(1);
    let cases = [
        (format!("checked: 1999-12-31\nentries:\n{one}"), "checked is outside"),
        (format!("checked: 2101-01-01\nentries:\n{one}"), "checked is outside"),
        (format!("entries:\n{one}"), "checked"),
        ("checked: 2026-12-24\n".to_owned(), "entries"),
        (format!("{HEAD}{one}{MARKER}: 1\n"), "unknown field"),
        (format!("{HEAD}{one}    {MARKER}: 1\n"), "unknown field"),
        (format!("{HEAD}{}", one.replace("    source: https://d.org/\n", "")), "source"),
        (format!("{HEAD}{}", one.replace("debian", "!!str debian")), "entries[0]: tags"),
        (format!("{HEAD}{}", one.replace("debian", "&a debian")), "entries[0]: anchors"),
        (format!("{HEAD}{}", one.replace("debian", "d\u{e9}bian")), "only printable ASCII"),
        (format!("{HEAD}  - {{product: debian}}\n"), "entries[0]: flow"),
        (format!("{HEAD}{}", "[".repeat(FILE_BYTES / TWO_ENTRIES)), "not a valid table"),
    ];
    cases.iter().try_for_each(|(text, reason)| -> TestResult {
        let found = refusal(text)?;
        assert!(found.contains(reason), "{reason}: {found}");
        Ok(())
    })
}


#[test]
fn the_entries_are_counted_before_any_is_read() -> TestResult {
    assert_eq!(MAX_EOL_ENTRIES, SHIPPED_ENTRIES);
    let rows: String = (0..MAX_EOL_ENTRIES).map(good_row).collect();
    assert_eq!(parse_eol_table(&format!("{HEAD}{rows}"), "x")?.entries.len(), MAX_EOL_ENTRIES);
    let over = parse_eol_table(&format!("{HEAD}{rows}  - not an entry\n"), "x");
    assert!(matches!(over, Err(EolError::TooMany { count, max }) if count == MAX_EOL_ENTRIES + 1 && max == MAX_EOL_ENTRIES));
    assert!(over.err().is_some_and(|error| error.to_string().contains("exceed")));
    Ok(())
}


/// The table that compose ships is read by the reader of the service.
#[test]
fn the_shipped_table_is_accepted_and_a_mistake_in_it_is_not() -> TestResult {
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/compose/config/os-end-of-life.yaml");
    let table = load_eol_table(&shipped)?;
    let rows: Vec<String> = table.entries.iter().map(|entry| format!("{} {}", entry.product, entry.cycle)).collect();
    assert_eq!(
        rows,
        ["debian 11", "debian 12", "debian 13", "ubuntu 22.04", "ubuntu 24.04", "ubuntu 26.04"]
    );
    assert!(table
        .entries
        .iter()
        .all(|entry| entry.source.starts_with("https://www.debian.org/") || entry.source.starts_with("https://ubuntu.com/")));
    let text = std::fs::read_to_string(&shipped)?;
    [("2026-08-31", "2026-13-31"), ("\"22.04\"", "22.04")]
        .iter()
        .try_for_each(|(good, bad)| -> TestResult {
            assert!(text.contains(good));
            assert!(parse_eol_table(&text.replace(good, bad), "x").is_err(), "{bad} is accepted");
            Ok(())
        })
}
