use crate::common::{TestResult, FINGERPRINT};
use software_catalog::api_model::PlanView;
use software_catalog::limits::Limits;
use software_catalog::model::{Available, Manager};
use software_catalog::read::{all_available, checked_asset, kind_text, manager_text, read_inventory, read_plan, SoftwareFiles};
use software_catalog::read_error::ReadError;
use std::fs;
use std::path::Path;
use tempfile::{tempdir, TempDir};


const ASSET: &str = "web01";


const SMALL_BYTES: usize = 16;


const ACTION_COUNT: usize = 3;


const MALFORMED_APT_ROWS: usize = 2;


const MALFORMED_NAMES: usize = 1;


const ROW_COUNT: usize = 3;


const LONG_ASSET: usize = 600;


const MID_BYTES: usize = 100;


struct Fixture {
    _root: TempDir,
    files: SoftwareFiles,
}


fn catalogue_text() -> String {
    format!(
        "entries:\n  - name: jq\n    source:\n      apt: jq\n    version:\n      pinned: 1.7.1-3build1\n    publisher: {FINGERPRINT}\n    uninstall: true\n  \
         - name: tree\n    source:\n      apt: tree\n    version:\n      pinned: 2.1.1-2\n    publisher: {FINGERPRINT}\n  \
         - name: curl-rpm\n    source:\n      dnf: curl\n    version:\n      pinned: 0:7.76.1-26.el9\n    publisher: {FINGERPRINT}\n"
    )
}


const ASSIGNMENT: &str = "install:\n  - jq\n  - tree\n  - curl-rpm\n";


const DPKG: &str = "jq\t1.6-2\tii\nvim\t9.0\tii\nold\t1.0\trc\n";


const RPM: &str = "curl\t0:7.76.1-20.el9\tx86_64\n";


fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let inventory_dir = root.path().join("inventory");
    fs::create_dir(&inventory_dir)?;
    fs::write(root.path().join("catalogue.yaml"), catalogue_text())?;
    fs::write(root.path().join("assignment.yaml"), ASSIGNMENT)?;
    fs::write(inventory_dir.join(format!("{ASSET}.dpkg")), DPKG)?;
    fs::write(inventory_dir.join(format!("{ASSET}.rpm")), RPM)?;
    fs::write(inventory_dir.join(format!("{ASSET}.apt-available")), "jq\nvim\n")?;
    fs::write(inventory_dir.join(format!("{ASSET}.dnf-available")), "curl\n")?;
    let files = SoftwareFiles {
        catalogue_file: root.path().join("catalogue.yaml"),
        assignment_file: root.path().join("assignment.yaml"),
        inventory_dir,
    };
    Ok(Fixture { _root: root, files })
}


fn plan_of(fx: &Fixture, asset: &str) -> Result<PlanView, ReadError> {
    read_plan(&fx.files, asset, &Limits::default())
}


fn kinds(view: &PlanView) -> Vec<(&'static str, &str, &'static str)> {
    view.actions
        .iter()
        .map(|action| (action.kind, action.name.as_str(), action.manager))
        .collect()
}


#[test]
fn a_two_manager_asset_gets_its_plan_with_no_argument_vector() -> TestResult {
    let fx = fixture()?;
    let view = plan_of(&fx, ASSET)?;
    assert_eq!(
        kinds(&view),
        [("update", "curl-rpm", "dnf"), ("update", "jq", "apt"), ("unavailable", "tree", "apt")]
    );
    assert_eq!(view.asset, ASSET);
    assert_eq!(view.not_in_catalogue, 1);
    assert!(view.inventory_gaps.is_empty() && view.available_gaps.is_empty() && view.refused_uninstalls.is_empty());
    let jq = view.actions.iter().find(|action| action.name == "jq").ok_or("no jq")?;
    assert_eq!(jq.installed_version.as_deref(), Some("1.6-2"));
    assert_eq!(jq.target_version.as_deref(), Some("1.7.1-3build1"));
    assert_eq!(jq.package, "jq");
    assert!(!serde_json::to_string(&view)?.contains("arguments"));
    Ok(())
}


#[test]
fn a_foreign_package_named_like_an_entry_is_only_counted() -> TestResult {
    let fx = fixture()?;
    fs::write(fx.files.inventory_dir.join(format!("{ASSET}.dpkg")), "nginx\t1.0\tii\n")?;
    fs::write(
        &fx.files.catalogue_file,
        catalogue_text()
            .replace("name: tree", "name: nginx")
            .replace("apt: tree", "apt: nginx-core"),
    )?;
    fs::write(&fx.files.assignment_file, "install:\n  - nginx\n")?;
    let view = plan_of(&fx, ASSET)?;
    assert_eq!(view.not_in_catalogue, 1);
    assert_eq!(kinds(&view), [("unavailable", "nginx", "apt")]);
    Ok(())
}


#[test]
fn the_files_are_read_again_on_each_call() -> TestResult {
    let fx = fixture()?;
    assert_eq!(plan_of(&fx, ASSET)?.actions.len(), ACTION_COUNT);
    fs::write(&fx.files.assignment_file, "install:\n  - jq\n")?;
    assert_eq!(plan_of(&fx, ASSET)?.actions.len(), 1);
    fs::write(&fx.files.catalogue_file, "entries: nope")?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::CatalogueInvalid));
    Ok(())
}


#[test]
fn a_missing_or_invalid_catalogue_or_assignment_is_a_named_refusal() -> TestResult {
    let fx = fixture()?;
    fs::write(&fx.files.assignment_file, "install:\n  - ghost\n")?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::CatalogueInvalid));
    fs::write(&fx.files.assignment_file, "install: [jq]\nextra: 1\n")?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::CatalogueInvalid));
    fs::remove_file(&fx.files.assignment_file)?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::CatalogueInvalid));
    fs::remove_file(&fx.files.catalogue_file)?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::CatalogueInvalid));
    Ok(())
}


#[test]
fn an_oversized_catalogue_is_refused_by_the_byte_cap() -> TestResult {
    let fx = fixture()?;
    let limits = Limits {
        max_catalogue_bytes: SMALL_BYTES,
        ..Limits::default()
    };
    assert_eq!(read_plan(&fx.files, ASSET, &limits), Err(ReadError::CatalogueInvalid));
    Ok(())
}


#[test]
fn an_asset_without_any_inventory_file_is_404_material() -> TestResult {
    let fx = fixture()?;
    assert_eq!(plan_of(&fx, "other"), Err(ReadError::NoInventory));
    Ok(())
}


#[test]
fn a_manager_without_its_file_is_inventory_absent_never_an_install() -> TestResult {
    let fx = fixture()?;
    fs::remove_file(fx.files.inventory_dir.join(format!("{ASSET}.rpm")))?;
    let view = plan_of(&fx, ASSET)?;
    let curl = view.actions.iter().find(|action| action.name == "curl-rpm").ok_or("no curl")?;
    assert_eq!((curl.kind, curl.reason), ("unknown", Some("inventory_absent")));
    Ok(())
}


#[test]
fn a_malformed_row_gaps_the_manager_and_nothing_is_planned_through_it() -> TestResult {
    let fx = fixture()?;
    fs::write(
        fx.files.inventory_dir.join(format!("{ASSET}.dpkg")),
        "jq\t1.6-2\tii\nbad line\n-x\t1\tii\n",
    )?;
    fs::write(fx.files.inventory_dir.join(format!("{ASSET}.apt-available")), "jq\n!!\n")?;
    let view = plan_of(&fx, ASSET)?;
    assert_eq!(view.inventory_gaps.len(), 1);
    assert_eq!(
        view.inventory_gaps.first().map(|gap| (gap.manager, gap.malformed)),
        Some(("apt", MALFORMED_APT_ROWS))
    );
    assert_eq!(
        view.available_gaps.first().map(|gap| (gap.manager, gap.malformed)),
        Some(("apt", MALFORMED_NAMES))
    );
    let jq = view.actions.iter().find(|action| action.name == "jq").ok_or("no jq")?;
    assert_eq!((jq.kind, jq.reason), ("unknown", Some("inventory_malformed")));
    Ok(())
}


#[test]
fn a_file_over_the_byte_cap_is_a_gap_for_each_of_the_four_files() -> TestResult {
    let limits = Limits {
        max_installed_bytes: MID_BYTES,
        ..Limits::default()
    };
    ["dpkg", "rpm", "apt-available", "dnf-available"]
        .iter()
        .try_for_each(|suffix| -> TestResult {
            let fx = fixture()?;
            assert!(read_plan(&fx.files, ASSET, &limits).is_ok());
            fs::write(fx.files.inventory_dir.join(format!("{ASSET}.{suffix}")), "x".repeat(MID_BYTES + 1))?;
            assert_eq!(read_plan(&fx.files, ASSET, &limits), Err(ReadError::InventoryGap), "{suffix}");
            Ok(())
        })
}


#[test]
fn a_directory_in_place_of_any_of_the_four_files_is_a_gap() -> TestResult {
    ["dpkg", "rpm", "apt-available", "dnf-available"]
        .iter()
        .try_for_each(|suffix| -> TestResult {
            let fx = fixture()?;
            let path = fx.files.inventory_dir.join(format!("{ASSET}.{suffix}"));
            fs::remove_file(&path)?;
            fs::create_dir(&path)?;
            assert_eq!(plan_of(&fx, ASSET), Err(ReadError::InventoryGap), "{suffix}");
            Ok(())
        })
}


#[test]
fn a_missing_inventory_directory_is_a_gap() -> TestResult {
    let fx = fixture()?;
    fs::remove_dir_all(&fx.files.inventory_dir)?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::InventoryGap));
    Ok(())
}


#[test]
fn a_directory_in_place_of_a_file_is_a_gap() -> TestResult {
    let fx = fixture()?;
    let path = fx.files.inventory_dir.join(format!("{ASSET}.dpkg"));
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::InventoryGap));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_symlink_inventory_file_is_refused_and_never_followed() -> TestResult {
    let fx = fixture()?;
    let outside = fx._root.path().join("outside.dpkg");
    fs::write(&outside, "jq\t9.9\tii\n")?;
    let link = fx.files.inventory_dir.join(format!("{ASSET}.dpkg"));
    fs::remove_file(&link)?;
    std::os::unix::fs::symlink(&outside, &link)?;
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::InventoryGap));
    use software_catalog::files::{open_directory, open_inventory};
    let directory = open_directory(&fx.files.inventory_dir)?;
    assert!(open_inventory(&directory, &format!("{ASSET}.dpkg")).is_err());
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_fifo_inventory_file_is_refused_without_blocking() -> TestResult {
    let fx = fixture()?;
    let path = fx.files.inventory_dir.join(format!("{ASSET}.rpm"));
    fs::remove_file(&path)?;
    let made = std::process::Command::new("mkfifo").arg(&path).status()?;
    assert!(made.success());
    assert_eq!(plan_of(&fx, ASSET), Err(ReadError::InventoryGap));
    Ok(())
}


#[cfg(unix)]
#[test]
fn an_asset_cannot_climb_out_of_the_inventory_directory() -> TestResult {
    let fx = fixture()?;
    fs::write(fx._root.path().join("x.dpkg"), "jq\t1\tii\n")?;
    ["../x", "a/../x", "x/y", ".."].iter().for_each(|asset| {
        assert_eq!(plan_of(&fx, asset), Err(ReadError::BadAsset), "{asset}");
    });
    Ok(())
}


#[test]
fn the_asset_grammar_refuses_each_unsafe_form_before_any_io() -> TestResult {
    let long = "a".repeat(LONG_ASSET);
    let refused = [
        "",
        "../x",
        "x/../../etc/passwd",
        "a/b",
        "a\\b",
        ".hidden",
        "-x",
        "a\0b",
        "a b",
        "\u{3164}",
        "a\u{3164}",
        long.as_str(),
        "a\n",
        "é",
    ];
    refused
        .iter()
        .for_each(|asset| assert_eq!(checked_asset(asset), Err(ReadError::BadAsset), "{asset:?}"));
    ["web01", "a.b-c_d", "host.corp.example", "A1"]
        .iter()
        .try_for_each(|asset| checked_asset(asset).map(|found| assert_eq!(found, *asset)))?;
    let fx = Fixture {
        _root: tempdir()?,
        files: SoftwareFiles {
            catalogue_file: Path::new("/nonexistent/c").to_path_buf(),
            assignment_file: Path::new("/nonexistent/a").to_path_buf(),
            inventory_dir: Path::new("/nonexistent/i").to_path_buf(),
        },
    };
    assert_eq!(plan_of(&fx, "../x"), Err(ReadError::BadAsset));
    Ok(())
}


#[test]
fn texts_and_merges_are_exact() -> TestResult {
    assert_eq!(
        [Manager::Apt, Manager::Dnf, Manager::Winget, Manager::Msi].map(manager_text),
        ["apt", "dnf", "winget", "msi"]
    );
    let kind_names = [
        software_catalog::model::ActionKind::Install,
        software_catalog::model::ActionKind::Update,
        software_catalog::model::ActionKind::Uninstall,
        software_catalog::model::ActionKind::NewerThanCatalogue,
        software_catalog::model::ActionKind::Unknown,
        software_catalog::model::ActionKind::NotInCatalogue,
        software_catalog::model::ActionKind::Unavailable,
        software_catalog::model::ActionKind::Held,
        software_catalog::model::ActionKind::UninstallAmbiguous,
    ]
    .map(kind_text);
    assert_eq!(
        kind_names,
        [
            "install",
            "update",
            "uninstall",
            "newer_than_catalogue",
            "unknown",
            "not_in_catalogue",
            "unavailable",
            "held",
            "uninstall_ambiguous"
        ]
    );
    let merged = all_available(&[
        (Manager::Apt, crate::common::available(Manager::Apt, &["a"])),
        (Manager::Dnf, Available::default()),
    ]);
    assert_eq!(merged.names.len(), 1);
    Ok(())
}


#[test]
fn read_inventory_merges_both_managers_and_counts_what_it_found() -> TestResult {
    let fx = fixture()?;
    let inventory = read_inventory(&fx.files.inventory_dir, ASSET, &Limits::default())?;
    assert_eq!(inventory.installed.rows.len(), ROW_COUNT);
    assert_eq!(inventory.installed.not_installed, 1);
    assert_eq!(inventory.installed.read_managers.len(), inventory.available.len());
    Ok(())
}
