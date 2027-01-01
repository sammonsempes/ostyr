use crate::types::TestResult;
use agent_command::model::{KeyClass, PackageManager};
use agent_windows::deploy::{
    forced_arguments, install_arguments, install_word, is_protected, judge_listed, judge_order, judge_shown, list_arguments, show_arguments,
    step_note, PackageState,
};
use agent_windows::deploy_rollback::rollback_arguments;
use agent_windows::deploy_run::{StepResult, MAX_SLEEP_JUMPS};
use agent_windows::deploy_show::{installer_word, parse_show, Shown, INSTALLER_TYPES};
use agent_windows::deploy_slot::DeployOrder;
use agent_windows::deploy_state::{class_word, deploy_state_text, DeployState};
use agent_windows::dispatch::{AdminKind, AdminOrder};
use agent_windows::error::DeployRunError;
use secrecy::SecretSlice;
use sys_windows::types::ConsoleError;


const SHOW_WIX: &[u8] = include_bytes!("../fixtures/winget-show-wix.bin");


const SHOW_ZIP: &[u8] = include_bytes!("../fixtures/winget-show-zip.bin");


const SHOW_NONE: &[u8] = include_bytes!("../fixtures/winget-show-none.bin");


const LIST_ABSENT: &[u8] = include_bytes!("../fixtures/winget-list-absent.bin");


const LIST_CURRENT: &[u8] = include_bytes!("../fixtures/winget-list-current.bin");


const LIST_OLD: &[u8] = include_bytes!("../fixtures/winget-list-old.bin");


/// As a French user sees it, without progress frames.
const SHOW_FRENCH: &str = "Trouvé GitHub CLI [GitHub.cli]\r\nVersion : 2.107.0\r\nÉditeur : GitHub, Inc.\r\nProgramme d’installation :\r\n  Type du programme d’installation : wix\r\n  URL : https://example.invalid/a.msi\r\n";


const GH: &str = "GitHub.cli";


const NO_PACKAGE: u32 = 0x8A15_0014;


const NO_VERSION: u32 = 0x8A15_0017;


const NO_INSTALLER: u32 = 0x8A15_0010;


const NOT_AN_UPGRADE: u32 = 0x8A15_002B;


const INSTALLER_FAILED: u32 = 0x8A15_0049;


const INSTALLER_DOWNLOAD: u32 = 0x8A15_0110;


const NAME_NOT_RESOLVED: u32 = 0x8007_2EE7;


const SOURCE_CERTIFICATE: u32 = 0x8A15_005E;


const DEPENDENCY_FAILED: u32 = 0x8A15_0104;


const HTTP_FORBIDDEN: u32 = 0x8019_0193;


const BEFORE_RESTART_TO_FINISH: u32 = 0x8A15_0108;


const RESTART_TO_FINISH: u32 = 0x8A15_0109;


const AFTER_RESTART_TO_FINISH: u32 = 0x8A15_010A;


const RESTART_STARTED: u32 = 0x8A15_010B;


const INSTALLER_ABORTED: u32 = 0x8A15_010C;


const AFTER_INSTALLER_ABORTED: u32 = 0x8A15_010D;


const SEQUENCE: u64 = 11;


const NOT_UTF8: u8 = 0xFF;


const ISSUED_AT: u64 = 21;


fn read(text: &str) -> Option<Shown<'_>> {
    parse_show(text.as_bytes())
}


fn deploy(package: &str, service: Option<&str>) -> DeployOrder {
    DeployOrder {
        order: AdminOrder {
            kind: AdminKind::DeployPackage,
            key_class: KeyClass::Routine,
            sequence: SEQUENCE,
            issued_at: ISSUED_AT,
        },
        manager: PackageManager::Winget,
        package: package.to_owned(),
        version: "1.0.0".to_owned(),
        service: service.map(str::to_owned),
        settle_seconds: 0,
    }
}


#[test]
fn the_captured_outputs_of_winget_show_are_read_by_structure() -> TestResult {
    let shown = |id, version, installer_type| Some(Shown { id, version, installer_type });
    assert_eq!(parse_show(SHOW_WIX), shown(GH, "2.107.0", Some("wix")));
    assert_eq!(parse_show(SHOW_ZIP), shown("GitHub.GitLFS", "3.8.1", Some("zip")));
    assert_eq!(parse_show(SHOW_NONE), shown("Discord.Discord", "1.0.9275", None));
    assert_eq!(read(SHOW_FRENCH), shown(GH, "2.107.0", Some("wix")));
    let bracketed = SHOW_FRENCH.replace("GitHub CLI", "A [b] c");
    assert_eq!(read(&bracketed), shown(GH, "2.107.0", Some("wix")));
    Ok(())
}


#[test]
fn a_show_output_with_a_part_missing_or_unknown_is_unreadable() -> TestResult {
    let changed = [
        ("[GitHub.cli]", "GitHub.cli"),
        (" [GitHub.cli]", "[GitHub.cli]"),
        ("Version : 2.107.0\r\n", "Version\r\n"),
        (" : wix", " : pwa"),
        ("  Type", " Type"),
        ("installation :\r\n", "installation\r\n"),
        (
            "\r\n  Type du programme d’installation : wix\r\n  URL : https://example.invalid/a.msi\r\n",
            "",
        ),
        ("\r\n", "\n"),
    ];
    changed.iter().for_each(|(from, to)| {
        let text = SHOW_FRENCH.replace(from, to);
        assert_ne!(text, SHOW_FRENCH);
        assert_eq!(read(&text), None, "{from:?} to {to:?}");
    });
    assert_eq!(read("x [a]"), None);
    assert_eq!(read(""), None);
    assert_eq!(parse_show(&[NOT_UTF8]), None);
    Ok(())
}


#[test]
fn a_publisher_text_cannot_give_the_installer_type_nor_the_id() -> TestResult {
    let hostile = "Éditeur : x\r\nNotes :\r\n  Type : msix\r\n  a\rInstaller:\r\n  Type : exe [Evil.Id]\r\n";
    let text = SHOW_FRENCH.replace("Éditeur : GitHub, Inc.\r\n", hostile);
    assert_eq!(
        read(&text),
        Some(Shown {
            id: GH,
            version: "2.107.0",
            installer_type: Some("wix")
        })
    );
    Ok(())
}


#[test]
fn an_installer_type_is_one_of_the_closed_list() -> TestResult {
    assert_eq!(
        INSTALLER_TYPES,
        ["burn", "exe", "inno", "msi", "msix", "nullsoft", "portable", "wix", "zip"]
    );
    INSTALLER_TYPES.iter().for_each(|word| assert_eq!(installer_word(word), Some(*word)));
    assert_eq!(installer_word("portable (zip)"), Some("zip"));
    ["", "WIX", "wix --force", "msstore", "pwa", "font"]
        .iter()
        .for_each(|word| assert_eq!(installer_word(word), None, "{word}"));
    Ok(())
}


#[test]
fn show_answers_only_for_the_very_id_and_version() -> TestResult {
    let judged = |exit, id, version| judge_shown(exit, SHOW_WIX, id, version);
    assert_eq!(judged(0, GH, "2.107.0"), Ok("wix"));
    assert_eq!(judged(0, "GitHub.CLI", "2.107.0"), Err("unknown_package"));
    assert_eq!(judged(0, "GitHub", "2.107.0"), Err("unknown_package"));
    ["2.107", "2.107.0.0", "02.107.0", "stable"]
        .iter()
        .for_each(|version| assert_eq!(judged(0, GH, version), Err("unknown_version"), "{version}"));
    assert_eq!(judged(NO_PACKAGE, GH, "2.107.0"), Err("unknown_package"));
    assert_eq!(judged(NO_VERSION, GH, "2.107.0"), Err("unknown_version"));
    assert_eq!(judged(1, GH, "2.107.0"), Err("show_unreadable"));
    assert_eq!(judge_shown(0, b"nothing", GH, "2.107.0"), Err("show_unreadable"));
    assert_eq!(judge_shown(0, SHOW_NONE, "Discord.Discord", "1.0.9275"), Err("no_applicable_installer"));
    Ok(())
}


#[test]
fn list_gives_one_exact_row_an_absence_or_nothing_readable() -> TestResult {
    let installed = |version: &str| PackageState::Installed(version.to_owned());
    assert_eq!(judge_listed(0, LIST_CURRENT, GH), installed("2.108.0"));
    assert_eq!(judge_listed(0, LIST_OLD, GH), installed("2.107.0"));
    assert_eq!(judge_listed(NO_PACKAGE, LIST_ABSENT, GH), PackageState::Absent);
    let unreadable = |exit, output: &[u8], package| assert_eq!(judge_listed(exit, output, package), PackageState::Unreadable);
    unreadable(0, LIST_ABSENT, GH);
    unreadable(1, LIST_CURRENT, GH);
    unreadable(0, LIST_CURRENT, "GitHub.CLI");
    let current = std::str::from_utf8(LIST_CURRENT)?;
    let row = "GitHub CLI GitHub.cli 2.108.0\r\n";
    assert!(current.contains(row));
    [
        "GitHub CLI GitHub.cli Unknown\r\n",
        "GitHub CLI GitHub.cli < 2.108\r\n",
        "GitHub CLI GitHub.cli 2.108.…\r\n",
        "GitHub CLI GitHub.cl… 2.108.0\r\n",
        "GitHub CLI GitHub.cli -force \r\n",
        "GitHub CLI GitHub.cli latest\r\n",
        "GitHub CLI GitHub.cli .2.108\r\n",
        "GitHub CLI GitHub.cli 2.108.0\r\nGitHub CLI GitHub.cl2 2.108.0\r\n",
        "GitHub CLI GitHub.cli 2.108.0\r\nGitHub CLI GitHub.zzz 2.108.0\r\n",
        "GitHub CLI GitHub.cli 2.108.0\r\nGitHub CLI GitHub.cli 2.107.0\r\n",
        "GitHub CLI GitHub.cli 2.108.0\r\nx\r\n",
        "GitHub\u{1b}CLI GitHub.cli 2.108.0\r\n",
        "Git\r\nCLI GitHub.cli 2.108.0\r\n",
        "",
    ]
    .iter()
    .for_each(|changed| {
        assert_eq!(
            judge_listed(0, current.replace(row, changed).as_bytes(), GH),
            PackageState::Unreadable,
            "{changed:?}"
        );
    });
    Ok(())
}


#[test]
fn the_whole_argument_vector_of_each_step_is_pinned() -> TestResult {
    assert_eq!(
        show_arguments(GH, "2.107.0").join("|"),
        "show|--id|GitHub.cli|--exact|--source|winget|--version|2.107.0|--scope|machine|--accept-source-agreements|--disable-interactivity"
    );
    assert_eq!(
        list_arguments(GH).join("|"),
        "list|--id|GitHub.cli|--exact|--source|winget|--accept-source-agreements|--disable-interactivity"
    );
    let install = [
        "install|--id|GitHub.cli|--exact|--source|winget|--version|2.107.0|--scope|machine|--installer-type|wix|--silent",
        "--accept-package-agreements|--accept-source-agreements|--disable-interactivity",
    ];
    assert_eq!(install_arguments(GH, "2.107.0", "wix").join("|"), install.join("|"));
    let plus = "Notepad++.Notepad++";
    [
        (show_arguments(plus, "2.107.0"), show_arguments(GH, "2.107.0")),
        (list_arguments(plus), list_arguments(GH)),
        (install_arguments(plus, "2.107.0", "wix"), install_arguments(GH, "2.107.0", "wix")),
    ]
    .iter()
    .for_each(|(with_plus, pinned)| {
        assert_eq!(with_plus.iter().filter(|argument| *argument == plus).count(), 1, "{with_plus:?}");
        assert_eq!(with_plus.join("|"), pinned.join("|").replace(GH, plus));
    });
    Ok(())
}


#[test]
fn only_an_inno_installer_is_told_to_answer_its_own_boxes() -> TestResult {
    let line = |kind: &str| {
        format!("install|--id|GitHub.cli|--exact|--source|winget|--version|2.107.0|--scope|machine|--installer-type|{kind}|--silent|--accept-package-agreements|--accept-source-agreements|--disable-interactivity")
    };
    INSTALLER_TYPES.into_iter().for_each(|kind| {
        let end = if kind == "inno" { "|--custom|/SUPPRESSMSGBOXES" } else { "" };
        assert_eq!(install_arguments(GH, "2.107.0", kind).join("|"), format!("{}{end}", line(kind)));
        assert_eq!(forced_arguments(GH, "2.107.0", kind).join("|"), format!("{}{end}|--force", line(kind)));
    });
    assert_eq!(rollback_arguments(GH, "2.107.0").join("|"), format!("{}|--force", line("nullsoft")));
    Ok(())
}


#[test]
fn every_exit_code_of_an_install_has_its_word() -> TestResult {
    [
        (NO_PACKAGE, "unknown_package"),
        (NO_VERSION, "unknown_version"),
        (NOT_AN_UPGRADE, "newer_installed"),
        (NO_INSTALLER, "no_applicable_installer"),
        (INSTALLER_FAILED, "install_failed"),
        (INSTALLER_DOWNLOAD, "download_failed"),
        (NAME_NOT_RESOLVED, "download_failed"),
        (SOURCE_CERTIFICATE, "download_failed"),
        (DEPENDENCY_FAILED, "install_failed"),
        (HTTP_FORBIDDEN, "install_failed"),
        (BEFORE_RESTART_TO_FINISH, "install_failed"),
        (RESTART_TO_FINISH, "repair_after_restart"),
        (AFTER_RESTART_TO_FINISH, "install_failed"),
        (RESTART_STARTED, "repair_after_restart"),
        (INSTALLER_ABORTED, "installer_aborted"),
        (AFTER_INSTALLER_ABORTED, "install_failed"),
        (1, "install_failed"),
    ]
    .iter()
    .for_each(|(exit, word)| assert_eq!(install_word(*exit), *word, "{exit:#X}"));
    Ok(())
}


#[test]
fn a_note_holds_the_step_and_its_code_and_never_the_output() -> TestResult {
    let done = |pipe_held, tree_running| {
        Ok(StepResult {
            exit: NO_PACKAGE,
            head: SecretSlice::from(b"PEERBYTES".to_vec()),
            dropped: 1,
            pipe_held,
            tree_running,
            sleeps: 0,
        })
    };
    assert_eq!(step_note("list", &done(false, false)), "list=0x8A150014");
    assert_eq!(step_note("install", &done(true, false)), "install=0x8A150014+pipe_held");
    assert_eq!(step_note("install", &done(true, true)), "install=0x8A150014+tree_running+pipe_held");
    assert_eq!(step_note("show", &Err(DeployRunError::Deadline(0))), "show=deadline");
    let slept = done(true, true).map(|ended| StepResult {
        sleeps: MAX_SLEEP_JUMPS,
        ..ended
    });
    assert_eq!(step_note("install", &slept), "install=0x8A150014+tree_running+pipe_held+slept=16");
    assert_eq!(step_note("install", &Err(DeployRunError::Deadline(1))), "install=deadline+slept=1");
    assert_eq!(step_note("show", &Err(DeployRunError::Stopped)), "show=stopped");
    assert_eq!(step_note("show", &Err(DeployRunError::TooLarge(1))), "show=output_capped");
    let job = ConsoleError::Windows { operation: "x", code: 1 };
    assert_eq!(step_note("show", &Err(DeployRunError::Job(job))), "show=no_exit_code");
    Ok(())
}


#[test]
fn an_order_is_judged_before_anything_is_run() -> TestResult {
    let named = [
        "Microsoft.AppInstaller",
        "microsoft.appinstaller",
        "Microsoft.VCLibs.Desktop.14",
        "Microsoft.Sysinternals.Sysmon",
        "Ostyr.Agent",
        "Microsoft.UI.Xaml.2.8",
        "Microsoft.WindowsAppRuntime.1.6",
    ];
    named.iter().for_each(|package| {
        assert!(is_protected(package));
        assert_eq!(judge_order(&deploy(package, None)), Err("protected_package"), "{package}");
    });
    [
        GH,
        "Microsoft.PowerShell",
        "Ostyrich.App",
        "My.Ostyr.App",
        "Microsoft.Sysinternals.Sysmon64",
    ]
    .iter()
    .for_each(|package| assert_eq!(judge_order(&deploy(package, None)), Ok(()), "{package}"));
    assert_eq!(judge_order(&deploy(GH, Some("sshd"))), Ok(()));
    assert_eq!(judge_order(&deploy(GH, Some("a@b"))), Err("service_name_refused"));
    let apt = DeployOrder {
        manager: PackageManager::Apt,
        ..deploy(GH, None)
    };
    assert_eq!(judge_order(&apt), Err("wrong_manager"));
    Ok(())
}


#[test]
fn the_state_file_is_one_line_of_checked_fields() -> TestResult {
    let state = DeployState {
        order: deploy(GH, None).order,
        package: GH.to_owned(),
        version: "2.108.0".to_owned(),
        installer_type: "wix",
        previous: Some("2.107.0".to_owned()),
    };
    assert_eq!(deploy_state_text(&state), "11 routine 21 GitHub.cli 2.108.0 wix 2.107.0\n");
    let first = DeployState { previous: None, ..state };
    assert_eq!(deploy_state_text(&first), "11 routine 21 GitHub.cli 2.108.0 wix -\n");
    assert_eq!(class_word(KeyClass::Sensitive), "sensitive");
    Ok(())
}
