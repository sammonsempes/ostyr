use crate::deploy::{
    APT_PACKAGE_PUNCTUATION, APT_VERSION_PUNCTUATION, FLOATING_VERSIONS, MAX_APT_PACKAGE_BYTES, MAX_DEPLOY_VERSION_BYTES, MAX_SERVICE_BYTES,
    MAX_SETTLE_SECONDS, MAX_WINGET_ID_BYTES, MAX_WINGET_ID_PARTS, MIN_APT_PACKAGE_BYTES, MIN_WINGET_ID_PARTS, SERVICE_PUNCTUATION,
    WINGET_ID_PUNCTUATION, WINGET_VERSION_PUNCTUATION,
};
use crate::error::ActionError;
use crate::lookalike::{has_mark_after_space, is_dot_like_component, is_separator_lookalike};
use crate::model::{
    Action, PackageManager, PackageSelection, BOOT_ID_DASHES, BOOT_ID_LENGTH, DESKTOP_SESSION_ID_HEX, FORBIDDEN_POLICY_BYTES,
    FORBIDDEN_POLICY_SEQUENCES, MAX_AGENT_PATH_BYTES, MAX_DESKTOP_SECONDS, MAX_PACKAGES, MAX_PACKAGE_BYTES, MAX_PACKAGE_NAME_LENGTH,
    MAX_POLICY_BYTES, MAX_POLICY_VERSION, MAX_QUARANTINE_BYTES, MAX_REFERENCE_BYTES, MAX_SESSION_ID_BYTES, MAX_SHELL_APPROVERS,
    MAX_SHELL_IDLE_SECONDS, MAX_SHELL_SECONDS, MAX_STOP_SECONDS, MAX_SUBJECT_BYTES, MAX_VERSION_DIGITS, MIN_STOP_SECONDS, PACKAGE_NAME_PUNCTUATION,
    REFERENCE_PUNCTUATION, SESSION_ID_PUNCTUATION, SHA256_HEX_LENGTH, SUBJECT_PUNCTUATION, VERSION_PARTS, WINDOWS_COMPONENT_PUNCTUATION,
    WINDOWS_DEVICE_NAMES, WINDOWS_DRIVE_PREFIX_BYTES,
};
use unicode_normalization::char::canonical_combining_class;
use visible_text::{is_invisible, is_mark, is_wide_space};


/// Canonical combining class of the overlay marks (U+0334 to U+0338, U+20D2, ...).
const OVERLAY_CLASS: u8 = 1;


/// One grammar for signing and verification: letters, digits and `.+-_:~`, no leading dash, bounded length.
pub fn validate_package_name(name: &str) -> Result<(), ActionError> {
    if name.is_empty() {
        Err(ActionError::EmptyPackageName)
    } else if name.len() > MAX_PACKAGE_NAME_LENGTH {
        Err(ActionError::PackageNameTooLong)
    } else if name.starts_with('-') {
        Err(ActionError::PackageNameLeadingDash)
    } else if name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || PACKAGE_NAME_PUNCTUATION.contains(character))
    {
        Ok(())
    } else {
        Err(ActionError::PackageNameCharacter)
    }
}


pub fn validate_selection(selection: &PackageSelection) -> Result<(), ActionError> {
    match selection {
        PackageSelection::AllAllowed => Ok(()),
        PackageSelection::Named(names) if names.is_empty() => Err(ActionError::NoPackages),
        PackageSelection::Named(names) if names.len() > MAX_PACKAGES => Err(ActionError::TooManyPackages),
        PackageSelection::Named(names) => names.iter().try_for_each(|name| validate_package_name(name)),
    }
}


pub fn validate_action(action: &Action) -> Result<(), ActionError> {
    match action {
        Action::InstallUpdates { packages, .. } => validate_selection(packages),
        Action::OpenShell {
            session_id,
            asset,
            ticket,
            requester,
            approvers,
            max_seconds,
            idle_seconds,
        } => validate_open_shell(session_id, asset, ticket, requester, approvers, (*max_seconds, *idle_seconds)),
        Action::Kill { boot_id, .. } if !valid_boot_id(boot_id) => Err(ActionError::KillBootId),
        Action::Stop { resume_after_seconds } => validate_stop(*resume_after_seconds),
        Action::Quarantine { path, sha256, size } => validate_quarantine(path, sha256, *size),
        Action::RestoreQuarantine { entry, sha256 } => validate_restore(*entry, sha256),
        Action::OpenDesktop {
            session_id,
            requester,
            max_seconds,
        } => validate_open_desktop(session_id, requester, *max_seconds),
        Action::Scan { path } if !valid_agent_path(path) => Err(ActionError::ScanPath),
        Action::AvScan { path } if !valid_agent_path(path) && !valid_windows_scan_path(path) => Err(ActionError::AvScanPath),
        Action::Update { version, sha256, size, .. } => validate_update(version, sha256, *size),
        Action::ChangePolicy { version, policy } => validate_change_policy(*version, policy),
        Action::DeployPackage {
            manager,
            package,
            version,
            service,
            settle_seconds,
        } => validate_deploy_package(*manager, package, version, service.as_deref(), *settle_seconds),
        Action::Ping
        | Action::CollectStatus
        | Action::Isolate
        | Action::Kill { .. }
        | Action::RunScript { .. }
        | Action::Uninstall
        | Action::Reboot { .. }
        | Action::Scan { .. }
        | Action::AvScan { .. } => Ok(()),
    }
}


/// Version, digest and size, in that order; the release signature is only carried (its length is the type's). A refusal names the field only.
pub fn validate_update(version: &str, sha256: &str, size: u64) -> Result<(), ActionError> {
    if !valid_release_version(version) {
        Err(ActionError::UpdateVersion)
    } else if !valid_sha256(sha256) {
        Err(ActionError::UpdateSha256)
    } else if !(1..=MAX_PACKAGE_BYTES).contains(&size) {
        Err(ActionError::UpdateSize)
    } else {
        Ok(())
    }
}


/// The size bound runs before the text is scanned; the executor parses the structure. A refusal names the field only.
pub fn validate_change_policy(version: u64, policy: &str) -> Result<(), ActionError> {
    if !(1..=MAX_POLICY_VERSION).contains(&version) {
        Err(ActionError::PolicyVersion)
    } else if !(1..=MAX_POLICY_BYTES).contains(&policy.len()) {
        Err(ActionError::PolicySize)
    } else if valid_policy_text(policy) {
        Ok(())
    } else {
        Err(ActionError::PolicyCharset)
    }
}


/// Printable ASCII and LF, none of `FORBIDDEN_POLICY_BYTES`, none of `FORBIDDEN_POLICY_SEQUENCES`.
pub fn valid_policy_text(text: &str) -> bool {
    text.bytes()
        .all(|byte| (byte == b'\n' || (b' '..=b'~').contains(&byte)) && !FORBIDDEN_POLICY_BYTES.contains(&byte))
        && !FORBIDDEN_POLICY_SEQUENCES.iter().any(|sequence| text.contains(sequence))
}


/// `MAJOR.MINOR.PATCH`, each 1 to `MAX_VERSION_DIGITS` ASCII digits with no leading zero beyond `0`.
pub fn valid_release_version(text: &str) -> bool {
    text.split('.').count() == VERSION_PARTS && text.split('.').all(valid_version_part)
}


fn valid_version_part(part: &str) -> bool {
    (1..=MAX_VERSION_DIGITS).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit()) && (part == "0" || !part.starts_with('0'))
}


/// `session_id` is 32 lowercase hex, `max_seconds` 1 to `MAX_DESKTOP_SECONDS`; a refusal names the field only.
pub fn validate_open_desktop(session_id: &str, requester: &str, max_seconds: u32) -> Result<(), ActionError> {
    if !valid_desktop_session_id(session_id) {
        Err(ActionError::DesktopSessionId)
    } else if !valid_shell_subject(requester) {
        Err(ActionError::DesktopRequester)
    } else if !(1..=MAX_DESKTOP_SECONDS).contains(&max_seconds) {
        Err(ActionError::DesktopMaxSeconds)
    } else {
        Ok(())
    }
}


/// Exactly `DESKTOP_SESSION_ID_HEX` lowercase hexadecimal characters.
pub fn valid_desktop_session_id(text: &str) -> bool {
    text.len() == DESKTOP_SESSION_ID_HEX
        && text
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
}


pub fn validate_stop(resume_after_seconds: u32) -> Result<(), ActionError> {
    if (MIN_STOP_SECONDS..=MAX_STOP_SECONDS).contains(&resume_after_seconds) {
        Ok(())
    } else {
        Err(ActionError::StopSeconds)
    }
}


pub fn validate_quarantine(path: &str, sha256: &str, size: u64) -> Result<(), ActionError> {
    if !valid_agent_path(path) {
        Err(ActionError::QuarantinePath)
    } else if !valid_sha256(sha256) {
        Err(ActionError::QuarantineSha256)
    } else if !(1..=MAX_QUARANTINE_BYTES).contains(&size) {
        Err(ActionError::QuarantineSize)
    } else {
        Ok(())
    }
}


pub fn validate_restore(entry: u64, sha256: &str) -> Result<(), ActionError> {
    if entry == 0 {
        Err(ActionError::RestoreEntry)
    } else if !valid_sha256(sha256) {
        Err(ActionError::RestoreSha256)
    } else {
        Ok(())
    }
}


/// Exactly 64 lowercase hexadecimal characters.
pub fn valid_sha256(text: &str) -> bool {
    text.len() == SHA256_HEX_LENGTH
        && text
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
}


/// Invisible characters, wide spaces and canonical-combining-class 1 overlay marks.
pub fn is_hidden_character(character: char) -> bool {
    is_invisible(character) || is_wide_space(character) || canonical_combining_class(character) == OVERLAY_CLASS
}


fn valid_path_component(component: &str) -> bool {
    let unmarked: String = component.chars().filter(|character| !is_mark(*character)).collect();
    !component.is_empty()
        && unmarked != "."
        && unmarked != ".."
        && !component.chars().next().is_some_and(is_mark)
        && !component.ends_with(' ')
        && !has_mark_after_space(component)
        && !is_dot_like_component(component)
}


/// POSIX absolute path, not `/`: no empty, `.` or `..` component (marks ignored), none starting with a mark, no overlay mark, no trailing `/`, no hidden character, no separator look-alike, no component ending with a space, at most `MAX_AGENT_PATH_BYTES`.
pub fn valid_agent_path(text: &str) -> bool {
    text.len() <= MAX_AGENT_PATH_BYTES
        && text.strip_prefix('/').is_some_and(|rest| {
            rest.split('/').all(valid_path_component) && !rest.chars().any(is_hidden_character) && !rest.chars().any(is_separator_lookalike)
        })
}


/// Windows absolute path `X:\` then components: ASCII only through the component allowlist (the single rule that also refuses every look-alike, hidden and control character), no `/`, no empty, dot-ending or space-ending component, no reserved device name, at most `MAX_AGENT_PATH_BYTES`; a drive root alone is admitted.
pub fn valid_windows_scan_path(text: &str) -> bool {
    text.len() <= MAX_AGENT_PATH_BYTES
        && match text.as_bytes() {
            [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => text
                .get(WINDOWS_DRIVE_PREFIX_BYTES..)
                .is_some_and(|rest| rest.is_empty() || rest.split('\\').all(valid_windows_component)),
            _ => false,
        }
}


fn valid_windows_component(component: &str) -> bool {
    !component.is_empty()
        && !component.ends_with(['.', ' '])
        && component
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || WINDOWS_COMPONENT_PUNCTUATION.contains(character))
        && !is_windows_device_name(component)
}


fn is_windows_device_name(component: &str) -> bool {
    component
        .split('.')
        .next()
        .is_some_and(|stem| WINDOWS_DEVICE_NAMES.contains(&stem.trim_end_matches(' ').to_ascii_lowercase().as_str()))
}


/// `/proc/sys/kernel/random/boot_id`: 36 characters, lowercase hex with `-` at positions 8, 13, 18 and 23.
pub fn valid_boot_id(text: &str) -> bool {
    text.len() == BOOT_ID_LENGTH
        && text.chars().enumerate().all(|(index, character)| {
            if BOOT_ID_DASHES.contains(&index) {
                character == '-'
            } else {
                character.is_ascii_digit() || ('a'..='f').contains(&character)
            }
        })
}


fn ascii_grammar(text: &str, maximum: usize, punctuation: &str) -> bool {
    (1..=maximum).contains(&text.len())
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || punctuation.contains(character))
}


fn starts_alphanumeric(text: &str) -> bool {
    text.chars().next().is_some_and(|first| first.is_ascii_alphanumeric())
}


/// `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`.
pub fn valid_session_id(text: &str) -> bool {
    ascii_grammar(text, MAX_SESSION_ID_BYTES, SESSION_ID_PUNCTUATION) && starts_alphanumeric(text)
}


/// `[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}`, a copy of the remote-shell reference grammar (pinned by a test there).
pub fn valid_shell_reference(text: &str) -> bool {
    ascii_grammar(text, MAX_REFERENCE_BYTES, REFERENCE_PUNCTUATION) && starts_alphanumeric(text)
}


/// The remote-shell subject grammar (pinned by a test there) with no leading dash.
pub fn valid_shell_subject(text: &str) -> bool {
    ascii_grammar(text, MAX_SUBJECT_BYTES, SUBJECT_PUNCTUATION) && !text.starts_with('-')
}


pub fn validate_approvers(requester: &str, approvers: &[String]) -> Result<(), ActionError> {
    if approvers.len() > MAX_SHELL_APPROVERS {
        Err(ActionError::ShellTooManyApprovers)
    } else {
        approvers.iter().enumerate().try_for_each(|(index, approver)| {
            if !valid_shell_subject(approver) {
                Err(ActionError::ShellApprover)
            } else if approver == requester {
                Err(ActionError::ShellApproverIsRequester)
            } else if approvers.iter().take(index).any(|earlier| earlier == approver) {
                Err(ActionError::ShellApproverDuplicate)
            } else {
                Ok(())
            }
        })
    }
}


/// `limits` is `(max_seconds, idle_seconds)`; a refusal names the field only.
pub fn validate_open_shell(
    session_id: &str,
    asset: &str,
    ticket: &str,
    requester: &str,
    approvers: &[String],
    limits: (u32, u32),
) -> Result<(), ActionError> {
    let (max_seconds, idle_seconds) = limits;
    if !valid_session_id(session_id) {
        Err(ActionError::ShellSessionId)
    } else if !valid_shell_reference(asset) {
        Err(ActionError::ShellAsset)
    } else if !valid_shell_reference(ticket) {
        Err(ActionError::ShellTicket)
    } else if !valid_shell_subject(requester) {
        Err(ActionError::ShellRequester)
    } else if !(1..=MAX_SHELL_SECONDS).contains(&max_seconds) {
        Err(ActionError::ShellMaxSeconds)
    } else if !(1..=MAX_SHELL_IDLE_SECONDS).contains(&idle_seconds) {
        Err(ActionError::ShellIdleSeconds)
    } else {
        validate_approvers(requester, approvers)
    }
}


/// Package, version, service, then settle time; `manager` picks the first two grammars. A refusal names the field only.
pub fn validate_deploy_package(
    manager: PackageManager,
    package: &str,
    version: &str,
    service: Option<&str>,
    settle_seconds: u32,
) -> Result<(), ActionError> {
    let (package_valid, version_valid) = match manager {
        PackageManager::Apt => (valid_apt_package(package), valid_apt_version(version)),
        PackageManager::Winget => (valid_winget_id(package), valid_winget_version(version)),
    };
    if !package_valid {
        Err(ActionError::DeployPackageName)
    } else if !version_valid {
        Err(ActionError::DeployVersion)
    } else if !service.is_none_or(valid_service_name) {
        Err(ActionError::DeployService)
    } else if settle_seconds > MAX_SETTLE_SECONDS {
        Err(ActionError::DeploySettleSeconds)
    } else {
        Ok(())
    }
}


/// `[a-z0-9][a-z0-9+.-]{1,63}`, never ending with `-`: apt-get reads `name-` as a removal.
pub fn valid_apt_package(text: &str) -> bool {
    (MIN_APT_PACKAGE_BYTES..=MAX_APT_PACKAGE_BYTES).contains(&text.len())
        && starts_alphanumeric(text)
        && !text.ends_with('-')
        && text
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || APT_PACKAGE_PUNCTUATION.contains(character))
}


/// `[0-9][A-Za-z0-9.+~:-]{0,63}`, never ending with `-` or `+`: apt-get reads a trailing sign as an action.
pub fn valid_apt_version(text: &str) -> bool {
    ascii_grammar(text, MAX_DEPLOY_VERSION_BYTES, APT_VERSION_PUNCTUATION)
        && text.starts_with(|first: char| first.is_ascii_digit())
        && !text.ends_with(['-', '+'])
}


/// Two to four dot-separated parts of `[A-Za-z0-9][A-Za-z0-9_+-]*`, at most `MAX_WINGET_ID_BYTES` in all.
pub fn valid_winget_id(text: &str) -> bool {
    text.len() <= MAX_WINGET_ID_BYTES
        && (MIN_WINGET_ID_PARTS..=MAX_WINGET_ID_PARTS).contains(&text.split('.').count())
        && text.split('.').all(valid_winget_id_part)
}


fn valid_winget_id_part(part: &str) -> bool {
    starts_alphanumeric(part)
        && part
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || WINGET_ID_PUNCTUATION.contains(character))
}


/// `[A-Za-z0-9][A-Za-z0-9._+-]{0,63}`, none of `FLOATING_VERSIONS`.
pub fn valid_winget_version(text: &str) -> bool {
    ascii_grammar(text, MAX_DEPLOY_VERSION_BYTES, WINGET_VERSION_PUNCTUATION)
        && starts_alphanumeric(text)
        && !FLOATING_VERSIONS.iter().any(|word| text.eq_ignore_ascii_case(word))
}


/// A systemd unit or a Windows service name: `[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}`.
pub fn valid_service_name(text: &str) -> bool {
    ascii_grammar(text, MAX_SERVICE_BYTES, SERVICE_PUNCTUATION) && starts_alphanumeric(text)
}
