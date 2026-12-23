use crate::error::CliError;
use crate::model::{Action, Command, KeyClass, PackageManager, PackageSelection, RebootPolicy, Verifier, RELEASE_SIGNATURE_BYTES};
use crate::sign::{memory_signer, new_nonce, sign_command};
use crate::types::FillFn;
use crate::verify::{action_name, verify_command};
use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{SigningKey, SECRET_KEY_LENGTH};
use std::io::{BufRead, Write};
use std::time::{Duration, SystemTimeError};
use tracing::{warn, Dispatch};
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const SIGN_USAGE: &str = "sign <seed-hex> <key-id> <class> <agent> <tenant> <sequence> <action> [parameter]";


/// Plain-text events to the given writer (stderr in the example), so refusals and clock warnings are visible.
pub fn log_dispatch(writer: BoxMakeWriter) -> Dispatch {
    Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(writer).finish())
}


pub const COMMAND_LIFETIME_SECONDS: u64 = 60;


/// A clock before the epoch is logged and read as 0, which refuses every command (issued in the future).
pub fn seconds_since_epoch(elapsed: Result<Duration, SystemTimeError>) -> u64 {
    elapsed.map_or_else(
        |error| {
            warn!(error = %error, "system clock is before the Unix epoch, treating it as 0");
            0
        },
        |duration| duration.as_secs(),
    )
}


/// Writes `seed <hex>` and `public <hex>` for a fresh random key.
pub fn write_keypair<Output: Write>(fill: FillFn, out: &mut Output) -> Result<(), CliError> {
    let mut seed = [0; SECRET_KEY_LENGTH];
    fill(&mut seed)?;
    let public = SigningKey::from_bytes(&seed).verifying_key();
    writeln!(out, "seed {}", HEXLOWER.encode(&seed))?;
    writeln!(out, "public {}", HEXLOWER.encode(&public.to_bytes()))?;
    Ok(())
}


pub fn parse_action(name: &str, parameter: Option<&str>) -> Result<Action, CliError> {
    let text = parameter.map_or_else(String::new, str::to_owned);
    match name {
        "ping" => Ok(Action::Ping),
        "collect_status" => Ok(Action::CollectStatus),
        "isolate" => Ok(Action::Isolate),
        "uninstall" => Ok(Action::Uninstall),
        "run_script" => Ok(Action::RunScript { script: text }),
        "update" => parse_update(&text),
        "change_policy" => parse_change_policy(&text),
        "install_updates" => parse_install_updates(&text),
        "reboot" => parse_reboot(&text),
        "open_shell" => parse_open_shell(&text),
        "kill" => parse_kill(&text),
        "stop" => Ok(Action::Stop {
            resume_after_seconds: u32::try_from(parse_digits(&text)?).map_err(|_| CliError::Number)?,
        }),
        "quarantine" => parse_quarantine(&text),
        "restore_quarantine" => parse_restore_quarantine(&text),
        "scan" => Ok(Action::Scan { path: text }),
        "open_desktop" => parse_open_desktop(&text),
        "av_scan" => Ok(Action::AvScan { path: text }),
        "deploy_package" => parse_deploy_package(&text),
        other => Err(CliError::UnknownAction(other.to_owned())),
    }
}


/// ASCII digits only (no sign, no space); an overflow is `Number` too.
pub fn parse_digits(text: &str) -> Result<u64, CliError> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        text.parse().map_err(|_| CliError::Number)
    } else {
        Err(CliError::Number)
    }
}


/// `<version>,<sha256>,<size>,<signature-hex>`: the signature is 128 lowercase hex characters, the other fields are checked at sign.
pub fn parse_update(text: &str) -> Result<Action, CliError> {
    match text.split(',').collect::<Vec<&str>>().as_slice() {
        [version, sha256, size, signature] => Ok(Action::Update {
            version: (*version).to_owned(),
            sha256: (*sha256).to_owned(),
            size: parse_digits(size)?,
            release_signature: <[u8; RELEASE_SIGNATURE_BYTES]>::try_from(HEXLOWER.decode(signature.as_bytes())?.as_slice())
                .map_err(|_| CliError::Parameter("update signature must be 64 bytes"))?,
        }),
        _ => Err(CliError::Parameter("update takes <version>,<sha256>,<size>,<signature-hex>")),
    }
}


/// `<version>,<policy>`: the policy is everything after the first comma, so commas stay literal; it is percent-decoded (`%0A` is a newline, `%25` a `%`, `%2C` a comma).
pub fn parse_change_policy(text: &str) -> Result<Action, CliError> {
    let (version, policy) = text
        .split_once(',')
        .ok_or(CliError::Parameter("change_policy takes <version>,<policy>"))?;
    Ok(Action::ChangePolicy {
        version: parse_digits(version)?,
        policy: percent_decode(policy)?,
    })
}


/// Every `%` must be followed by two hexadecimal digits; the result must be UTF-8.
pub fn percent_decode(text: &str) -> Result<String, CliError> {
    let mut segments = text.split('%');
    let head = segments.next().map_or_else(Vec::new, |first| first.as_bytes().to_vec());
    let bytes = segments.try_fold(head, |mut decoded, segment| {
        let (code, rest) = segment.split_at_checked(PERCENT_DIGITS).ok_or(CliError::Percent)?;
        decoded.extend(HEXLOWER_PERMISSIVE.decode(code.as_bytes())?);
        decoded.extend_from_slice(rest.as_bytes());
        Ok::<Vec<u8>, CliError>(decoded)
    })?;
    String::from_utf8(bytes).map_err(|_| CliError::Percent)
}


pub const PERCENT_DIGITS: usize = 2;


/// `<sha256>,<size>,<path>`; the path is last and taken whole.
pub fn parse_quarantine(text: &str) -> Result<Action, CliError> {
    match text.splitn(QUARANTINE_FIELDS, ',').collect::<Vec<&str>>().as_slice() {
        [sha256, size, path] => Ok(Action::Quarantine {
            path: (*path).to_owned(),
            sha256: (*sha256).to_owned(),
            size: parse_digits(size)?,
        }),
        _ => Err(CliError::Parameter("quarantine takes <sha256>,<size>,<path>")),
    }
}


/// `<entry>,<sha256>`.
pub fn parse_restore_quarantine(text: &str) -> Result<Action, CliError> {
    match text.split(',').collect::<Vec<&str>>().as_slice() {
        [entry, sha256] => Ok(Action::RestoreQuarantine {
            entry: parse_digits(entry)?,
            sha256: (*sha256).to_owned(),
        }),
        _ => Err(CliError::Parameter("restore_quarantine takes <entry>,<sha256>")),
    }
}


pub const QUARANTINE_FIELDS: usize = 3;


/// `<pid>,<start-ticks>,<boot-id>`.
pub fn parse_kill(text: &str) -> Result<Action, CliError> {
    match text.split(',').collect::<Vec<&str>>().as_slice() {
        [process_id, start_ticks, boot_id] => Ok(Action::Kill {
            process_id: process_id.parse().map_err(|_| CliError::Number)?,
            start_ticks: start_ticks.parse().map_err(|_| CliError::Number)?,
            boot_id: (*boot_id).to_owned(),
        }),
        _ => Err(CliError::Parameter("kill takes <pid>,<start-ticks>,<boot-id>")),
    }
}


/// `<never|in_window|required>` or `<policy>=<package>,<package>`; no package list means every allowed update.
pub fn parse_install_updates(text: &str) -> Result<Action, CliError> {
    let (policy, list) = text.split_once('=').map_or((text, None), |(policy, list)| (policy, Some(list)));
    let reboot = match policy {
        "never" => Ok(RebootPolicy::Never),
        "in_window" => Ok(RebootPolicy::InWindow),
        "required" => Ok(RebootPolicy::Required),
        _ => Err(CliError::Parameter("reboot policy must be never, in_window or required")),
    }?;
    let packages = list.map_or(PackageSelection::AllAllowed, |names| {
        PackageSelection::Named(names.split(',').map(str::to_owned).collect())
    });
    Ok(Action::InstallUpdates { packages, reboot })
}


/// `<true|false>,<deadline-seconds>`.
pub fn parse_reboot(text: &str) -> Result<Action, CliError> {
    let (prompt, deadline) = text.split_once(',').ok_or(CliError::Parameter("reboot takes <true|false>,<deadline>"))?;
    Ok(Action::Reboot {
        prompt_user: prompt.parse().map_err(|_| CliError::Parameter("reboot prompt must be true or false"))?,
        deadline: parse_sequence(deadline)?,
    })
}


/// `<session>,<asset>,<ticket>,<requester>,<max-seconds>,<idle-seconds>[,<approver>...]`.
pub fn parse_open_shell(text: &str) -> Result<Action, CliError> {
    match text.split(',').collect::<Vec<&str>>().as_slice() {
        [session_id, asset, ticket, requester, max_seconds, idle_seconds, approvers @ ..] => Ok(Action::OpenShell {
            session_id: (*session_id).to_owned(),
            asset: (*asset).to_owned(),
            ticket: (*ticket).to_owned(),
            requester: (*requester).to_owned(),
            approvers: approvers.iter().map(|approver| (*approver).to_owned()).collect(),
            max_seconds: max_seconds.parse().map_err(|_| CliError::Number)?,
            idle_seconds: idle_seconds.parse().map_err(|_| CliError::Number)?,
        }),
        _ => Err(CliError::Parameter(
            "open_shell takes <session>,<asset>,<ticket>,<requester>,<max>,<idle>[,<approver>...]",
        )),
    }
}


/// `<session>,<requester>,<max-seconds>`.
pub fn parse_open_desktop(text: &str) -> Result<Action, CliError> {
    match text.split(',').collect::<Vec<&str>>().as_slice() {
        [session_id, requester, max_seconds] => Ok(Action::OpenDesktop {
            session_id: (*session_id).to_owned(),
            requester: (*requester).to_owned(),
            max_seconds: u32::try_from(parse_digits(max_seconds)?).map_err(|_| CliError::Number)?,
        }),
        _ => Err(CliError::Parameter("open_desktop takes <session>,<requester>,<max-seconds>")),
    }
}


/// `<apt|winget>,<package>,<version>,<service or ->,<settle-seconds>`; `-` means no service.
pub fn parse_deploy_package(text: &str) -> Result<Action, CliError> {
    match text.split(',').collect::<Vec<&str>>().as_slice() {
        [manager, package, version, service, settle_seconds] => Ok(Action::DeployPackage {
            manager: parse_package_manager(manager)?,
            package: (*package).to_owned(),
            version: (*version).to_owned(),
            service: (*service != "-").then(|| (*service).to_owned()),
            settle_seconds: u32::try_from(parse_digits(settle_seconds)?).map_err(|_| CliError::Number)?,
        }),
        _ => Err(CliError::Parameter(
            "deploy_package takes <apt|winget>,<package>,<version>,<service or ->,<settle-seconds>",
        )),
    }
}


pub fn parse_package_manager(text: &str) -> Result<PackageManager, CliError> {
    match text {
        "apt" => Ok(PackageManager::Apt),
        "winget" => Ok(PackageManager::Winget),
        _ => Err(CliError::Parameter("package manager must be apt or winget")),
    }
}


pub fn parse_class(text: &str) -> Result<KeyClass, CliError> {
    match text {
        "routine" => Ok(KeyClass::Routine),
        "sensitive" => Ok(KeyClass::Sensitive),
        other => Err(CliError::Class(other.to_owned())),
    }
}


pub fn parse_sequence(text: &str) -> Result<u64, CliError> {
    text.parse().map_err(|_| CliError::Number)
}


pub fn signing_key_from(seed_hex: &str) -> Result<SigningKey, CliError> {
    let seed = <[u8; SECRET_KEY_LENGTH]>::try_from(HEXLOWER.decode(seed_hex.as_bytes())?.as_slice()).map_err(|_| CliError::Seed)?;
    Ok(SigningKey::from_bytes(&seed))
}


/// Writes the signed envelope as one hexadecimal line.
pub fn write_signed<Output: Write>(args: &[&str], now: u64, fill: FillFn, out: &mut Output) -> Result<(), CliError> {
    match args {
        [seed, key_id, class, agent_id, tenant, sequence, action] | [seed, key_id, class, agent_id, tenant, sequence, action, _] => {
            let command = Command {
                key_id: (*key_id).to_owned(),
                key_class: parse_class(class)?,
                agent_id: (*agent_id).to_owned(),
                tenant: (*tenant).to_owned(),
                issued_at: now,
                expires_at: now + COMMAND_LIFETIME_SECONDS,
                sequence: parse_sequence(sequence)?,
                nonce: new_nonce(fill)?,
                action: parse_action(action, args.get(SIGN_PARAMETER_INDEX).copied())?,
            };
            let envelope = sign_command(&command, key_id, &memory_signer(signing_key_from(seed)?))?;
            writeln!(out, "{}", HEXLOWER.encode(&envelope))?;
            Ok(())
        }
        _ => Err(CliError::Usage(SIGN_USAGE)),
    }
}


pub const SIGN_PARAMETER_INDEX: usize = 7;


/// One hexadecimal envelope per line in; `accepted <action>` or `refused <reason>` per line out, flushed so a peer can read it live.
pub fn verify_session<Input: BufRead, Output: Write>(
    verifier: &Verifier,
    input: Input,
    out: &mut Output,
    clock: fn() -> u64,
) -> Result<(), CliError> {
    input.lines().try_for_each(|line| {
        let verdict = match HEXLOWER.decode(line?.trim().as_bytes()) {
            Ok(bytes) => match verify_command(verifier, &bytes, clock()) {
                Ok(command) => format!("accepted {}", action_name(&command.action)),
                Err(refusal) => format!("refused {refusal}"),
            },
            Err(error) => format!("refused not hexadecimal: {error}"),
        };
        writeln!(out, "{verdict}")?;
        Ok(out.flush()?)
    })
}
