use crate::action::validate_action;
use crate::codec::{decode_exact, signing_message};
use crate::error::{CommandError, StoreError};
use crate::model::{
    Action, Command, Envelope, KeyClass, ResetMemory, Sequences, TrustedKey, TrustedKeys, Verifier, CLOCK_SKEW_SECONDS, EXCLUSIVE_ACTIONS,
    MAX_ADOPTED_SEQUENCE, MAX_LIFETIME_SECONDS, MAX_SEQUENCE_ADVANCE,
};
use crate::store::{check_state_private, file_saver, load_sequences};
use crate::types::SaveFn;
use core_config::reload::{current_config, ReloadEngine};
use ed25519_dalek::{Signature, SIGNATURE_LENGTH};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use tracing::warn;


/// The state file must be private; a corrupt store stops the agent; an absent one floors `issued_at` (see `floor_after_open`).
pub fn open_verifier(
    agent_id: &str,
    tenant: &str,
    keys: Arc<ReloadEngine<TrustedKeys>>,
    state_file: &Path,
    memory: &Arc<ResetMemory>,
    now: u64,
) -> Result<Verifier, StoreError> {
    check_state_private(state_file)?;
    Ok(open_verifier_with(
        agent_id,
        tenant,
        keys,
        load_sequences(state_file)?,
        memory,
        now,
        file_saver(state_file.to_path_buf()),
    ))
}


/// `loaded` is the sequences and whether the file was absent, as `load_sequences` returns them.
pub fn open_verifier_with(
    agent_id: &str,
    tenant: &str,
    keys: Arc<ReloadEngine<TrustedKeys>>,
    loaded: (Sequences, bool),
    memory: &Arc<ResetMemory>,
    now: u64,
    save: Box<SaveFn>,
) -> Verifier {
    let (stored, absent) = loaded;
    let issued_floor = floor_after_open(absent, stored.floor, memory, now);
    let last_sequences = Sequences {
        floor: issued_floor,
        ..stored
    };
    Verifier {
        agent_id: agent_id.to_owned(),
        tenant: tenant.to_owned(),
        keys,
        last_sequences: Mutex::new(last_sequences),
        issued_floor,
        absent,
        memory: Arc::clone(memory),
        save,
    }
}


/// Present state: the stored floor, no log. Absent: the later of one past (the process's first open plus the skew) and one past the newest accepted `issued_at`; one WARN per new floor, no value.
pub fn floor_after_open(absent: bool, stored_floor: u64, memory: &ResetMemory, now: u64) -> u64 {
    let mut state = memory.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let first_open = *state.first_open.get_or_insert(now);
    if absent {
        let after_start = first_open.saturating_add(CLOCK_SKEW_SECONDS).saturating_add(1);
        let after_accepted = state.accepted_max.unwrap_or(0).saturating_add(1);
        let floor = after_start.max(after_accepted);
        if state.logged_floor != Some(floor) {
            state.logged_floor = Some(floor);
            warn!("verifier state absent, commands issued before the floor are refused");
        }
        floor
    } else {
        stored_floor
    }
}


/// Raises the newest accepted `issued_at` and the saved sequence of the class; called under the sequence lock, after the save.
pub fn note_accepted(memory: &ResetMemory, issued_at: u64, class: KeyClass, sequence: u64) {
    let mut state = memory.inner.lock().unwrap_or_else(PoisonError::into_inner);
    state.accepted_max = Some(state.accepted_max.map_or(issued_at, |newest| newest.max(issued_at)));
    match class {
        KeyClass::Routine => state.accepted_sequences.routine = Some(sequence),
        KeyClass::Sensitive => state.accepted_sequences.sensitive = Some(sequence),
    }
}


/// The sequence this process last saved for the class, if any.
pub fn remembered_sequence(memory: &ResetMemory, class: KeyClass) -> Option<u64> {
    let state = memory.inner.lock().unwrap_or_else(PoisonError::into_inner);
    match class {
        KeyClass::Routine => state.accepted_sequences.routine,
        KeyClass::Sensitive => state.accepted_sequences.sensitive,
    }
}


pub fn class_name(class: KeyClass) -> &'static str {
    match class {
        KeyClass::Routine => "routine",
        KeyClass::Sensitive => "sensitive",
    }
}


/// An adopting order may reach `MAX_ADOPTED_SEQUENCE`; every other order stays within `MAX_SEQUENCE_ADVANCE` of the previous one.
pub fn within_advance(sequence: u64, previous: u64, adopting: bool) -> bool {
    if adopting {
        sequence <= MAX_ADOPTED_SEQUENCE
    } else {
        sequence - previous <= MAX_SEQUENCE_ADVANCE
    }
}


pub fn action_is_sensitive(action: &Action) -> bool {
    match action {
        Action::Ping | Action::CollectStatus => false,
        Action::Isolate
        | Action::Kill { .. }
        | Action::RunScript { .. }
        | Action::Update { .. }
        | Action::Uninstall
        | Action::ChangePolicy { .. }
        | Action::InstallUpdates { .. }
        | Action::Reboot { .. }
        | Action::OpenShell { .. }
        | Action::Stop { .. }
        | Action::Quarantine { .. }
        | Action::RestoreQuarantine { .. }
        | Action::Scan { .. }
        | Action::OpenDesktop { .. }
        | Action::AvScan { .. }
        | Action::DeployPackage { .. } => true,
    }
}


pub fn action_name(action: &Action) -> &'static str {
    match action {
        Action::Ping => "ping",
        Action::CollectStatus => "collect_status",
        Action::Isolate => "isolate",
        Action::Kill { .. } => "kill",
        Action::RunScript { .. } => "run_script",
        Action::Update { .. } => "update",
        Action::Uninstall => "uninstall",
        Action::ChangePolicy { .. } => "change_policy",
        Action::InstallUpdates { .. } => "install_updates",
        Action::Reboot { .. } => "reboot",
        Action::OpenShell { .. } => "open_shell",
        Action::Stop { .. } => "stop",
        Action::Quarantine { .. } => "quarantine",
        Action::RestoreQuarantine { .. } => "restore_quarantine",
        Action::Scan { .. } => "scan",
        Action::OpenDesktop { .. } => "open_desktop",
        Action::AvScan { .. } => "av_scan",
        Action::DeployPackage { .. } => "deploy_package",
    }
}


pub fn check_key(key: &TrustedKey, now: u64) -> Result<(), CommandError> {
    if key.revoked {
        Err(CommandError::KeyRevoked)
    } else if now < key.not_before || now > key.not_after {
        Err(CommandError::KeyOutsideValidity)
    } else {
        Ok(())
    }
}


pub fn check_signature(key: &TrustedKey, envelope: &Envelope) -> Result<(), CommandError> {
    check_detached(key, &signing_message(&envelope.command), &envelope.signature)
}


/// `verify_strict` of `signature` over exactly `message`; the command context is the caller's business.
pub fn check_detached(key: &TrustedKey, message: &[u8], signature: &[u8]) -> Result<(), CommandError> {
    let bytes = <[u8; SIGNATURE_LENGTH]>::try_from(signature).map_err(|_| CommandError::BadSignature)?;
    key.public_key
        .verify_strict(message, &Signature::from_bytes(&bytes))
        .map_err(|_| CommandError::BadSignature)
}


pub fn check_binding(key_id: &str, key: &TrustedKey, command: &Command) -> Result<(), CommandError> {
    if command.key_id != key_id {
        Err(CommandError::KeyIdMismatch)
    } else if command.key_class != key.class {
        Err(CommandError::KeyClassMismatch)
    } else {
        Ok(())
    }
}


pub fn check_target(verifier: &Verifier, command: &Command) -> Result<(), CommandError> {
    if command.agent_id != verifier.agent_id {
        Err(CommandError::WrongAgent)
    } else if command.tenant != verifier.tenant {
        Err(CommandError::WrongTenant)
    } else {
        Ok(())
    }
}


pub fn check_times(command: &Command, now: u64) -> Result<(), CommandError> {
    if command.expires_at <= command.issued_at {
        Err(CommandError::InvalidLifetime)
    } else if command.expires_at - command.issued_at > MAX_LIFETIME_SECONDS {
        Err(CommandError::LifetimeTooLong)
    } else if now >= command.expires_at {
        Err(CommandError::Expired)
    } else if command.issued_at > now.saturating_add(CLOCK_SKEW_SECONDS) {
        Err(CommandError::IssuedInFuture)
    } else {
        Ok(())
    }
}


pub fn check_floor(verifier: &Verifier, command: &Command) -> Result<(), CommandError> {
    if command.issued_at < verifier.issued_floor {
        Err(CommandError::IssuedBeforeStateReset)
    } else {
        Ok(())
    }
}


pub fn check_class(class: KeyClass, action: &Action) -> Result<(), CommandError> {
    if action_is_sensitive(action) && class != KeyClass::Sensitive {
        Err(CommandError::SensitiveActionNeedsSensitiveKey)
    } else {
        Ok(())
    }
}


pub fn check_scope(key: &TrustedKey, action: &Action, exclusive: &[&str]) -> Result<(), CommandError> {
    let kind = action_name(action);
    let in_scope = match &key.actions {
        Some(scope) => scope.contains(kind) && (scope.len() == 1 || !exclusive.contains(&kind)),
        None => !exclusive.contains(&kind),
    };
    if in_scope {
        Ok(())
    } else {
        Err(CommandError::ActionOutOfScope(kind))
    }
}


/// Runs again under the sequence lock against the current keys: a reload that revoked, replaced or narrowed the key refuses the command.
pub fn recheck_signer(verifier: &Verifier, first: &TrustedKey, command: &Command, now: u64, exclusive: &[&str]) -> Result<(), CommandError> {
    let keys = current_config(&verifier.keys);
    let key = keys.keys.get(&command.key_id).ok_or(CommandError::UnknownKey)?;
    check_key(key, now)?;
    if key.public_key != first.public_key {
        Err(CommandError::BadSignature)
    } else {
        check_binding(&command.key_id, key, command)?;
        check_class(key.class, &command.action)?;
        check_scope(key, &command.action, exclusive)
    }
}


/// The lock is held from the re-check and the comparison to the durable save; a failed save leaves the sequences unaccepted.
pub fn accept_sequence(verifier: &Verifier, first: &TrustedKey, command: &Command, now: u64, exclusive: &[&str]) -> Result<(), CommandError> {
    let mut last = verifier.last_sequences.lock().unwrap_or_else(PoisonError::into_inner);
    recheck_signer(verifier, first, command, now, exclusive)?;
    let class = first.class;
    let sequence = command.sequence;
    let remembered = remembered_sequence(&verifier.memory, class);
    let adopting = verifier.absent && remembered.is_none();
    let stored = match class {
        KeyClass::Routine => last.routine,
        KeyClass::Sensitive => last.sensitive,
    };
    let previous = stored.max(remembered.unwrap_or(0));
    if sequence <= previous {
        Err(CommandError::ReplayedSequence)
    } else if !within_advance(sequence, previous, adopting) {
        Err(CommandError::SequenceJump)
    } else {
        let advanced = match class {
            KeyClass::Routine => Sequences { routine: sequence, ..*last },
            KeyClass::Sensitive => Sequences {
                sensitive: sequence,
                ..*last
            },
        };
        (verifier.save)(&advanced).map_err(CommandError::Store)?;
        *last = advanced;
        note_accepted(&verifier.memory, command.issued_at, class, sequence);
        let adopted = adopting && sequence - previous > MAX_SEQUENCE_ADVANCE;
        let name = class_name(class);
        if adopted {
            warn!(class = name, "sequence adopted after state loss");
        }
        Ok(())
    }
}


/// `exclusive` and `between` are injected for tests; `between` runs after the checks and before the sequence lock.
pub fn check_with(verifier: &Verifier, bytes: &[u8], now: u64, exclusive: &[&str], between: &dyn Fn(&Verifier)) -> Result<Command, CommandError> {
    let envelope: Envelope = decode_exact(bytes)?;
    let keys = current_config(&verifier.keys);
    let key = keys.keys.get(&envelope.key_id).ok_or(CommandError::UnknownKey)?;
    check_key(key, now)?;
    check_signature(key, &envelope)?;
    let command: Command = decode_exact(&envelope.command)?;
    check_binding(&envelope.key_id, key, &command)?;
    check_target(verifier, &command)?;
    check_times(&command, now)?;
    check_floor(verifier, &command)?;
    validate_action(&command.action)?;
    check_class(key.class, &command.action)?;
    check_scope(key, &command.action, exclusive)?;
    between(verifier);
    accept_sequence(verifier, key, &command, now, exclusive)?;
    Ok(command)
}


/// The signature is verified over the received bytes before the command is decoded.
pub fn check(verifier: &Verifier, bytes: &[u8], now: u64) -> Result<Command, CommandError> {
    check_with(verifier, bytes, now, EXCLUSIVE_ACTIONS, &|_| {})
}


/// Fails closed; the refusal is logged with its reason only, never with the command.
pub fn verify_command(verifier: &Verifier, bytes: &[u8], now: u64) -> Result<Command, CommandError> {
    check(verifier, bytes, now).inspect_err(|refusal| warn!(reason = %refusal, "command refused"))
}
