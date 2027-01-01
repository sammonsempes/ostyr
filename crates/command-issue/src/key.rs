use crate::error::{KeyRefusal, PairError};
use crate::limits::{
    AV_SCAN_ACTIONS, DEPLOY_ACTIONS, DESKTOP_ACTIONS, ISSUE_LIFETIME_SECONDS, LIFETIME_SECONDS, POLICY_ACTIONS, RELEASE_ACTIONS, ROUTINE_ACTIONS,
    SEED_BYTES, SEED_HEX_BYTES, SEED_READ_CAPACITY, SEED_READ_LIMIT, SHELL_ACTIONS,
};
use agent_command::model::{KeyClass, TrustedKeys};
use arc_swap::ArcSwap;
use core_config::secret_file::open_secret;
use data_encoding::HEXLOWER;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;


/// A signing pair (one per role); `SigningKey` prints only its public key in `Debug` and wipes itself on drop.
#[derive(Debug, Clone)]
pub struct Pair {
    pub key_id: String,
    pub public_key: VerifyingKey,
    pub signing_key: SigningKey,
}


/// The dates of a listed key that refuse it now, every other check passed; no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfDates {
    pub refusal: KeyRefusal,
    pub not_before: u64,
    pub not_after: u64,
}


/// A pair that passed every check but, when `out_of_dates` is set, the two on its dates: the caller says it, and `check_key` refuses each use.
#[derive(Debug, Clone)]
pub struct LoadedPair {
    pub pair: Pair,
    pub out_of_dates: Option<OutOfDates>,
}


/// The slot a pair fills: the routine pair signs ping and collect_status, the release pair update, the policy pair change_policy, the desktop pair open_desktop, the shell pair open_shell, the deploy pair deploy_package, the scan pair av_scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Routine,
    Release,
    Policy,
    Desktop,
    Shell,
    Deploy,
    AvScan,
}


/// The setting that names the seed file of the slot.
impl fmt::Display for Role {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Role::Routine => "commands.routine_seed_file",
            Role::Release => "commands.release_seed_file",
            Role::Policy => "commands.policy_seed_file",
            Role::Desktop => "commands.desktop_seed_file",
            Role::Shell => "commands.shell_seed_file",
            Role::Deploy => "commands.deploy_seed_file",
            Role::AvScan => "commands.av_scan_seed_file",
        })
    }
}


pub fn class_of(role: Role) -> KeyClass {
    match role {
        Role::Routine => KeyClass::Routine,
        Role::Release | Role::Policy | Role::Desktop | Role::Shell | Role::Deploy | Role::AvScan => KeyClass::Sensitive,
    }
}


pub fn lifetime_of(role: Role) -> u64 {
    match role {
        Role::Routine => LIFETIME_SECONDS,
        Role::Release | Role::Policy | Role::Desktop | Role::Shell | Role::Deploy | Role::AvScan => ISSUE_LIFETIME_SECONDS,
    }
}


pub fn scope_of(role: Role) -> BTreeSet<String> {
    let names: &[&str] = match role {
        Role::Routine => &ROUTINE_ACTIONS,
        Role::Release => &RELEASE_ACTIONS,
        Role::Policy => &POLICY_ACTIONS,
        Role::Desktop => &DESKTOP_ACTIONS,
        Role::Shell => &SHELL_ACTIONS,
        Role::Deploy => &DEPLOY_ACTIONS,
        Role::AvScan => &AV_SCAN_ACTIONS,
    };
    names.iter().map(|name| (*name).to_owned()).collect()
}


/// The seed's public key, the role's class and exact scope, not revoked, THEN the two dates: a time refusal means every other check passed.
pub fn check_key(keys: &TrustedKeys, pair: &Pair, now: u64, role: Role) -> Result<(), KeyRefusal> {
    let key = keys.keys.get(&pair.key_id).ok_or(KeyRefusal::UnknownKey)?;
    let scope = scope_of(role);
    if key.public_key != pair.public_key {
        Err(KeyRefusal::PublicKeyMismatch)
    } else if key.class != class_of(role) {
        Err(KeyRefusal::WrongClass)
    } else if key.actions.as_ref() != Some(&scope) {
        Err(KeyRefusal::WrongScope)
    } else if key.revoked {
        Err(KeyRefusal::Revoked)
    } else if key.not_before > now {
        Err(KeyRefusal::NotYetValid)
    } else if now.checked_add(lifetime_of(role)).is_none_or(|end| end > key.not_after) {
        Err(KeyRefusal::ExpiresTooSoon)
    } else {
        Ok(())
    }
}


/// At most `SEED_READ_LIMIT` bytes, exactly 64 lowercase hex characters and an optional newline.
pub fn decode_seed(source: &mut dyn Read, role: Role) -> Result<Zeroizing<[u8; SEED_BYTES]>, PairError> {
    let mut text = Zeroizing::new(Vec::with_capacity(SEED_READ_CAPACITY));
    Read::take(&mut *source, SEED_READ_LIMIT)
        .read_to_end(&mut text)
        .map_err(|error| PairError::Read(role, error))?;
    let hex = text.strip_suffix(b"\n").unwrap_or(text.as_slice());
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    if hex.len() == SEED_HEX_BYTES {
        HEXLOWER.decode_mut(hex, &mut *seed).map_err(|_partial| PairError::Format(role))?;
        Ok(seed)
    } else {
        Err(PairError::Format(role))
    }
}


/// The seed file is opened through `open_secret` (regular, owned by the service or root, no group or other bit) and read from that handle.
pub fn read_seed(path: &Path, role: Role) -> Result<Zeroizing<[u8; SEED_BYTES]>, PairError> {
    let mut file = open_secret(path).map_err(|error| PairError::Open(role, error))?;
    decode_seed(&mut file, role)
}


/// The two refusals of time are given back with the dates of the key; any other refusal is an error.
pub fn dates_or_refusal(keys: &TrustedKeys, key_id: &str, refusal: KeyRefusal) -> Result<OutOfDates, KeyRefusal> {
    match refusal {
        KeyRefusal::NotYetValid | KeyRefusal::ExpiresTooSoon => keys.keys.get(key_id).ok_or(KeyRefusal::UnknownKey).map(|key| OutOfDates {
            refusal,
            not_before: key.not_before,
            not_after: key.not_after,
        }),
        _other => Err(refusal),
    }
}


/// Loads a key whose only fault is its dates; every other refusal is an error.
pub fn load_pair(seed_file: &Path, key_id: &str, keys: &TrustedKeys, now: u64, role: Role) -> Result<LoadedPair, PairError> {
    let seed = read_seed(seed_file, role)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let pair = Pair {
        key_id: key_id.to_owned(),
        public_key: signing_key.verifying_key(),
        signing_key,
    };
    let out_of_dates = check_key(keys, &pair, now, role)
        .err()
        .map(|refusal| dates_or_refusal(keys, key_id, refusal))
        .transpose()
        .map_err(PairError::Key)?;
    Ok(LoadedPair { pair, out_of_dates })
}


/// Reads the seed again and swaps the pair when `load_pair` accepts it, out of its dates included (given back); on a refusal the old pair stays.
pub fn swap_pair(
    holder: &ArcSwap<Pair>,
    seed_file: &Path,
    key_id: &str,
    keys: &TrustedKeys,
    now: u64,
    role: Role,
) -> Result<Option<OutOfDates>, PairError> {
    let LoadedPair { pair, out_of_dates } = load_pair(seed_file, key_id, keys, now, role)?;
    holder.store(Arc::new(pair));
    Ok(out_of_dates)
}


/// The reloadable state of the pair: the key id and the public key, never the seed.
pub fn pair_state(pair: &Pair) -> Vec<(String, String)> {
    vec![
        ("commands.key_id".to_owned(), pair.key_id.clone()),
        ("commands.public_key".to_owned(), HEXLOWER.encode(&pair.public_key.to_bytes())),
    ]
}
