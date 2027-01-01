use crate::config::{anonymous_limit, api_config, forwarders, roles_file, webauthn_file};
use crate::error::StartupError;
use crate::model::{ApiConfig, ApiIdentity, ApiSettings, ApiState, Bound, ListenerSetup, PreparedAudit, PreparedKey, Rewatch, Sockets, Watching};
use crate::oidc::{fingerprint_salt, load_oidc};
use crate::passkey::{clear_passwordless, load_webauthn};
use crate::previous::{record_entry, record_previous, retire_previous, write_previous_key, PREVIOUS_KEY_SAVED};
use crate::server::{bind_socket, check_transport, load_tls, retire_socket, spawn_generation, DRAIN_TIMEOUT};
use crate::state::{
    check_store_key, clear_store_cache, lock_auth, previous_key_path, read_catalog_digested, read_configured_key, read_configured_list,
    unopened_secrets, uses_compromised_list, uses_key_file,
};
use crate::types::{LogLevelHandle, PendingAudit, PendingKey, PendingSockets, ServerHandle, SharedState, WatchGuard};
use axum_server::tls_rustls::RustlsConfig;
use core_audit::log::{append_declared, open_file_log};
use core_audit::model::{NewEntry, Outcome};
use core_auth::error::AuthError;
use core_auth::model::Account;
use core_auth::oidc::EXTERNAL_PASSWORD_HASH;
use core_auth::rbac::valid_name;
use core_auth::secretbox::{open_secret, seal_secret};
use core_auth::service::State;
use core_auth::session::revoke_user_sessions;
use core_auth::store::{load_store, load_store_file, read_store_locked, update_store_file};
use core_auth::types::{AccountMap, CredentialMap, RandomFn, RoleCatalog, RoleSet, StoreKey};
use core_config::error::ConfigError;
use core_config::load::load_module;
use core_config::model::ModuleConfig;
use core_config::reload::{module_state, open_engine, reload_entry, ReloadContext, ReloadEngine, Subscriber, RELOAD_DECLARED_KEYS};
use core_config::secret_file::open_secret as open_secret_file;
use core_config::types::{BoxError, ConfigState, LoaderFn, SharedAuditFn};
use core_config::watch::watch_files;
use data_encoding::HEXLOWER;
use same_file::Handle;
use secrecy::{ExposeSecret, SecretSlice};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;


pub const RELOAD_DEBOUNCE: Duration = Duration::from_millis(500);


pub const RELOAD_ACTOR: &str = "core-api";


pub const RELOAD_REQUEST_ID: &str = "reload";


pub const FINGERPRINT_TLS_CERTIFICATE: &str = "file.tls_certificate";


pub const FINGERPRINT_TLS_KEY: &str = "file.tls_key";


pub const FINGERPRINT_COMPROMISED: &str = "file.compromised_list";


pub const FINGERPRINT_OIDC: &str = "file.oidc";


pub const FINGERPRINT_WEBAUTHN: &str = "file.webauthn";


pub const MAX_REPORTED_ROLES: usize = 16;


pub const FINGERPRINT_ROLES: &str = "file.roles";


pub const FINGERPRINT_KEY: &str = "file.key_file";


/// The state a configuration reports once its key rotation failed, so the next reload sees a change and retries.
pub const KEY_ROTATION_FAILED: &str = "rotation_failed";


pub fn content_digest(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}


/// A digest of the key keyed by the per-process salt, so the audit diff shows that it changed without a way to recompute it.
pub fn key_fingerprint(key: &StoreKey) -> Result<String, StartupError> {
    let salt = fingerprint_salt()?;
    Ok(content_digest(&[salt.as_slice(), b"key", key.expose_secret()].concat()))
}


/// Reads and checks every file the configuration points at, so a swap can no longer fail; each digest is of the bytes that were parsed.
pub fn build_settings(module: ModuleConfig) -> Result<ApiSettings, StartupError> {
    let config = api_config(&module)?;
    let trusted = forwarders(&module)?;
    let anonymous = anonymous_limit(&module)?;
    check_transport(config.address, config.tls.as_ref())?;
    let loaded_tls = config.tls.as_ref().map(load_tls).transpose()?;
    let (catalog, roles_digest) = read_catalog_digested(roles_file(&module).as_deref())?;
    let oidc = config.oidc.as_ref().map(|files| load_oidc(files, &catalog).map(Arc::new)).transpose()?;
    if oidc.as_ref().is_some_and(|runtime| runtime.zitadel.is_some()) {
        check_credential_free_store(&config.accounts_store)?;
    }
    let webauthn = webauthn_file(&module).map(|path| load_webauthn(&path).map(Arc::new)).transpose()?;
    let (list, list_digest) = read_configured_list(&config)?;
    let key = Arc::new(read_configured_key(&config)?);
    let key_digest = uses_key_file(&config).then(|| key_fingerprint(&key)).transpose()?;
    let tls_digests = loaded_tls.iter().flat_map(|loaded| {
        [
            (FINGERPRINT_TLS_CERTIFICATE.to_owned(), loaded.certificate_digest.clone()),
            (FINGERPRINT_TLS_KEY.to_owned(), loaded.key_digest.clone()),
        ]
    });
    let oidc_digest = oidc.iter().map(|runtime| (FINGERPRINT_OIDC.to_owned(), runtime.fingerprint.clone()));
    let webauthn_digest = webauthn
        .iter()
        .map(|runtime| (FINGERPRINT_WEBAUTHN.to_owned(), runtime.fingerprint.clone()));
    let roles_fingerprint = roles_digest.into_iter().map(|digest| (FINGERPRINT_ROLES.to_owned(), digest));
    let fingerprints = tls_digests
        .chain(oidc_digest)
        .chain(roles_fingerprint)
        .chain(webauthn_digest)
        .chain(list_digest.map(|digest| (FINGERPRINT_COMPROMISED.to_owned(), digest)))
        .chain(key_digest.map(|digest| (FINGERPRINT_KEY.to_owned(), digest)))
        .collect();
    Ok(ApiSettings {
        module,
        config,
        tls: loaded_tls.map(|loaded| Arc::new(loaded.config)),
        oidc,
        webauthn,
        compromised: Arc::new(list),
        catalog: Arc::new(catalog),
        key,
        fingerprints,
        forwarders: Arc::new(trusted),
        anonymous_limit: anonymous,
        rotation_failed: AtomicBool::new(false),
    })
}


/// With `zitadel_login` the accounts store holds revocation stubs only: an account with a password hash, a TOTP or a passkey refuses the start and the reload.
pub fn check_credential_free_store(path: &Path) -> Result<(), StartupError> {
    let (accounts, credentials) = read_store_handle(path).map_err(|error| StartupError::Io(io::Error::other(error)))?;
    let local = accounts
        .values()
        .filter(|account| account.password_hash != EXTERNAL_PASSWORD_HASH || account.totp.is_some())
        .count();
    let holders = local + credentials.values().map(Vec::len).sum::<usize>();
    if holders == 0 {
        Ok(())
    } else {
        Err(StartupError::ZitadelStoreCredentials(holders))
    }
}


/// The loader of the reload engine: any failure becomes a refusal that keeps its cause.
pub fn load_settings(path: &Path) -> Result<ApiSettings, ConfigError> {
    build_settings(load_module(path)?).map_err(|source| ConfigError::Io {
        file: path.display().to_string(),
        source: io::Error::other(source),
    })
}


/// Returns `first` once, so the engine and the running state start from the same configuration, then reads the file.
pub fn first_then_file(first: ApiSettings, path: PathBuf) -> Box<LoaderFn<ApiSettings>> {
    let pending = Mutex::new(Some(first));
    Box::new(move || {
        let taken = pending.lock().unwrap_or_else(PoisonError::into_inner).take();
        taken.map_or_else(|| load_settings(&path), Ok)
    })
}


/// The module state plus one digest per referenced file, so a replaced certificate or list is a change; digests only, never content.
pub fn settings_state(settings: &ApiSettings) -> ConfigState {
    let failed = settings.rotation_failed.load(Ordering::SeqCst);
    module_state(&settings.module)
        .into_iter()
        .chain(settings.fingerprints.iter().map(|(name, text)| (name.clone(), text.clone())))
        .chain(failed.then(|| (FINGERPRINT_KEY.to_owned(), KEY_ROTATION_FAILED.to_owned())))
        .collect()
}


/// The module file and every file it points at: a change to any of them reloads.
pub fn watched_files(module_file: &Path, config: &ApiConfig, roles: Option<PathBuf>) -> Vec<PathBuf> {
    watched_files_with(module_file, config, [roles])
}


/// As `watched_files`, with the optional files of the module settings (roles, relying party) given in one list.
pub fn watched_files_with<const COUNT: usize>(module_file: &Path, config: &ApiConfig, optional: [Option<PathBuf>; COUNT]) -> Vec<PathBuf> {
    let tls = config.tls.iter().flat_map(|files| [files.certificate.clone(), files.key.clone()]);
    let oidc = config
        .oidc
        .iter()
        .flat_map(|files| {
            [
                Some(files.config.clone()),
                files.ca_file.clone(),
                Some(files.secret_file.clone()),
                files.zitadel_login.clone(),
            ]
        })
        .flatten();
    [
        Some(module_file.to_path_buf()),
        uses_compromised_list(config).then(|| config.compromised_list.clone()),
        uses_key_file(config).then(|| PathBuf::from(&config.key_file)),
    ]
    .into_iter()
    .flatten()
    .chain(optional.into_iter().flatten())
    .chain(tls)
    .chain(oidc)
    .collect()
}


/// The start-only entry that stands for the module file `tenant`; every other entry is a `settings` key.
pub const TENANT_START_ONLY: &str = "@tenant";


/// The value a start-only entry holds in `module`: the file `tenant` for `TENANT_START_ONLY`, else the `settings` value.
pub fn start_only_value(module: &ModuleConfig, key: &str) -> Option<String> {
    if key == TENANT_START_ONLY {
        module.tenant.clone()
    } else {
        module.settings.get(key).cloned()
    }
}


/// The fixed name a refusal gives the entry.
pub fn start_only_label(key: &str) -> String {
    if key == TENANT_START_ONLY {
        "tenant".to_owned()
    } else {
        format!("settings.{key}")
    }
}


/// Refuses (the engine audits it `denied`) a change of any key the module reads at start only; the baseline is what the start file held.
pub fn check_start_only(baseline: &BTreeMap<&'static str, Option<String>>, settings: &ApiSettings) -> Result<(), BoxError> {
    let changed: Vec<String> = baseline
        .iter()
        .filter(|(key, value)| start_only_value(&settings.module, key) != **value)
        .map(|(key, _)| start_only_label(key))
        .collect();
    if changed.is_empty() {
        Ok(())
    } else {
        Err(format!("{} is read at start only, restart the service to change it", changed.join(", ")).into())
    }
}


pub fn accept(_settings: &ApiSettings) -> Result<(), BoxError> {
    Ok(())
}


/// The record `entry` with the name and tenant in force now, not the ones the engine context was opened with.
pub fn current_entry(state: &ApiState, entry: NewEntry) -> NewEntry {
    let identity = state.identity.load();
    NewEntry {
        tenant: identity.tenant.clone(),
        module: identity.module.clone(),
        ..entry
    }
}


/// Stores the identity and ends every session in one critical section of the auth lock, which `authenticate` also takes to validate a session and read the identity.
pub fn replace_identity(state: &ApiState, next: &ApiIdentity) {
    let mut auth = lock_auth(state);
    state.identity.store(Arc::new(next.clone()));
    auth.sessions.clear();
    clear_passwordless(&mut auth);
}


/// Replaces the name and tenant; the sessions issued under the old ones end, and the change is audited once under the new ones.
pub fn switch_identity(state: &ApiState, context: &ReloadContext, settings: &ApiSettings) {
    let previous = state.identity.load_full();
    let next = ApiIdentity {
        module: settings.config.module.clone(),
        tenant: settings.config.tenant.clone(),
        generation: previous.generation + 1,
    };
    if previous.module != next.module || previous.tenant != next.tenant {
        replace_identity(state, &next);
        state.oidc.load().iter().for_each(|runtime| {
            let mut pending = runtime.pending.lock().unwrap_or_else(PoisonError::into_inner);
            runtime.generations.lock().unwrap_or_else(PoisonError::into_inner).clear();
            pending.clear();
        });
        let changed = format!(
            "identity changed from {}/{} to {}/{}, every session revoked, pending OIDC logins dropped",
            previous.module, previous.tenant, next.module, next.tenant
        );
        append_declared(
            &state.audit,
            current_entry(
                state,
                reload_entry(context, Outcome::Success, [("result", "applied".to_owned()), ("diff", changed)]),
            ),
            &RELOAD_DECLARED_KEYS,
        )
        .map(|_| ())
        .unwrap_or_else(|error| tracing::error!(%error, "cannot record the identity change"));
    }
}


pub fn section(name: &str, apply: impl Fn(&ApiSettings) + Send + Sync + 'static) -> Subscriber<ApiSettings> {
    Subscriber {
        section: name.to_owned(),
        validate: Box::new(accept),
        apply: Box::new(apply),
    }
}


pub fn apply_oidc(state: &SharedState, settings: &ApiSettings) {
    let current = state.oidc.load_full();
    if current.as_deref().map(|runtime| &runtime.fingerprint) != settings.oidc.as_deref().map(|runtime| &runtime.fingerprint) {
        state.oidc.store(settings.oidc.clone());
    }
}


/// The permissions the roles grant under a catalog and the roles it does not know: what a session of the account can do.
pub fn role_effect<'a>(catalog: &'a RoleCatalog, roles: &'a RoleSet) -> (BTreeSet<&'a String>, BTreeSet<&'a String>) {
    (
        roles.iter().filter_map(|role| catalog.get(role)).flatten().collect(),
        roles.iter().filter(|role| !catalog.contains_key(*role)).collect(),
    )
}


/// Ends every session whose account is gone or whose roles grant something else under the new catalog; returns how many accounts lost sessions.
pub fn revoke_changed_roles(auth: &mut State, previous: &RoleCatalog, next: &RoleCatalog) -> usize {
    let owners: BTreeSet<String> = auth.sessions.values().map(|session| session.user.clone()).collect();
    let changed: Vec<String> = owners
        .into_iter()
        .filter(|user| {
            auth.accounts
                .get(user)
                .is_none_or(|account| role_effect(previous, &account.roles) != role_effect(next, &account.roles))
        })
        .collect();
    changed.iter().for_each(|user| {
        revoke_user_sessions(&mut auth.sessions, user);
    });
    changed.len()
}


/// The distinct role names store accounts hold that the catalog lacks, and how many accounts hold at least one.
pub fn orphaned_roles(accounts: &AccountMap, catalog: &RoleCatalog) -> (BTreeSet<String>, usize) {
    let missing = |account: &&Account| account.roles.iter().any(|role| !catalog.contains_key(role));
    let holders = accounts.values().filter(missing).count();
    let names = accounts
        .values()
        .flat_map(|account| account.roles.iter())
        .filter(|role| !catalog.contains_key(*role))
        .cloned()
        .collect();
    (names, holders)
}


/// The warning and audit text: the grammar-checked names up to `MAX_REPORTED_ROLES`, then the count of the names left out.
pub fn unknown_roles_text(names: &BTreeSet<String>, accounts: usize) -> String {
    let shown: Vec<&str> = names
        .iter()
        .filter(|name| valid_name(name))
        .map(String::as_str)
        .take(MAX_REPORTED_ROLES)
        .collect();
    let omitted = names.len() - shown.len();
    format!(
        "roles_unknown: {accounts} account(s) hold roles absent from the new catalog: {} (and {omitted} more)",
        shown.join(",")
    )
}


/// The catalog and the OIDC runtime swap together under the auth lock, so a login settling or a request authorising sees the old pair or the new one.
pub fn switch_authorisation(state: &SharedState, context: &ReloadContext, settings: &ApiSettings) {
    let mut auth = lock_auth(state);
    let previous = state.catalog.swap(Arc::clone(&settings.catalog));
    apply_oidc(state, settings);
    let revoked = revoke_changed_roles(&mut auth, &previous, &settings.catalog);
    let (orphans, orphaned_accounts) = orphaned_roles(&auth.accounts, &settings.catalog);
    drop(auth);
    let unknown = unknown_roles_text(&orphans, orphaned_accounts);
    let notes: Vec<String> = [
        (revoked > 0).then(|| format!("roles_reloaded: the sessions of {revoked} account(s) were revoked")),
        (orphaned_accounts > 0).then(|| unknown.clone()),
    ]
    .into_iter()
    .flatten()
    .collect();
    if orphaned_accounts > 0 {
        tracing::warn!(accounts = orphaned_accounts, roles = %unknown, "roles reload leaves unknown roles");
    }
    if !notes.is_empty() {
        let changed = notes.join("; ");
        append_declared(
            &state.audit,
            current_entry(
                state,
                reload_entry(context, Outcome::Success, [("result", "applied".to_owned()), ("diff", changed)]),
            ),
            &RELOAD_DECLARED_KEYS,
        )
        .map(|_| ())
        .unwrap_or_else(|error| tracing::error!(%error, "cannot record the session revocation"));
    }
}


/// Swaps the relying party only when its file changed, and drops every pending passkey challenge in the same critical section, so a challenge made for the old one is never finished under the new.
pub fn switch_webauthn(state: &SharedState, context: &ReloadContext, settings: &ApiSettings) {
    let mut auth = lock_auth(state);
    let current = state.webauthn.load_full();
    let changed = current.as_deref().map(|runtime| &runtime.fingerprint) != settings.webauthn.as_deref().map(|runtime| &runtime.fingerprint);
    if changed {
        state.webauthn.store(settings.webauthn.clone());
        let dropped = clear_passwordless(&mut auth);
        drop(auth);
        let diff = format!("webauthn relying party changed, {dropped} pending passkey challenges dropped");
        append_declared(
            &state.audit,
            current_entry(
                state,
                reload_entry(context, Outcome::Success, [("result", "applied".to_owned()), ("diff", diff)]),
            ),
            &RELOAD_DECLARED_KEYS,
        )
        .map(|_| ())
        .unwrap_or_else(|error| tracing::error!(%error, "cannot record the relying party change"));
    }
}


pub fn apply_log_level(handle: &LogLevelHandle, settings: &ApiSettings) {
    handle
        .modify(|filter| *filter = settings.config.log_level)
        .unwrap_or_else(|error| tracing::error!(%error, "cannot change the log level"));
}


/// Opens the store once and checks (mode) and parses that very handle; a missing file is an error here, never an empty store.
pub fn read_store_handle(path: &Path) -> Result<(AccountMap, CredentialMap), BoxError> {
    let file = open_secret_file(path)?;
    load_store(file).map_err(BoxError::from)
}


/// A moved accounts store must exist, parse (mode included) and open under the live key or the new one before it replaces the old one.
pub fn check_store(state: &ApiState, settings: &ApiSettings) -> Result<(), BoxError> {
    let next = &settings.config.accounts_store;
    if **state.store_path.load() == *next {
        Ok(())
    } else {
        let (accounts, _) = read_store_handle(next)?;
        let opens_live = unopened_secrets(&accounts, &state.key.load()).0 == 0;
        if opens_live {
            Ok(())
        } else {
            check_store_key(&accounts, &settings.key, Path::new(&settings.config.key_file)).map_err(BoxError::from)
        }
    }
}


/// Points the state at the new accounts store; the sessions issued under the old one end, and the switch is audited once.
pub fn switch_store(state: &ApiState, context: &ReloadContext, settings: &ApiSettings) {
    let next = &settings.config.accounts_store;
    let previous = state.store_path.swap(Arc::new(next.clone()));
    if *previous != *next {
        let mut auth = lock_auth(state);
        auth.sessions.clear();
        clear_passwordless(&mut auth);
        drop(auth);
        state.callback_accounts.lock().unwrap_or_else(PoisonError::into_inner).clear();
        clear_store_cache(state);
        let moved = format!(
            "accounts_store moved from {} to {}, every session revoked",
            previous.display(),
            next.display()
        );
        append_declared(
            &state.audit,
            current_entry(
                state,
                reload_entry(context, Outcome::Success, [("result", "applied".to_owned()), ("diff", moved)]),
            ),
            &RELOAD_DECLARED_KEYS,
        )
        .map(|_| ())
        .unwrap_or_else(|error| tracing::error!(%error, "cannot record the accounts store switch"));
    }
}


/// Opens and verifies the new audit log and keeps it for `switch_audit`; the same file under another name (`..`, a link) is not a move.
pub fn prepare_audit(
    state: &ApiState,
    current: &Mutex<PathBuf>,
    prepared: &Mutex<Option<PreparedAudit>>,
    settings: &ApiSettings,
) -> Result<(), BoxError> {
    let next = &settings.config.audit_log;
    prepared.lock().unwrap_or_else(PoisonError::into_inner).take();
    let renamed = *current.lock().unwrap_or_else(PoisonError::into_inner) != *next;
    let opened = renamed
        .then(|| {
            open_file_log(next).map_err(BoxError::from).and_then(|log| {
                let candidate = log.state.into_inner().unwrap_or_else(PoisonError::into_inner);
                let same = {
                    let running = state.audit.state.lock().unwrap_or_else(PoisonError::into_inner);
                    Handle::from_file(running.writer.try_clone()?)? == Handle::from_file(candidate.writer.try_clone()?)?
                };
                Ok((!same).then(|| PreparedAudit {
                    path: next.clone(),
                    state: candidate,
                }))
            })
        })
        .transpose()?
        .flatten();
    *prepared.lock().unwrap_or_else(PoisonError::into_inner) = opened;
    Ok(())
}


/// Swaps the open log under its own lock, so appenders see either the old or the new file; the old log got the reload record before.
pub fn switch_audit(
    state: &ApiState,
    context: &ReloadContext,
    current: &Mutex<PathBuf>,
    prepared: &Mutex<Option<PreparedAudit>>,
    settings: &ApiSettings,
) {
    let next = prepared
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .filter(|candidate| candidate.path == settings.config.audit_log);
    next.into_iter().for_each(|candidate| {
        let previous = std::mem::replace(&mut *current.lock().unwrap_or_else(PoisonError::into_inner), candidate.path);
        let mut held = state.audit.state.lock().unwrap_or_else(PoisonError::into_inner);
        let replaced_poisoned = state.audit.state.is_poisoned();
        *held = candidate.state;
        state.audit.state.clear_poison();
        drop(held);
        if replaced_poisoned {
            tracing::warn!("the replaced audit log was poisoned, the new log starts clean");
        }
        let moved = format!("audit_log moved from {} to {}", previous.display(), settings.config.audit_log.display());
        append_declared(
            &state.audit,
            current_entry(
                state,
                reload_entry(context, Outcome::Success, [("result", "applied".to_owned()), ("diff", moved)]),
            ),
            &RELOAD_DECLARED_KEYS,
        )
        .map(|_| ())
        .unwrap_or_else(|error| tracing::error!(%error, "cannot record the audit log switch in the new log"));
    });
}


/// Opens each stored TOTP secret with `live` and seals it again with `next`; a secret that does not open refuses the whole change.
pub fn reseal_accounts(accounts: &mut AccountMap, live: &StoreKey, next: &StoreKey, random: RandomFn) -> Result<usize, AuthError> {
    accounts
        .iter_mut()
        .filter_map(|(name, account)| account.totp.as_mut().map(|totp| (name, totp)))
        .try_fold(0, |count, (name, totp)| {
            let plain = SecretSlice::from(open_secret(live, name, &totp.encrypted_secret)?);
            totp.encrypted_secret = seal_secret(next, name, plain.expose_secret(), random)?;
            Ok(count + 1)
        })
}


/// Rehearses the re-encryption of a copy of the store under the key read at build time, when its content differs from the live key; nothing is written.
pub fn prepare_key(state: &ApiState, prepared: &PendingKey, settings: &ApiSettings) -> Result<(), BoxError> {
    prepared.lock().unwrap_or_else(PoisonError::into_inner).take();
    let live = state.key.load_full();
    let changed = uses_key_file(&settings.config) && live.expose_secret() != settings.key.expose_secret();
    let loaded = changed
        .then(|| -> Result<PreparedKey, BoxError> {
            let (mut accounts, _) = load_store_file(&settings.config.accounts_store)?;
            let sealed_already = unopened_secrets(&accounts, &settings.key).0 == 0;
            sealed_already
                .then_some(0)
                .map_or_else(|| reseal_accounts(&mut accounts, &live, &settings.key, state.random), Ok)?;
            Ok(PreparedKey {
                key: Arc::clone(&settings.key),
            })
        })
        .transpose()?;
    *prepared.lock().unwrap_or_else(PoisonError::into_inner) = loaded;
    Ok(())
}


/// Re-encrypts the stored secrets under the store lock, then swaps the key, all while no login can run; a store already sealed under `next` is adopted.
pub fn rotate_store(state: &ApiState, next: &Arc<StoreKey>) -> Result<usize, AuthError> {
    let _held = lock_auth(state);
    let live = state.key.load_full();
    let count = update_store_file(&state.store_path.load(), state.random, |accounts, _| {
        reseal_accounts(accounts, &live, next, state.random)
    })
    .and_then(|updated| updated.saved.map(|()| updated.value))
    .or_else(|error| adopt_sealed(state, next, error))?;
    state.key.store(Arc::clone(next));
    Ok(count)
}


/// After a failed write the store may already be sealed under `next` (renamed, then a later step failed); then the key follows the file.
pub fn adopt_sealed(state: &ApiState, next: &StoreKey, error: AuthError) -> Result<usize, AuthError> {
    match read_store_locked(&state.store_path.load()) {
        Ok((accounts, _)) if unopened_secrets(&accounts, next).0 == 0 => Ok(0),
        Ok(_) => Err(error),
        Err(read) => {
            tracing::error!(%read, "cannot read the store to check whether the rotation reached it");
            Err(error)
        }
    }
}


/// The context with the name and tenant in force now.
pub fn current_context(state: &ApiState, context: &ReloadContext) -> ReloadContext {
    let identity = state.identity.load();
    ReloadContext {
        tenant: identity.tenant.clone(),
        module: identity.module.clone(),
        ..context.clone()
    }
}


/// Keeps the live key at `<key_file>.previous`, rotates, then removes it; a failed rotation leaves it for the next start.
pub fn rotate_keeping_previous(state: &ApiState, context: &ReloadContext, key_file: &Path, next: &Arc<StoreKey>) -> Result<usize, AuthError> {
    if store_sealed_under(state, next) {
        rotate_store(state, next)
    } else {
        save_rotate_retire(state, context, key_file, next)
    }
}


/// True when the live store already opens under `next` (a moved store sealed under the new key): no previous key is needed, the key follows the file.
pub fn store_sealed_under(state: &ApiState, next: &StoreKey) -> bool {
    read_store_locked(&state.store_path.load())
        .inspect_err(|error| tracing::error!(%error, "cannot read the store to check whether it is sealed under the new key"))
        .is_ok_and(|(accounts, _)| unopened_secrets(&accounts, next).0 == 0)
}


/// Writes the previous key, re-encrypts, then removes the previous key.
pub fn save_rotate_retire(state: &ApiState, context: &ReloadContext, key_file: &Path, next: &Arc<StoreKey>) -> Result<usize, AuthError> {
    write_previous_key(key_file, &state.key.load(), state.random)?;
    let current = current_context(state, context);
    let detail = format!("{} written before the re-encryption", previous_key_path(key_file).display());
    record_previous(&state.audit, &current, Outcome::Success, PREVIOUS_KEY_SAVED, detail);
    let count = rotate_store(state, next)?;
    retire_previous(&state.audit, &current_context(state, context), key_file);
    Ok(count)
}


/// Applies the prepared key; a failure after validation cannot refuse the reload, so it is logged and audited and the old key stays.
pub fn switch_key(state: &ApiState, context: &ReloadContext, prepared: &PendingKey, settings: &ApiSettings) {
    let taken = prepared
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .filter(|candidate| Arc::ptr_eq(&candidate.key, &settings.key));
    taken.into_iter().for_each(|candidate| {
        let (outcome, parameters) = rotate_keeping_previous(state, context, Path::new(&settings.config.key_file), &candidate.key)
            .inspect_err(|error| tracing::error!(%error, "key rotation failed after validation, the old key is kept"))
            .inspect_err(|_| settings.rotation_failed.store(true, Ordering::SeqCst))
            .map_or_else(
                |error| {
                    (
                        Outcome::Failure,
                        [("result", "key_rotation_failed".to_owned()), ("reason", error.to_string())],
                    )
                },
                |count| {
                    (
                        Outcome::Success,
                        [
                            ("result", "applied".to_owned()),
                            ("diff", format!("key_file changed, {count} stored secrets re-encrypted")),
                        ],
                    )
                },
            );
        record_entry(&state.audit, current_entry(state, reload_entry(context, outcome, parameters)));
    });
}


/// Binds the new address (or clones the running socket when only TLS or the header timeout changes) before anything is swapped, so a bind failure refuses the reload.
pub fn prepare_sockets(setup: &ListenerSetup, pending: &Mutex<Option<Sockets>>, settings: &ApiSettings) -> Result<(), BoxError> {
    let next = &settings.config;
    pending.lock().unwrap_or_else(PoisonError::into_inner).take();
    let current = setup.listener.current.lock().unwrap_or_else(PoisonError::into_inner);
    let sockets = current
        .bound
        .as_ref()
        .filter(|bound| {
            bound.address != next.address || bound.header_read_timeout != next.header_read_timeout || bound.tls.is_some() != next.tls.is_some()
        })
        .map(|bound| {
            let kept = if bound.address == next.address {
                bound.socket.try_clone().map_err(StartupError::from)
            } else {
                bind_socket(next.address)
            }?;
            kept.try_clone().map_err(StartupError::from).map(|server| Sockets { kept, server })
        })
        .transpose()?;
    *pending.lock().unwrap_or_else(PoisonError::into_inner) = sockets;
    Ok(())
}


/// Starts the new server first (never after a stop), then stops the old one from accepting and gives its connections `DRAIN_TIMEOUT` to finish.
pub fn switch_listener(setup: &ListenerSetup, pending: &Mutex<Option<Sockets>>, settings: &ApiSettings) {
    let taken = pending.lock().unwrap_or_else(PoisonError::into_inner).take();
    let mut current = setup.listener.current.lock().unwrap_or_else(PoisonError::into_inner);
    let wanted = taken.filter(|_| !current.stopped);
    wanted.into_iter().for_each(|sockets| {
        let config = &settings.config;
        let tls = settings.tls.clone().map(RustlsConfig::from_config);
        let handle = ServerHandle::new();
        let generation = current.bound.as_ref().map_or(0, |bound| bound.generation + 1);
        spawn_generation(setup, sockets.server, tls.clone(), config.header_read_timeout, handle.clone(), generation);
        let previous = current.bound.replace(Bound {
            socket: sockets.kept,
            tls,
            address: config.address,
            header_read_timeout: config.header_read_timeout,
            generation,
        });
        previous
            .iter()
            .filter(|old| old.address != config.address)
            .for_each(|old| retire_socket(&old.socket));
        std::mem::replace(&mut current.handle, handle).graceful_shutdown(Some(DRAIN_TIMEOUT));
        setup.listener.switched.notify_one();
    });
}


/// Watches what the new configuration points at; the old watch is replaced only once the new one exists.
pub fn rewatch(rewatch: &Rewatch, files: Vec<PathBuf>) -> Result<(), StartupError> {
    let mut watching = rewatch.watching.lock().unwrap_or_else(PoisonError::into_inner);
    if watching.as_ref().is_some_and(|current| current.files == files) {
        Ok(())
    } else {
        let engine = rewatch.engine.get().and_then(Weak::upgrade).ok_or(StartupError::EngineGone)?;
        let guard: WatchGuard = Box::new(watch_files(engine, &files, RELOAD_DEBOUNCE)?);
        *watching = Some(Watching { files, guard });
        Ok(())
    }
}


/// The module file and every file the settings point at.
pub fn watched_settings_files(module_file: &Path, settings: &ApiSettings) -> Vec<PathBuf> {
    watched_files_with(
        module_file,
        &settings.config,
        [roles_file(&settings.module), webauthn_file(&settings.module)],
    )
}


/// Watches the files of the new configuration; a failure is logged and the old watch stays.
pub fn follow_files(slot: &Rewatch, module_file: &Path, settings: &ApiSettings) {
    rewatch(slot, watched_settings_files(module_file, settings)).unwrap_or_else(|error| tracing::error!(%error, "cannot follow the watched files"));
}


/// Validation first (all sections), effects after the swap; the listener section validates last because it binds a socket.
pub fn subscribers(
    state: &SharedState,
    startup: ApiConfig,
    setup: ListenerSetup,
    module_file: PathBuf,
    context: ReloadContext,
    log: Option<LogLevelHandle>,
    start_only: BTreeMap<&'static str, Option<String>>,
) -> Vec<Subscriber<ApiSettings>> {
    let (for_limits, for_list, for_forwarders) = (state.clone(), state.clone(), state.clone());
    let (for_roles, roles_context) = (state.clone(), context.clone());
    let (for_webauthn, webauthn_context) = (state.clone(), context.clone());
    let (check_state, apply_state, audit_state, prepare_state) = (state.clone(), state.clone(), state.clone(), state.clone());
    let (store_context, identity_context, key_context) = (context.clone(), context.clone(), context.clone());
    let (key_state, key_apply_state, identity_state) = (state.clone(), state.clone(), state.clone());
    let prepared_key = PendingKey::default();
    let applied_key = Arc::clone(&prepared_key);
    let audit_path = Arc::new(Mutex::new(startup.audit_log.clone()));
    let audit_applied_path = Arc::clone(&audit_path);
    let prepared_audit = PendingAudit::default();
    let applied_audit = Arc::clone(&prepared_audit);
    let prepared_sockets = PendingSockets::default();
    let applied_sockets = Arc::clone(&prepared_sockets);
    let (listener_setup, tls_setup, watch_setup) = (setup.clone(), setup.clone(), setup.clone());
    vec![
        Subscriber {
            section: "start_only".to_owned(),
            validate: Box::new(move |settings| check_start_only(&start_only, settings)),
            apply: Box::new(|_| ()),
        },
        Subscriber {
            section: "identity".to_owned(),
            validate: Box::new(accept),
            apply: Box::new(move |settings| switch_identity(&identity_state, &identity_context, settings)),
        },
        section("limits", move |settings| {
            for_limits.limits.store(Arc::new(settings.config.limits));
            for_limits.anonymous_limit.store(settings.anonymous_limit.map(Arc::new));
        }),
        section("tls", move |settings| {
            tls_setup
                .listener
                .current
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .bound
                .iter()
                .flat_map(|bound| bound.tls.iter().zip(settings.tls.iter()))
                .for_each(|(live, next)| live.reload_from_config(Arc::clone(next)));
        }),
        section("forwarders", move |settings| {
            for_forwarders.forwarders.store(Arc::clone(&settings.forwarders))
        }),
        section("authorisation", move |settings| {
            switch_authorisation(&for_roles, &roles_context, settings)
        }),
        section("webauthn", move |settings| switch_webauthn(&for_webauthn, &webauthn_context, settings)),
        section("compromised", move |settings| {
            for_list.compromised.store(Arc::clone(&settings.compromised))
        }),
        section("log", move |settings| log.iter().for_each(|handle| apply_log_level(handle, settings))),
        Subscriber {
            section: "accounts_store".to_owned(),
            validate: Box::new(move |settings| check_store(&check_state, settings)),
            apply: Box::new(move |settings| switch_store(&apply_state, &store_context, settings)),
        },
        Subscriber {
            section: "audit_log".to_owned(),
            validate: Box::new(move |settings| prepare_audit(&prepare_state, &audit_path, &prepared_audit, settings)),
            apply: Box::new(move |settings| switch_audit(&audit_state, &context, &audit_applied_path, &applied_audit, settings)),
        },
        Subscriber {
            section: "key_file".to_owned(),
            validate: Box::new(move |settings| prepare_key(&key_state, &prepared_key, settings)),
            apply: Box::new(move |settings| switch_key(&key_apply_state, &key_context, &applied_key, settings)),
        },
        section("watch", move |settings| follow_files(&watch_setup.rewatch, &module_file, settings)),
        Subscriber {
            section: "listener".to_owned(),
            validate: Box::new(move |settings| prepare_sockets(&setup, &prepared_sockets, settings)),
            apply: Box::new(move |settings| switch_listener(&listener_setup, &applied_sockets, settings)),
        },
    ]
}


pub fn audit_into(state: &SharedState) -> Box<SharedAuditFn> {
    let log = state.clone();
    Box::new(move |entry| append_declared(&log.audit, current_entry(&log, entry), &RELOAD_DECLARED_KEYS))
}


/// Opens the engine on the configuration the state was built from.
pub fn open_reload(
    state: &SharedState,
    settings: ApiSettings,
    module_file: &Path,
    setup: ListenerSetup,
    log: Option<LogLevelHandle>,
    start_only: &[&'static str],
) -> Result<Arc<ReloadEngine<ApiSettings>>, ConfigError> {
    let context = ReloadContext {
        actor_id: RELOAD_ACTOR.to_owned(),
        tenant: state.identity.load().tenant.clone(),
        module: state.identity.load().module.clone(),
        target: module_file.display().to_string(),
        origin: RELOAD_REQUEST_ID.to_owned(),
    };
    let startup = settings.config.clone();
    let rewatch_slot = Arc::clone(&setup.rewatch);
    let baseline = start_only.iter().map(|key| (*key, start_only_value(&settings.module, key))).collect();
    let hooks = subscribers(state, startup, setup, module_file.to_path_buf(), context.clone(), log, baseline);
    open_engine(
        first_then_file(settings, module_file.to_path_buf()),
        settings_state,
        hooks,
        audit_into(state),
        context,
    )
    .map(Arc::new)
    .inspect(|engine| {
        rewatch_slot.engine.get_or_init(|| Arc::downgrade(engine));
    })
}
