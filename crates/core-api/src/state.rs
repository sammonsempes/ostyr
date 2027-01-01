use crate::error::StartupError;
use crate::idp_check::MAX_IDP_CHECKS;
use crate::model::{ApiConfig, ApiIdentity, ApiState, AuthInputs, DetachedPool, StateInputs, StoreCache};
use crate::oidc::load_oidc;
use crate::previous::{read_previous_key, record_previous, remove_stale_previous, retire_previous, ROTATION_RESUMED};
use crate::reload::{content_digest, reseal_accounts, RELOAD_ACTOR};
use crate::routes::{core_access, openapi_document};
use crate::server::{public_refusal, read_public};
use crate::types::{AccessTable, ConnectionTable, MailSenderTable, SenderSlots, SenderTable};
use crate::zitadel_passkey_flow::hold_to_floor;
use arc_swap::{ArcSwap, ArcSwapOption};
use core_audit::log::{open_file_log, AuditLog};
use core_audit::model::Outcome;
use core_auth::cli::read_key_file;
use core_auth::error::{AuthError, RolesError};
use core_auth::limiter::FAILURE_WINDOW_SECONDS;
use core_auth::model::Account;
use core_auth::password::verify_password;
use core_auth::policy::load_compromised;
use core_auth::random::os_random;
use core_auth::rbac::{builtin_catalog, parse_catalog, MAX_ROLES_FILE_BYTES};
use core_auth::secretbox::open_secret;
use core_auth::service::{Context, State};
use core_auth::session::{hash_token, is_revoked};
use core_auth::store::{load_store, load_store_file, read_store_bytes_locked, update_store_file};
use core_auth::types::{AccountMap, AttemptMap, CompromisedSet, CredentialMap, RoleCatalog, StoreKey, VerifyFn};
use core_config::error::ConfigError;
use core_config::parse::read_bytes_capped;
use core_config::reload::ReloadContext;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use time::{Duration, OffsetDateTime};
use tokio::sync::Semaphore;
use tracing::Dispatch;
use utoipa::openapi::OpenApi as OpenApiDocument;


pub const RATE_WINDOW_SECONDS: i64 = 60;


pub const RATE_MAX_REQUESTS: u32 = 30;


pub const MAX_CONCURRENT_HASHES: usize = 4;


/// Zitadel logins running at once, a pool of their own so they never take a password hash permit (F23).
pub const MAX_ZITADEL_LOGINS: u16 = 4;


/// Step-ups running at once, a pool of their own so they never take a login permit (FSU1).
pub const MAX_STEP_UPS: u16 = 4;


/// Step-ups one account may run at once, begin and complete together, whatever its sessions and addresses.
pub const MAX_STEP_UPS_PER_ACCOUNT: usize = 1;


/// Writes that may run past their client at once (the global pool of the detached writes of `guard`, T769).
pub const MAX_DETACHED_WRITES: u16 = 64;


/// Detached writes one folded source may hold at once.
pub const MAX_DETACHED_PER_SOURCE: usize = 8;


/// Concurrent OTLP decodes one sender may hold (T889A); the slot is held until the blocking task ends.
pub const MAX_TRACE_DECODES_PER_SENDER: usize = 4;


/// Concurrent OTLP decodes of the whole process.
pub const MAX_TRACE_DECODES: u16 = 16;


/// Authenticated reads that may run past their client at once (the global pool of the detached reads, T883): at least `connection_demand()` of the platform.
pub const MAX_DETACHED_READS: u16 = 128;


/// Detached reads one folded source may hold at once: below `MAX_CONNECTIONS_PER_SOURCE`, so the cap can be reached live.
pub const MAX_DETACHED_READS_PER_SOURCE: usize = 32;


/// How long `run_module` waits at shutdown for the detached writes: above the handlers' own deadlines (about 75 s for a cases action).
pub const DETACHED_DRAIN_SECONDS: u64 = 90;


pub const STARTUP_REQUEST_ID: &str = "startup";


/// Length of the throw-away key a Zitadel module without `key_file` runs with: it seals nothing, since the store holds no credential.
pub const PLACEHOLDER_KEY_BYTES: usize = 32;


pub const PREVIOUS_KEY_SUFFIX: &str = ".previous";


pub const MAX_TRACKED_SOURCES: usize = 10_000;


pub const MAX_TRACKED_ATTEMPTS: usize = 10_000;


pub fn merged_document(module: &str, extra_documents: Vec<OpenApiDocument>) -> OpenApiDocument {
    let mut document = openapi_document(module);
    extra_documents.into_iter().for_each(|extra| document.merge(extra));
    document
}


/// True when the module logs in through Zitadel: no password is hashed and no TOTP sealed, so `key_file` and `compromised_list` may be absent.
pub fn zitadel_configured(config: &ApiConfig) -> bool {
    config.oidc.as_ref().is_some_and(|files| files.zitadel_login.is_some())
}


/// False only for an empty `key_file` on the Zitadel path; everywhere else the file is read, an empty name included (it then fails to read).
pub fn uses_key_file(config: &ApiConfig) -> bool {
    !config.key_file.is_empty() || !zitadel_configured(config)
}


/// False only for an empty `compromised_list` on the Zitadel path.
pub fn uses_compromised_list(config: &ApiConfig) -> bool {
    !config.compromised_list.as_os_str().is_empty() || !zitadel_configured(config)
}


/// The key file, or the constant placeholder when the Zitadel path has none (same bytes on every reload, so it never counts as a key change).
pub fn read_configured_key(config: &ApiConfig) -> Result<StoreKey, AuthError> {
    if uses_key_file(config) {
        read_key_file(&config.key_file)
    } else {
        Ok(StoreKey::from(vec![0; PLACEHOLDER_KEY_BYTES]))
    }
}


/// The list and its digest, or an empty list and no digest when the Zitadel path has none.
pub fn read_configured_list(config: &ApiConfig) -> Result<(CompromisedSet, Option<String>), StartupError> {
    if uses_compromised_list(config) {
        read_compromised_digested(&config.compromised_list).map(|(set, digest)| (set, Some(digest)))
    } else {
        Ok((CompromisedSet::new(), None))
    }
}


/// Reads the key, the list and the OIDC files once each, then builds the state from them.
pub fn build_state_from_files(
    config: &ApiConfig,
    extra_access: AccessTable,
    extra_documents: Vec<OpenApiDocument>,
) -> Result<ApiState, StartupError> {
    let catalog = Arc::new(builtin_catalog());
    let oidc = config.oidc.as_ref().map(|files| load_oidc(files, &catalog).map(Arc::new)).transpose()?;
    let inputs = StateInputs {
        catalog,
        key: Arc::new(read_configured_key(config)?),
        compromised: Arc::new(read_configured_list(config)?.0),
        oidc,
    };
    build_state(config, &inputs, extra_access, extra_documents)
}


/// Builds the state from the key, the list and the OIDC runtime already read, so no file is read twice.
pub fn build_state(
    config: &ApiConfig,
    inputs: &StateInputs,
    extra_access: AccessTable,
    extra_documents: Vec<OpenApiDocument>,
) -> Result<ApiState, StartupError> {
    let audit = open_file_log(&config.audit_log)?;
    let (accounts, credentials) = load_sealed_store(config, &inputs.key, &audit)?;
    let mut access = extra_access;
    access.extend(core_access());
    Ok(ApiState {
        identity: ArcSwap::from_pointee(ApiIdentity {
            module: config.module.clone(),
            tenant: config.tenant.clone(),
            generation: 0,
        }),
        auth: Mutex::new(State {
            accounts,
            credentials,
            ..State::default()
        }),
        audit,
        key: ArcSwap::new(inputs.key.clone()),
        compromised: ArcSwap::new(inputs.compromised.clone()),
        catalog: ArcSwap::new(inputs.catalog.clone()),
        random: os_random,
        clock: OffsetDateTime::now_utc,
        store_path: ArcSwap::from_pointee(config.accounts_store.clone()),
        limiter: Mutex::new(BTreeMap::new()),
        anonymous_limiter: Mutex::new(BTreeMap::new()),
        anonymous_limit: ArcSwapOption::empty(),
        anonymous_refused: AtomicU64::new(0),
        access,
        document: serde_json::to_value(merged_document(&config.module, extra_documents))?,
        verify: verify_password,
        hashing: Arc::new(Semaphore::new(MAX_CONCURRENT_HASHES)),
        dispatch: tracing::dispatcher::get_default(Dispatch::clone),
        limits: Arc::new(ArcSwap::from_pointee(config.limits)),
        oidc: ArcSwapOption::new(inputs.oidc.clone()),
        webauthn: ArcSwapOption::empty(),
        passkey_refused: AtomicU64::new(0),
        passkey_source_refused: AtomicU64::new(0),
        callback_accounts: Mutex::new(BTreeSet::new()),
        store_cache: Mutex::new(None),
        forwarders: ArcSwap::from_pointee(Vec::new()),
        ignored_forwarding: AtomicU64::new(0),
        refused_page_policy: AtomicU64::new(0),
        detached: detached_pool(MAX_DETACHED_WRITES),
        detached_sources: ConnectionTable::default(),
        detached_refused: AtomicU64::new(0),
        detached_reads: detached_pool(MAX_DETACHED_READS),
        detached_read_sources: ConnectionTable::default(),
        detached_reads_refused: AtomicU64::new(0),
        senders: ArcSwap::from_pointee(SenderTable::new()),
        mail_senders: ArcSwap::from_pointee(MailSenderTable::new()),
        sender_slots: SenderSlots::default(),
        sender_pool: detached_pool(MAX_TRACE_DECODES),
        sender_refused: AtomicU64::new(0),
        zitadel_sources: ConnectionTable::default(),
        zitadel_pool: detached_pool(MAX_ZITADEL_LOGINS),
        zitadel_refused: AtomicU64::new(0),
        zitadel_decoy_misses: AtomicU64::new(0),
        zitadel_down: AtomicBool::new(false),
        zitadel_outages: AtomicU64::new(0),
        passkey_ceremonies: Mutex::new(BTreeMap::new()),
        ceremony_source_refused: AtomicU64::new(0),
        ceremony_refused: AtomicU64::new(0),
        passkey_floor: hold_to_floor,
        idp_pool: detached_pool(MAX_IDP_CHECKS),
        idp_flights: Mutex::new(BTreeMap::new()),
        idp_deferred: AtomicU64::new(0),
        idp_roles_unread: Default::default(),
        step_up: Mutex::new(Default::default()),
        step_up_slots: SenderSlots::default(),
        step_up_pool: detached_pool(MAX_STEP_UPS),
    })
}


/// The path where the previous key of an interrupted rotation is kept (T033E).
pub fn previous_key_path(key_file: &Path) -> PathBuf {
    let mut name = OsString::from(key_file.as_os_str());
    name.push(PREVIOUS_KEY_SUFFIX);
    PathBuf::from(name)
}


/// How many stored TOTP secrets `key` fails to open, and how many there are.
pub fn unopened_secrets(accounts: &AccountMap, key: &StoreKey) -> (usize, usize) {
    let secrets = accounts
        .iter()
        .filter_map(|(name, account)| account.totp.as_ref().map(|totp| (name, totp)));
    let total = secrets.clone().count();
    let failed = secrets
        .filter(|(name, totp)| open_secret(key, name, &totp.encrypted_secret).is_err())
        .count();
    (failed, total)
}


/// Refuses a key when any stored TOTP secret does not open, counting the failures and naming the previous-key path, instead of starting with broken TOTP.
pub fn check_store_key(accounts: &AccountMap, key: &StoreKey, key_file: &Path) -> Result<(), StartupError> {
    let (failed, total) = unopened_secrets(accounts, key);
    (failed == 0).then_some(()).ok_or_else(|| StartupError::StoreKeyMismatch {
        key_file: key_file.display().to_string(),
        previous: previous_key_path(key_file).display().to_string(),
        failed,
        total,
    })
}


/// Loads the store; when `key` does not open it but `<key_file>.previous` does, finishes the interrupted rotation first.
pub fn load_sealed_store(config: &ApiConfig, key: &StoreKey, audit: &AuditLog<File>) -> Result<(AccountMap, CredentialMap), StartupError> {
    let (accounts, credentials) = load_store_file(&config.accounts_store)?;
    match uses_key_file(config).then(|| check_store_key(&accounts, key, Path::new(&config.key_file))) {
        None => Ok((accounts, credentials)),
        Some(Ok(())) => {
            remove_stale_previous(audit, &startup_context(config), Path::new(&config.key_file));
            Ok((accounts, credentials))
        }
        Some(Err(mismatch)) => resume_rotation(config, key, audit, &accounts, mismatch),
    }
}


/// The audit context of the key work done while the service starts.
pub fn startup_context(config: &ApiConfig) -> ReloadContext {
    ReloadContext {
        actor_id: RELOAD_ACTOR.to_owned(),
        tenant: config.tenant.clone(),
        module: config.module.clone(),
        target: config.key_file.clone(),
        origin: STARTUP_REQUEST_ID.to_owned(),
    }
}


/// Re-seals the store from the previous key to `key`, audits it and removes the previous key; a store neither key opens stays refused.
pub fn resume_rotation(
    config: &ApiConfig,
    key: &StoreKey,
    audit: &AuditLog<File>,
    accounts: &AccountMap,
    mismatch: StartupError,
) -> Result<(AccountMap, CredentialMap), StartupError> {
    let key_file = Path::new(&config.key_file);
    let previous_file = previous_key_path(key_file);
    let found = read_previous_key(&previous_file).map_err(|source| StartupError::PreviousKey {
        file: previous_file.display().to_string(),
        source,
    })?;
    let previous = found.filter(|candidate| unopened_secrets(accounts, candidate).0 == 0).ok_or(mismatch)?;
    let context = startup_context(config);
    let reseal = |stored: &mut AccountMap, _: &mut CredentialMap| reseal_accounts(stored, &previous, key, os_random);
    let updated = update_store_file(&config.accounts_store, os_random, reseal)?;
    updated.saved?;
    let detail = format!("store re-sealed from {} under the key file", previous_file.display());
    record_previous(audit, &context, Outcome::Success, ROTATION_RESUMED, detail);
    retire_previous(audit, &context, key_file);
    load_store_file(&config.accounts_store).map_err(StartupError::from)
}


/// The list and the digest of the very bytes it was parsed from.
pub fn read_compromised_digested(path: &Path) -> Result<(CompromisedSet, String), StartupError> {
    let bytes = read_public(path)?;
    Ok((load_compromised(BufReader::new(bytes.as_slice()))?, content_digest(&bytes)))
}


/// An oversize roles file is the same `RolesError::TooLarge` the CLI reports; any other read refusal keeps its `public_refusal` form.
pub fn roles_refusal(error: ConfigError) -> StartupError {
    match error {
        ConfigError::TooLarge { .. } => StartupError::from(AuthError::Roles(RolesError::TooLarge { max: MAX_ROLES_FILE_BYTES })),
        other => public_refusal(other),
    }
}


/// The catalog of the roles file and the digest of the very bytes it was parsed from; no file means the built-in catalog.
pub fn read_catalog_digested(path: Option<&Path>) -> Result<(RoleCatalog, Option<String>), StartupError> {
    match path {
        Some(file) => {
            let bytes = read_bytes_capped(file, MAX_ROLES_FILE_BYTES).map_err(roles_refusal)?;
            Ok((parse_catalog(&bytes)?, Some(content_digest(&bytes))))
        }
        None => Ok((builtin_catalog(), None)),
    }
}


pub fn current_compromised(app: &ApiState) -> Arc<CompromisedSet> {
    app.compromised.load_full()
}


pub fn auth_inputs(app: &ApiState) -> AuthInputs {
    AuthInputs {
        compromised: current_compromised(app),
        catalog: app.catalog.load_full(),
        key: app.key.load_full(),
        identity: app.identity.load_full(),
    }
}


pub fn lock_auth(app: &ApiState) -> MutexGuard<'_, State> {
    app.auth.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The roles `user` holds right now, read as one snapshot under the auth lock; empty for an unknown user or another tenant's request.
pub fn roles_of(app: &ApiState, tenant: &str, user: &str) -> Vec<String> {
    let auth = lock_auth(app);
    let same_tenant = app.identity.load().tenant == tenant;
    same_tenant
        .then(|| auth.accounts.get(user))
        .flatten()
        .map_or_else(Vec::new, |account| account.roles.iter().cloned().collect())
}


/// The accounts of `previous` that an OIDC callback created: they live in memory only, but take the revocation marker the file holds for them.
pub fn memory_only_accounts(app: &ApiState, previous: &AccountMap, stored: &AccountMap) -> AccountMap {
    let created = app.callback_accounts.lock().unwrap_or_else(PoisonError::into_inner);
    previous
        .iter()
        .filter(|(name, _)| created.contains(*name))
        .map(|(name, account)| {
            let marker = account
                .sessions_valid_after
                .max(stored.get(name).and_then(|kept| kept.sessions_valid_after));
            (
                name.clone(),
                Account {
                    sessions_valid_after: marker,
                    ..account.clone()
                },
            )
        })
        .collect()
}


/// The store's maps for `bytes`: the cached ones when the bytes hash as the cached digest, else parsed from those same bytes and cached.
pub fn parse_store_cached(app: &ApiState, bytes: &[u8]) -> Result<(AccountMap, CredentialMap), AuthError> {
    let digest = content_digest(bytes);
    let mut cache = app.store_cache.lock().unwrap_or_else(PoisonError::into_inner);
    match cache.as_ref().filter(|cached| cached.digest == digest) {
        Some(cached) => Ok((cached.accounts.clone(), cached.credentials.clone())),
        None => load_store(bytes).inspect(|(accounts, credentials)| {
            *cache = Some(StoreCache {
                digest,
                accounts: accounts.clone(),
                credentials: credentials.clone(),
            });
        }),
    }
}


/// Forgets the parsed store, so the next read parses (the accounts store moved).
pub fn clear_store_cache(app: &ApiState) {
    *app.store_cache.lock().unwrap_or_else(PoisonError::into_inner) = None;
}


/// Replaces the in-memory accounts and credentials with the file's, read once under the store lock, keeping the memory-only `oidc:` accounts.
pub fn refresh_accounts(app: &ApiState, auth: &mut State) -> Result<(), AuthError> {
    read_store_bytes_locked(&app.store_path.load())
        .and_then(|bytes| parse_store_cached(app, &bytes))
        .inspect_err(|error| tracing::warn!(%error, "account store re-read failed, the request is refused"))
        .map(|(mut accounts, credentials)| {
            accounts.extend(memory_only_accounts(app, &auth.accounts, &accounts));
            auth.accounts = accounts;
            auth.credentials = credentials;
        })
}


/// Records the account an OIDC callback created, so `memory_only_accounts` can tell it from a deleted file account.
pub fn remember_callback_account(app: &ApiState, username: &str) {
    app.callback_accounts
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(username.to_owned());
}


/// True when the session of `token` predates the revocation marker of its owner, or its owner is no longer an account at all.
pub fn session_revoked(auth: &State, token: &str) -> bool {
    auth.sessions
        .get(&hash_token(token))
        .is_some_and(|session| !auth.accounts.contains_key(&session.user) || is_revoked(&auth.accounts, session))
}


pub fn prune_attempts(attempts: &mut AttemptMap, now: OffsetDateTime) {
    attempts.retain(|_, entry| {
        entry.locked_until.is_some_and(|until| until > now)
            || entry
                .failures
                .iter()
                .any(|failed_at| now - *failed_at < Duration::seconds(FAILURE_WINDOW_SECONDS))
    });
}


pub fn auth_context<'a>(app: &'a ApiState, request_id: &'a str, verify: VerifyFn<'a>, inputs: &'a AuthInputs) -> Context<'a, File> {
    Context {
        audit: &app.audit,
        random: app.random,
        verify,
        key: &inputs.key,
        compromised: &inputs.compromised,
        catalog: &inputs.catalog,
        tenant: &inputs.identity.tenant,
        request_id,
    }
}


/// Replaces the whole sender table: a request in flight keeps the snapshot it was admitted under.
pub fn replace_senders(app: &ApiState, table: SenderTable) {
    app.senders.store(Arc::new(table));
}


/// Replaces the sender names a mail route admits, whole; the other routes keep theirs and a request in flight keeps its snapshot.
pub fn replace_mail_senders(app: &ApiState, route_key: &str, names: BTreeSet<String>) {
    let admitted = Arc::new(names);
    app.mail_senders.rcu(|current| {
        let mut next = MailSenderTable::clone(current);
        next.insert(route_key.to_owned(), admitted.clone());
        next
    });
}


/// A detached-write pool of `size` permits, the one constructor of `DetachedPool`.
pub fn detached_pool(size: u16) -> DetachedPool {
    DetachedPool {
        permits: Arc::new(Semaphore::new(usize::from(size))),
        size: u32::from(size),
    }
}
