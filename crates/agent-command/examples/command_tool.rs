use agent_command::cli::{log_dispatch, seconds_since_epoch, verify_session, write_keypair, write_signed};
use agent_command::keys::open_keys_engine;
use agent_command::release::{write_release_signature, write_release_verdict};
use agent_command::release_ledger::LedgerError;
use agent_command::sign::os_random;
use agent_command::verify::open_verifier;
use core_audit::log::{append, open_file_log};
use core_config::reload::ReloadContext;
use core_config::watch::watch_files;
use std::error::Error;
use std::io::{stderr, stdin, stdout};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const DEBOUNCE: Duration = Duration::from_millis(300);


const USAGE: &str = "usage: command_tool keygen | sign <seed-hex> <key-id> <class> <agent> <tenant> <sequence> <action> [parameter] | \
                     verify <keys-file> <state-file> <audit-file> <agent> <tenant> | \
                     release-sign <seed-file> <os> <version> <sha256> <size> | release-verify <keys-file> <os> <version> <sha256> <size> <signature>";


fn now_seconds() -> u64 {
    seconds_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH))
}


fn verify(keys_file: &str, state_file: &str, audit_file: &str, agent_id: &str, tenant: &str) -> Result<(), Box<dyn Error>> {
    let log = open_file_log(Path::new(audit_file))?;
    let context = ReloadContext {
        actor_id: "command_tool".to_owned(),
        tenant: tenant.to_owned(),
        module: "agent-command".to_owned(),
        target: keys_file.to_owned(),
        origin: "keys-reload".to_owned(),
    };
    let engine = Arc::new(open_keys_engine(
        PathBuf::from(keys_file),
        Box::new(move |entry| append(&log, entry)),
        context,
    )?);
    let _watcher = watch_files(Arc::clone(&engine), &[PathBuf::from(keys_file)], DEBOUNCE)?;
    let verifier = open_verifier(agent_id, tenant, engine, Path::new(state_file), &Arc::default(), now_seconds())?;
    verify_session(&verifier, stdin().lock(), &mut stdout(), now_seconds)?;
    Ok(())
}


/// `main` prints an error's `Debug` form: a refusal of the ledger is handed over as its text, which says what to do.
fn shown(error: LedgerError) -> Box<dyn Error> {
    match error {
        LedgerError::Release(inner) => inner.into(),
        refusal => refusal.to_string().into(),
    }
}


fn main() -> Result<(), Box<dyn Error>> {
    tracing::dispatcher::set_global_default(log_dispatch(BoxMakeWriter::new(stderr)))?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["keygen"] => Ok(write_keypair(os_random, &mut stdout())?),
        ["sign", rest @ ..] => Ok(write_signed(rest, now_seconds(), os_random, &mut stdout())?),
        ["release-sign", rest @ ..] => write_release_signature(rest, &mut stdout(), &mut stderr()).map_err(shown),
        ["release-verify", rest @ ..] => Ok(write_release_verdict(rest, now_seconds(), &mut stdout())?),
        ["verify", keys_file, state_file, audit_file, agent_id, tenant] => verify(keys_file, state_file, audit_file, agent_id, tenant),
        _ => Err(USAGE.into()),
    }
}
