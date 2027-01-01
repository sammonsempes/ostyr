use crate::error::ShellError;
use crate::model::{
    expires_at_of, key_id_of, session_id_of, EndReason, SessionHooks, ShellEnv, ShellOutcome, ShellShared, VerifiedOpenShell, PRODUCTION_BOUNDS,
    SHELL_QUEUE_CAPACITY,
};
use crate::queue::release_slot;
use crate::sealed::drive;
use crate::store::record_session;
use crate::types::{AttachFn, BuildFn, ShellSlot};
use crate::verified::check_start;
use agent_channel::error::ChannelError;
use agent_channel::model::ShellClientEnd;
use agent_channel::shell_client::attach_shell;
use futures_util::StreamExt;
use std::future::ready;
use std::io;
use std::sync::PoisonError;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;


/// The production `AttachFn`: the real `attach_shell` over the channel the session dialled.
pub fn attach_fn() -> Box<AttachFn> {
    Box::new(|channel, session_id, reader, sink| Box::pin(async move { attach_shell(channel, &session_id, reader, sink).await }))
}


/// A cleanup that left nothing behind is fine; a failure or a leftover process is not.
pub fn cleanup_verdict(cleanup: io::Result<usize>) -> Result<(), ShellError> {
    match cleanup {
        Ok(0) => Ok(()),
        Ok(left) => Err(ShellError::Leftover(left)),
        Err(source) => Err(ShellError::Cleanup(source)),
    }
}


pub fn attach_end(attached: Result<ShellClientEnd, ChannelError>) -> EndReason {
    match attached {
        Ok(end) => EndReason::Attached(end),
        Err(error) => {
            tracing::warn!(%error, "shell attach failed");
            EndReason::AttachFailed
        }
    }
}


/// Why a session logs as it does.
pub fn log_outcome(outcome: &Result<ShellOutcome, ShellError>) {
    match outcome {
        Ok(ended) => tracing::info!(session = %ended.session_id, reason = ?ended.reason, clean = ended.cleanup_clean, "shell session ended"),
        Err(error) => {
            let cause = std::error::Error::source(error).map_or_else(String::new, ToString::to_string);
            tracing::warn!(%error, %cause, "shell session refused");
        }
    }
}


/// One session: expiry, cleanup of what is left, the one-use record (burned even if the attach fails), dial, spawn, drive, cleanup on every end.
pub async fn run_shell_session(order: VerifiedOpenShell, env: &ShellEnv<'_>) -> Result<ShellOutcome, ShellError> {
    let now = (env.clock)();
    check_start(&order, now)?;
    cleanup_verdict((env.cleanup)().await)?;
    {
        let _held = env.store_lock.lock().unwrap_or_else(PoisonError::into_inner);
        record_session(&env.store_directory, env.store_owner, session_id_of(&order), expires_at_of(&order), now)?;
    }
    let channel = (env.dial)().await.map_err(ShellError::Dial)?;
    let ended = match (env.claim)(channel.clone(), key_id_of(&order).to_owned(), session_id_of(&order).to_owned()).await {
        Ok(claimed) => drive(&order, channel, claimed, env).await,
        Err(error) => {
            tracing::warn!(%error, "shell claim failed, nothing is spawned");
            Ok(EndReason::ClaimFailed)
        }
    };
    let cleanup_clean = cleanup_verdict((env.cleanup)().await)
        .inspect_err(|error| tracing::error!(%error, "shell cleanup after the session failed"))
        .is_ok();
    ended.map(|reason| ShellOutcome {
        session_id: session_id_of(&order).to_owned(),
        reason,
        cleanup_clean,
    })
}


/// Runs the queued sessions one after another; the slot is released after each one, so a new `OpenShell` is admitted only then.
pub async fn run_shell_worker(orders: mpsc::Receiver<VerifiedOpenShell>, slot: ShellSlot, env: &ShellEnv<'_>) -> u64 {
    ReceiverStream::new(orders)
        .then(|order| {
            let released = &slot;
            async move {
                let outcome = run_shell_session(order, env).await;
                log_outcome(&outcome);
                release_slot(released);
            }
        })
        .fold(0, |count, ()| ready(count + 1))
        .await
}


/// The environment of one session: what the process shares and the hooks built for that session.
pub fn session_env<'env>(shared: &'env ShellShared<'_>, hooks: &'env SessionHooks) -> ShellEnv<'env> {
    ShellEnv {
        agent_id: shared.agent_id.clone(),
        store_directory: shared.store_directory.clone(),
        store_owner: shared.store_owner,
        store_lock: &shared.store_lock,
        clock: shared.clock,
        dial: shared.dial,
        claim: shared.claim,
        spawn: hooks.spawn.as_ref(),
        attach: shared.attach,
        cleanup: hooks.cleanup.as_ref(),
        bounds: PRODUCTION_BOUNDS,
    }
}


/// The switch is read again when the session starts: an order queued before it was turned off is refused.
pub fn check_enabled(shared: &ShellShared<'_>) -> Result<(), ShellError> {
    if (shared.enabled)() {
        Ok(())
    } else {
        Err(ShellError::Disabled)
    }
}


/// When the account now resolves to another uid, the earlier uid is only counted, never swept: a live process of it refuses the session.
pub async fn clear_previous(previous: Option<&SessionHooks>, hooks: &SessionHooks) -> Result<(), ShellError> {
    match previous {
        Some(earlier) if earlier.uid != hooks.uid => match (earlier.running)().await.map_err(ShellError::Cleanup)? {
            0 => Ok(()),
            _alive => {
                let previous_uid = earlier.uid;
                tracing::warn!(previous_uid, "processes of the previous shell uid are still running");
                Err(ShellError::PreviousUidStillRunning(previous_uid))
            }
        },
        _ => Ok(()),
    }
}


/// The switch, the account resolution of this session and the cleanup of an earlier uid, in that order.
pub async fn prepare_session(
    shared: &ShellShared<'_>,
    account: &str,
    build: BuildFn,
    previous: Option<&SessionHooks>,
) -> Result<SessionHooks, ShellError> {
    check_enabled(shared)?;
    let hooks = build(account)?;
    clear_previous(previous, &hooks).await?;
    Ok(hooks)
}


/// One session with its own hooks; the hooks come back as the next session's `previous`, a refusal keeps the old ones.
pub async fn run_prepared(
    order: VerifiedOpenShell,
    shared: &ShellShared<'_>,
    account: &str,
    build: BuildFn,
    previous: Option<SessionHooks>,
) -> (Result<ShellOutcome, ShellError>, Option<SessionHooks>) {
    match prepare_session(shared, account, build, previous.as_ref()).await {
        Ok(hooks) => {
            let outcome = run_shell_session(order, &session_env(shared, &hooks)).await;
            (outcome, Some(hooks))
        }
        Err(error) => (Err(error), previous),
    }
}


/// The process-wide worker: like `run_shell_worker`, but the account is resolved and both hooks are built afresh for every session.
pub async fn run_shell_worker_with(
    orders: mpsc::Receiver<VerifiedOpenShell>,
    slot: ShellSlot,
    shared: &ShellShared<'_>,
    account: &str,
    build: BuildFn,
) -> u64 {
    let (handled, _last) = ReceiverStream::new(orders)
        .fold((0, None), |(count, previous), order| {
            let released = &slot;
            async move {
                let (outcome, kept) = run_prepared(order, shared, account, build, previous).await;
                log_outcome(&outcome);
                release_slot(released);
                (count + 1, kept)
            }
        })
        .await;
    handled
}


pub fn shell_queue() -> (mpsc::Sender<VerifiedOpenShell>, mpsc::Receiver<VerifiedOpenShell>) {
    mpsc::channel(SHELL_QUEUE_CAPACITY)
}
