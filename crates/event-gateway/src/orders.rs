use crate::error::GatewayError;
use crate::model::{Gateway, OrderCursor, Refusals};
use crate::publish::{admit, check_identity, count_refusal};
use crate::session::{session_for, settings_of};
use crate::shell_gate::gate_from_order;
use crate::types::OrderStep;
use agent_channel::commands::MAX_ENVELOPE_FILE_BYTES;
use agent_channel::model::{Identity, MAX_SUBSCRIBE_ENVELOPES};
use agent_channel::types::{CommandSource, CommandStream};
use async_nats::jetstream::message::StreamMessage;
use async_nats::jetstream::stream::{DirectGetError, DirectGetErrorKind};
use futures_util::future;
use futures_util::stream::{self, StreamExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tracing::warn;


/// The subject prefix command-issue publishes orders on; a test pins `order_subject` to its function.
pub const ORDERS_SUBJECT_PREFIX: &str = "orders";


/// The JetStream stream holding the orders, read through direct gets only.
pub const ORDERS_STREAM: &str = "orders";


/// The subject of one agent's orders, built from the certificate identity only.
pub fn order_subject(tenant: &str, agent: &str) -> String {
    format!("{ORDERS_SUBJECT_PREFIX}.{tenant}.{agent}")
}


/// Busy and backing off have their own counter, everything else is a failed read.
pub fn order_counter<'a>(refusals: &'a Refusals, error: &GatewayError) -> &'a AtomicU64 {
    match error {
        GatewayError::Busy { .. } => &refusals.orders_busy,
        GatewayError::BackingOff => &refusals.orders_backing_off,
        _ => &refusals.orders_failed,
    }
}


/// Counts and logs the failure that ends a stream; the text is fixed, never a NATS error body.
pub fn end_stream(refusals: &Refusals, error: &GatewayError) {
    order_counter(refusals, error).fetch_add(1, Ordering::SeqCst);
    warn!(%error, "orders not relayed");
}


/// A missing message is the normal end of the queue; every other error text is peer text and is dropped.
pub fn read_failure(error: DirectGetError) -> Result<Option<StreamMessage>, GatewayError> {
    if error.kind() == DirectGetErrorKind::NotFound {
        Ok(None)
    } else {
        Err(GatewayError::OrdersFailed)
    }
}


/// The reply must be the subject asked for, at or after the sequence asked for.
pub fn checked_reply(message: StreamMessage, subject: &str, next: u64) -> Result<StreamMessage, GatewayError> {
    if message.subject.as_str() == subject && message.sequence >= next {
        Ok(message)
    } else {
        Err(GatewayError::OrdersReply)
    }
}


/// One direct get on the `orders` stream; `None` is the end of the queue.
pub async fn get_order(gateway: &Gateway, subject: &str, next: u64) -> Result<Option<StreamMessage>, GatewayError> {
    get_from_stream(gateway, ORDERS_STREAM, subject, next).await
}


/// One direct get under one in-flight place, released before the payload is yielded.
pub async fn get_from_stream(gateway: &Gateway, name: &str, subject: &str, next: u64) -> Result<Option<StreamMessage>, GatewayError> {
    let settings = settings_of(gateway);
    let (_client, jetstream) = session_for(gateway, &settings).await?;
    let _slot = admit(&gateway.orders_in_flight, settings.max_orders_fetches)?;
    let stream = jetstream.get_stream_no_info(name).await.map_err(|_error| GatewayError::OrdersFailed)?;
    match stream.direct_get_next_for_subject(subject, Some(next)).await {
        Ok(message) => checked_reply(message, subject, next).map(Some),
        Err(error) => read_failure(error),
    }
}


/// True when the payload fits `MAX_ENVELOPE_FILE_BYTES`; a larger one is counted and logged by size only.
pub fn within_limit(refusals: &Refusals, size: usize) -> bool {
    let fits = u64::try_from(size).is_ok_and(|bytes| bytes <= MAX_ENVELOPE_FILE_BYTES);
    if !fits {
        refusals.orders_oversized.fetch_add(1, Ordering::SeqCst);
        warn!(size, "order too large, skipped");
    }
    fits
}


/// The cursor after one message, with the payload to relay or `None` for a skipped one; a sequence that cannot advance ends the stream.
pub fn accept_order(cursor: OrderCursor, message: StreamMessage) -> OrderStep {
    match message.sequence.checked_add(1) {
        Some(next) => {
            let relayed = within_limit(&cursor.gateway.refusals, message.payload.len()).then(|| message.payload.to_vec());
            relayed
                .iter()
                .for_each(|payload| gate_from_order(&cursor.gateway, &cursor.identity, payload));
            cursor
                .gateway
                .refusals
                .orders_delivered
                .fetch_add(u64::from(relayed.is_some()), Ordering::SeqCst);
            Some((
                relayed,
                OrderCursor {
                    next,
                    gets_left: cursor.gets_left.saturating_sub(1),
                    ..cursor
                },
            ))
        }
        None => {
            end_stream(&cursor.gateway.refusals, &GatewayError::OrdersReply);
            None
        }
    }
}


/// One step of the walk: a get, then the payload or the end.
pub async fn next_order(cursor: OrderCursor) -> OrderStep {
    if cursor.gets_left == 0 {
        None
    } else {
        match get_order(&cursor.gateway, &cursor.subject, cursor.next).await {
            Ok(Some(message)) => accept_order(cursor, message),
            Ok(None) => None,
            Err(error) => {
                end_stream(&cursor.gateway.refusals, &error);
                None
            }
        }
    }
}


/// The orders of one identity in stream order, at most `MAX_SUBSCRIBE_ENVELOPES` gets; an identity the subject grammar refuses gets an empty stream and no NATS request.
pub fn order_stream(gateway: Arc<Gateway>, identity: &Identity) -> CommandStream {
    match check_identity(identity) {
        Ok(()) => {
            let cursor = OrderCursor {
                subject: order_subject(&identity.tenant, &identity.agent_id),
                identity: identity.clone(),
                gateway,
                next: 1,
                gets_left: MAX_SUBSCRIBE_ENVELOPES,
            };
            Box::pin(stream::unfold(cursor, next_order).filter_map(future::ready))
        }
        Err(error) => {
            count_refusal(&gateway.refusals, &error);
            warn!(%error, "orders not relayed");
            Box::pin(stream::empty())
        }
    }
}


/// The command source of the gateway: each subscription reads the agent's own orders subject from the `orders` stream.
pub fn orders_source(gateway: Arc<Gateway>) -> CommandSource {
    Box::new(move |identity| order_stream(Arc::clone(&gateway), &identity))
}
