//! The SNMP v3 GET client for one plan entry: discovery, one authenticated and encrypted GET, every wait bounded, every datagram counted.

use crate::model::{AuthProtocol, PlanEntry, PrivProtocol, SnmpVersion};
use crate::snmp_codec::{
    encode_discovery, open_unverified, open_verified, report_class, seal, Pdu, PduKind, Reply, ReportClass, SealRequest, Unverified, VarBind,
    VarValue, MAX_DATAGRAM_BYTES,
};
use crate::snmp_credentials::Credentials;
use crate::snmp_error::{AuthFailure, CodecError, SnmpError};
use crate::snmp_random::{random_id, random_seed};
use crate::snmp_text::describe;
use crate::snmp_usm::{derive_keys, UsmKeys};
use crate::types::{ElapsedFn, IdFn, ReceiveFn, SaltFn, SendFn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};


pub const SNMP_PORT: u16 = 161;


pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);


pub const ATTEMPTS: usize = 2;


pub const DEADLINE: Duration = Duration::from_secs(12);


pub const MAX_DISCARDS: usize = 64;


pub const MAX_STEPS: usize = 512;


pub const WINDOW_SECONDS: u32 = 150;


pub const MAX_ENGINE_BOOTS: u32 = 2_147_483_647;


pub const UPTIME_OID: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];


pub const NAME_OID: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 5, 0];


pub const DESCRIPTION_OID: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 1, 0];


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollSettings {
    pub port: u16,
    pub request_timeout: Duration,
    pub attempts: usize,
    pub deadline: Duration,
    pub max_discards: usize,
}


impl Default for PollSettings {
    fn default() -> Self {
        Self {
            port: SNMP_PORT,
            request_timeout: REQUEST_TIMEOUT,
            attempts: ATTEMPTS,
            deadline: DEADLINE,
            max_discards: MAX_DISCARDS,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpReading {
    pub uptime_ticks: u32,
    pub name: String,
    pub description: String,
}


/// One counter per reason a datagram was ignored.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Discards {
    pub spoofed_reply: usize,
    pub oversized: usize,
    pub malformed: usize,
    pub authentication: usize,
    pub engine: usize,
    pub msg_id: usize,
    pub request_id: usize,
    pub window: usize,
    pub unencrypted: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardKind {
    SpoofedReply,
    Oversized,
    Malformed,
    Authentication,
    Engine,
    MsgId,
    RequestId,
    Window,
    Unencrypted,
}


#[derive(Debug)]
pub struct CallOutcome {
    pub result: Result<SnmpReading, SnmpError>,
    pub discarded: Discards,
}


/// The socket, the clock and the randomness of one call, injected.
pub struct Wire<'a> {
    pub target: SocketAddr,
    pub send: &'a mut SendFn<'a>,
    pub receive: &'a mut ReceiveFn<'a>,
    pub elapsed: &'a mut ElapsedFn<'a>,
    pub new_id: IdFn,
    pub new_salt: SaltFn,
}


pub struct Ids {
    pub discovery: u32,
    pub message: u32,
    pub request: u32,
    pub salt_seed: u64,
}


pub enum Phase {
    Discovery,
    Get(UsmKeys),
}


/// The engine's boots and time as last seen in an authenticated message, and when.
pub struct Reference {
    pub boots: u32,
    pub time: u32,
    pub at: Duration,
}


pub struct Call {
    pub phase: Phase,
    pub sent: bool,
    pub attempt: usize,
    pub started: Duration,
    pub seals: u64,
    pub window_retried: bool,
    pub reference: Option<Reference>,
    pub ids: Ids,
}


pub enum Step {
    Continue(Call),
    Done(SnmpReading),
}


pub enum Heard {
    Discard(DiscardKind),
    Fail(SnmpError),
    Unverified(Unverified),
    Reply(Reply),
}


pub struct Context<'c, 'w> {
    pub settings: &'c PollSettings,
    pub credentials: &'c Credentials,
    pub protocols: (AuthProtocol, PrivProtocol),
    pub wire: &'c mut Wire<'w>,
    pub discards: &'c mut Discards,
}


pub fn count(discards: &mut Discards, kind: DiscardKind) {
    let counter = match kind {
        DiscardKind::SpoofedReply => &mut discards.spoofed_reply,
        DiscardKind::Oversized => &mut discards.oversized,
        DiscardKind::Malformed => &mut discards.malformed,
        DiscardKind::Authentication => &mut discards.authentication,
        DiscardKind::Engine => &mut discards.engine,
        DiscardKind::MsgId => &mut discards.msg_id,
        DiscardKind::RequestId => &mut discards.request_id,
        DiscardKind::Window => &mut discards.window,
        DiscardKind::Unencrypted => &mut discards.unencrypted,
    };
    *counter = counter.saturating_add(1);
}


pub fn total(discards: &Discards) -> usize {
    [
        discards.spoofed_reply,
        discards.oversized,
        discards.malformed,
        discards.authentication,
        discards.engine,
        discards.msg_id,
        discards.request_id,
        discards.window,
        discards.unencrypted,
    ]
    .iter()
    .fold(0, |sum, value| sum.saturating_add(*value))
}


pub fn discard(call: Call, context: &mut Context, kind: DiscardKind) -> Result<Step, SnmpError> {
    count(context.discards, kind);
    if total(context.discards) > context.settings.max_discards {
        Err(SnmpError::Flooded)
    } else {
        Ok(Step::Continue(call))
    }
}


pub fn timeout_error(phase: &Phase) -> SnmpError {
    match phase {
        Phase::Discovery => SnmpError::Timeout,
        Phase::Get(_) => SnmpError::Auth(AuthFailure::NoAnswer),
    }
}


/// The boots and time to send: the last authenticated values moved forward by the local clock, or zeroes before any.
pub fn estimate(reference: &Option<Reference>, now: Duration) -> (u32, u32) {
    match reference {
        Some(seen) => {
            let passed = u32::try_from(now.saturating_sub(seen.at).as_secs()).unwrap_or(u32::MAX);
            (seen.boots, seen.time.saturating_add(passed))
        }
        None => (0, 0),
    }
}


/// RFC 3414 timeliness against the first authenticated message of the call: same boots, time within the window.
pub fn window_ok(reference: &Option<Reference>, boots: u32, time: u32, arrived: Duration) -> bool {
    let (expected_boots, expected_time) = estimate(reference, arrived);
    boots <= MAX_ENGINE_BOOTS && (reference.is_none() || (boots == expected_boots && time.abs_diff(expected_time) <= WINDOW_SECONDS))
}


pub fn get_pdu(request_id: u32) -> Pdu {
    Pdu {
        kind: PduKind::Get,
        request_id,
        error_status: 0,
        error_index: 0,
        varbinds: [UPTIME_OID, NAME_OID, DESCRIPTION_OID]
            .iter()
            .map(|arcs| VarBind {
                oid: arcs.to_vec(),
                value: VarValue::Null,
            })
            .collect(),
    }
}


pub fn datagram_for(call: &Call, context: &Context, now: Duration) -> Result<Vec<u8>, SnmpError> {
    match &call.phase {
        Phase::Discovery => Ok(encode_discovery(call.ids.discovery)?),
        Phase::Get(keys) => {
            let salt = call.ids.salt_seed.wrapping_add(call.seals).to_be_bytes();
            let (engine_boots, engine_time) = estimate(&call.reference, now);
            let pdu = get_pdu(call.ids.request);
            let request = SealRequest {
                msg_id: call.ids.message,
                engine_boots,
                engine_time,
                user_name: &context.credentials.username,
                salt,
                encrypt: true,
                reportable: true,
                pdu: &pdu,
            };
            Ok(seal(keys, &request)?)
        }
    }
}


pub fn transmit(call: Call, context: &mut Context, now: Duration) -> Result<Step, SnmpError> {
    if now >= context.settings.deadline {
        Err(timeout_error(&call.phase))
    } else {
        let data = datagram_for(&call, context, now)?;
        (context.wire.send)(&data).map_err(SnmpError::Socket)?;
        Ok(Step::Continue(Call {
            sent: true,
            started: now,
            seals: call.seals.wrapping_add(1),
            ..call
        }))
    }
}


/// The attempt ran out of time: the next attempt, or the phase's timeout.
pub fn expire(call: Call, context: &mut Context, now: Duration) -> Result<Step, SnmpError> {
    if now < context.settings.deadline && call.attempt.saturating_add(1) < context.settings.attempts {
        Ok(Step::Continue(Call {
            sent: false,
            attempt: call.attempt.saturating_add(1),
            ..call
        }))
    } else {
        Err(timeout_error(&call.phase))
    }
}


/// The shorter of what the attempt and the call may still wait, if either is left.
pub fn wait_left(call: &Call, settings: &PollSettings, now: Duration) -> Option<Duration> {
    let global = settings.deadline.checked_sub(now).filter(|left| !left.is_zero());
    let attempt = call
        .started
        .saturating_add(settings.request_timeout)
        .checked_sub(now)
        .filter(|left| !left.is_zero());
    global.zip(attempt).map(|(first, second)| first.min(second))
}


pub fn expected_msg_id(call: &Call) -> u32 {
    match call.phase {
        Phase::Discovery => call.ids.discovery,
        Phase::Get(_) => call.ids.message,
    }
}


pub fn hear_keyed(keys: &UsmKeys, data: &[u8]) -> Heard {
    match open_verified(keys, data) {
        Ok(reply) => Heard::Reply(reply),
        Err(CodecError::Flags) => open_unverified(data).map_or(Heard::Discard(DiscardKind::Malformed), Heard::Unverified),
        Err(CodecError::Authentication) => Heard::Discard(DiscardKind::Authentication),
        Err(CodecError::Engine) => Heard::Discard(DiscardKind::Engine),
        Err(CodecError::Decryption) => Heard::Fail(SnmpError::Auth(AuthFailure::Decryption)),
        Err(_) => Heard::Discard(DiscardKind::Malformed),
    }
}


pub fn hear(phase: &Phase, data: &[u8]) -> Heard {
    match phase {
        Phase::Discovery => open_unverified(data).map_or(Heard::Discard(DiscardKind::Malformed), Heard::Unverified),
        Phase::Get(keys) => hear_keyed(keys, data),
    }
}


/// The discovery report holds the engine id: the keys are localised with it and the GET phase begins.
pub fn start_get(call: Call, context: &mut Context, engine_id: &[u8]) -> Result<Step, SnmpError> {
    if engine_id.is_empty() {
        discard(call, context, DiscardKind::Engine)
    } else {
        let (auth, privacy) = context.protocols;
        let keys = derive_keys(
            auth,
            privacy,
            context.credentials.auth_password.as_bytes(),
            context.credentials.priv_password.as_bytes(),
            engine_id,
        );
        Ok(Step::Continue(Call {
            phase: Phase::Get(keys),
            sent: false,
            attempt: 0,
            ..call
        }))
    }
}


/// A report without authentication: only a discovery answer or a refusal naming the cause (Net-SNMP sends one for a wrong digest).
pub fn on_unverified(call: Call, context: &mut Context, unverified: Unverified) -> Result<Step, SnmpError> {
    let class = report_class(&unverified.pdu);
    match (unverified.msg_id == expected_msg_id(&call), unverified.pdu.kind, &call.phase) {
        (false, _, _) => discard(call, context, DiscardKind::MsgId),
        (_, PduKind::Report, Phase::Discovery) => start_get(call, context, &unverified.engine_id),
        (_, PduKind::Report, Phase::Get(_)) if class == ReportClass::WrongDigest => Err(SnmpError::Auth(AuthFailure::WrongDigest)),
        (_, PduKind::Report, Phase::Get(_)) => Err(SnmpError::Report(class)),
        _ => discard(call, context, DiscardKind::Malformed),
    }
}


/// An authenticated report: a not-in-time-window one carries the real boots and time and earns one retry, any other ends the call.
pub fn on_report(call: Call, reply: &Reply, arrived: Duration) -> Result<Step, SnmpError> {
    let class = report_class(&reply.pdu);
    if class == ReportClass::NotInTimeWindow && !call.window_retried {
        Ok(Step::Continue(Call {
            reference: Some(Reference {
                boots: reply.engine_boots,
                time: reply.engine_time,
                at: arrived,
            }),
            window_retried: true,
            sent: false,
            attempt: 0,
            ..call
        }))
    } else {
        Err(SnmpError::Report(class))
    }
}


pub fn on_response(call: Call, context: &mut Context, reply: &Reply) -> Result<Step, SnmpError> {
    if !reply.encrypted {
        discard(call, context, DiscardKind::Unencrypted)
    } else if reply.pdu.request_id != call.ids.request {
        discard(call, context, DiscardKind::RequestId)
    } else {
        reading_of(&reply.pdu).map(Step::Done)
    }
}


pub fn on_reply(call: Call, context: &mut Context, reply: Reply, arrived: Duration) -> Result<Step, SnmpError> {
    let in_window = window_ok(&call.reference, reply.engine_boots, reply.engine_time, arrived);
    match (reply.msg_id == call.ids.message, in_window, reply.pdu.kind) {
        (false, _, _) => discard(call, context, DiscardKind::MsgId),
        (_, false, _) => discard(call, context, DiscardKind::Window),
        (_, _, PduKind::Report) => on_report(call, &reply, arrived),
        (_, _, PduKind::Response) => on_response(call, context, &reply),
        _ => discard(call, context, DiscardKind::Malformed),
    }
}


pub fn value_of<'a>(pdu: &'a Pdu, oid: &[u64]) -> Option<&'a VarValue> {
    pdu.varbinds
        .iter()
        .find(|varbind| varbind.oid.as_slice() == oid)
        .map(|varbind| &varbind.value)
}


pub fn text_of(pdu: &Pdu, oid: &[u64], field: &'static str) -> Result<String, SnmpError> {
    match value_of(pdu, oid) {
        Some(VarValue::OctetString(bytes)) => Ok(describe(bytes)),
        _ => Err(SnmpError::Shape(field)),
    }
}


pub fn reading_of(pdu: &Pdu) -> Result<SnmpReading, SnmpError> {
    let uptime_ticks = match (pdu.error_status, value_of(pdu, &UPTIME_OID)) {
        (0, Some(VarValue::TimeTicks(ticks))) => Ok(*ticks),
        (0, _) => Err(SnmpError::Shape("uptime")),
        _ => Err(SnmpError::Shape("error_status")),
    }?;
    Ok(SnmpReading {
        uptime_ticks,
        name: text_of(pdu, &NAME_OID, "name")?,
        description: text_of(pdu, &DESCRIPTION_OID, "description")?,
    })
}


pub fn settle(call: Call, context: &mut Context, heard: Heard, arrived: Duration) -> Result<Step, SnmpError> {
    match heard {
        Heard::Discard(kind) => discard(call, context, kind),
        Heard::Fail(error) => Err(error),
        Heard::Unverified(unverified) => on_unverified(call, context, unverified),
        Heard::Reply(reply) => on_reply(call, context, reply, arrived),
    }
}


/// A datagram from the target, within the size bound, goes to the parser; anything else is counted and the wait goes on.
pub fn accept(call: Call, context: &mut Context, data: Option<&[u8]>, from: SocketAddr) -> Result<Step, SnmpError> {
    let arrived = (context.wire.elapsed)();
    match data {
        None => discard(call, context, DiscardKind::Malformed),
        Some(_) if from != context.wire.target => discard(call, context, DiscardKind::SpoofedReply),
        Some(bytes) if bytes.len() > MAX_DATAGRAM_BYTES => discard(call, context, DiscardKind::Oversized),
        Some(bytes) => {
            let heard = hear(&call.phase, bytes);
            settle(call, context, heard, arrived)
        }
    }
}


pub fn receive_one(call: Call, context: &mut Context, wait: Duration) -> Result<Step, SnmpError> {
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES + 1];
    let received = (context.wire.receive)(&mut buffer, wait).map_err(SnmpError::Socket)?;
    match received {
        None => Ok(Step::Continue(call)),
        Some((length, from)) => accept(call, context, buffer.get(..length), from),
    }
}


pub fn advance(call: Call, context: &mut Context) -> Result<Step, SnmpError> {
    let now = (context.wire.elapsed)();
    match (call.sent, wait_left(&call, context.settings, now)) {
        (false, _) => transmit(call, context, now),
        (true, Some(wait)) => receive_one(call, context, wait),
        (true, None) => expire(call, context, now),
    }
}


pub fn run(
    credentials: &Credentials,
    protocols: (AuthProtocol, PrivProtocol),
    settings: &PollSettings,
    wire: &mut Wire,
    discards: &mut Discards,
) -> Result<SnmpReading, SnmpError> {
    let ids = Ids {
        discovery: (wire.new_id)()?,
        message: (wire.new_id)()?,
        request: (wire.new_id)()?,
        salt_seed: u64::from_be_bytes((wire.new_salt)()?),
    };
    let first = Call {
        phase: Phase::Discovery,
        sent: false,
        attempt: 0,
        started: Duration::ZERO,
        seals: 0,
        window_retried: false,
        reference: None,
        ids,
    };
    let mut context = Context {
        settings,
        credentials,
        protocols,
        wire,
        discards,
    };
    let last = (0..MAX_STEPS).try_fold(Step::Continue(first), |step, _| match step {
        Step::Continue(call) => advance(call, &mut context),
        done => Ok(done),
    })?;
    match last {
        Step::Done(reading) => Ok(reading),
        Step::Continue(_) => Err(SnmpError::Timeout),
    }
}


/// The whole call over an injected wire: the result and the counters of every ignored datagram.
pub fn poll_with(credentials: &Credentials, protocols: (AuthProtocol, PrivProtocol), settings: &PollSettings, wire: &mut Wire) -> CallOutcome {
    let mut discarded = Discards::default();
    let result = run(credentials, protocols, settings, wire, &mut discarded);
    CallOutcome { result, discarded }
}


/// Only v3 is spoken, with both protocols declared.
pub fn protocols_of(entry: &PlanEntry) -> Result<(AuthProtocol, PrivProtocol), SnmpError> {
    match (entry.version, entry.auth_protocol, entry.priv_protocol) {
        (SnmpVersion::V3, Some(auth), Some(privacy)) => Ok((auth, privacy)),
        (SnmpVersion::V3, _, _) => Err(SnmpError::Settings),
        _ => Err(SnmpError::InsecureVersion),
    }
}


pub fn open_socket(target: SocketAddr) -> Result<UdpSocket, SnmpError> {
    let local = match target.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    UdpSocket::bind(SocketAddr::new(local, 0)).map_err(SnmpError::Socket)
}


/// A read timeout is `None`, any other failure is kept.
pub fn timeout_as_none(result: io::Result<(usize, SocketAddr)>) -> io::Result<Option<(usize, SocketAddr)>> {
    match result {
        Ok(received) => Ok(Some(received)),
        Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Ok(None),
        Err(error) => Err(error),
    }
}


pub fn receive_from(socket: &UdpSocket, buffer: &mut [u8], wait: Duration) -> io::Result<Option<(usize, SocketAddr)>> {
    socket.set_read_timeout(Some(wait))?;
    timeout_as_none(socket.recv_from(buffer))
}


/// Reads `sysUpTime.0`, `sysName.0` and `sysDescr.0` of the entry's first address over SNMP v3 authPriv.
pub fn poll_entry(entry: &PlanEntry, credentials: &Credentials, settings: &PollSettings) -> Result<SnmpReading, SnmpError> {
    let protocols = protocols_of(entry)?;
    let address = entry.addresses.first().ok_or(SnmpError::Settings)?;
    let target = SocketAddr::new(*address, settings.port);
    let socket = open_socket(target)?;
    let start = Instant::now();
    let mut send = |data: &[u8]| socket.send_to(data, target).map(drop);
    let mut receive = |buffer: &mut [u8], wait: Duration| receive_from(&socket, buffer, wait);
    let mut elapsed = || start.elapsed();
    let mut wire = Wire {
        target,
        send: &mut send,
        receive: &mut receive,
        elapsed: &mut elapsed,
        new_id: random_id,
        new_salt: random_seed,
    };
    let outcome = poll_with(credentials, protocols, settings, &mut wire);
    let counters = outcome.discarded;
    let ignored = total(&counters);
    if ignored > 0 {
        tracing::warn!(ignored, ?counters, "snmp datagrams ignored");
    }
    outcome.result
}
