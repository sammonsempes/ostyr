use self::types::Responder;
use network_devices::model::{AuthProtocol, PrivProtocol};
use network_devices::snmp_client::{Discards, Wire, SNMP_PORT, WINDOW_SECONDS};
use network_devices::snmp_codec::{
    encode_message, encode_scoped_pdu, open_unverified, open_verified, seal, Pdu, PduKind, SealRequest, UsmParameters, VarBind, VarValue,
    USM_STATS_PREFIX,
};
use network_devices::snmp_error::SnmpError;
use network_devices::snmp_usm::{derive_keys, UsmKeys, SALT_BYTES};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;


pub mod types;


pub const AUTH_PASSWORD: &str = "labauthpass1";


pub const PRIVATE_PASSWORD: &str = "labprivpass1";


pub const ENGINE_ID: [u8; 12] = [0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3, 4, 5, 6, 7];


pub const FIXED_ID: u32 = 0x1234;


pub const HOST: [u8; 4] = [192, 0, 2, 10];


pub const OTHER_PORT: u16 = 162;


pub const AGENT_TIME: u32 = 24;


pub const AGENT_UPTIME: u32 = 2445;


pub const REPLY_BYTE: u8 = 9;


pub const UPTIME: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];


pub const NAME: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 5, 0];


pub const DESCRIPTION: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 1, 0];


pub const REPLY_SALT: [u8; SALT_BYTES] = [REPLY_BYTE; SALT_BYTES];


pub const UNKNOWN_ENGINE_IDS: u64 = 4;


pub const NOT_IN_TIME_WINDOWS: u64 = 2;


pub const WRONG_DIGESTS: u64 = 5;


pub struct Agent {
    pub keys: UsmKeys,
    pub boots: u32,
    pub time: u32,
    pub uptime: u32,
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    pub id_shift: u32,
    pub request_shift: u32,
    pub encrypt_responses: bool,
    pub varbinds: Option<Vec<VarBind>>,
    pub error_status: u32,
}


pub fn target() -> SocketAddr {
    SocketAddr::from((HOST, SNMP_PORT))
}


pub fn other_port() -> SocketAddr {
    SocketAddr::from((HOST, OTHER_PORT))
}


pub fn agent_with(auth: AuthProtocol, privacy: PrivProtocol, auth_password: &str, priv_password: &str) -> Agent {
    Agent {
        keys: derive_keys(auth, privacy, auth_password.as_bytes(), priv_password.as_bytes(), &ENGINE_ID),
        boots: 1,
        time: AGENT_TIME,
        uptime: AGENT_UPTIME,
        name: b"nw1a-lab".to_vec(),
        description: b"Linux nw1a-lab".to_vec(),
        id_shift: 0,
        request_shift: 0,
        encrypt_responses: true,
        varbinds: None,
        error_status: 0,
    }
}


pub fn standard_agent() -> Agent {
    agent_with(AuthProtocol::Sha256, PrivProtocol::Aes128, AUTH_PASSWORD, PRIVATE_PASSWORD)
}


pub fn standard_varbinds(agent: &Agent) -> Vec<VarBind> {
    vec![
        VarBind {
            oid: UPTIME.to_vec(),
            value: VarValue::TimeTicks(agent.uptime),
        },
        VarBind {
            oid: NAME.to_vec(),
            value: VarValue::OctetString(agent.name.clone()),
        },
        VarBind {
            oid: DESCRIPTION.to_vec(),
            value: VarValue::OctetString(agent.description.clone()),
        },
    ]
}


pub fn report_pdu(counter: u64, kind: PduKind) -> Pdu {
    Pdu {
        kind,
        request_id: 0,
        error_status: 0,
        error_index: 0,
        varbinds: vec![VarBind {
            oid: [USM_STATS_PREFIX.to_vec(), vec![counter, 0]].concat(),
            value: VarValue::Integer(1),
        }],
    }
}


pub fn engine_usm(engine_id: &[u8]) -> UsmParameters {
    UsmParameters {
        engine_id: engine_id.to_vec(),
        engine_boots: 1,
        engine_time: AGENT_TIME,
        user_name: String::new(),
        authentication: Vec::new(),
        privacy: Vec::new(),
    }
}


pub fn flags0_message(engine_id: &[u8], msg_id: u32, pdu: &Pdu) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode_message(msg_id, 0, &engine_usm(engine_id), &encode_scoped_pdu(&[], pdu)?)?)
}


pub fn flags0_report(engine_id: &[u8], msg_id: u32, counter: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    flags0_message(engine_id, msg_id, &report_pdu(counter, PduKind::Report))
}


pub fn sealed(keys: &UsmKeys, msg_id: u32, boots: u32, time: u32, encrypt: bool, pdu: &Pdu) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let request = SealRequest {
        msg_id,
        engine_boots: boots,
        engine_time: time,
        user_name: "lab",
        salt: REPLY_SALT,
        encrypt,
        reportable: false,
        pdu,
    };
    Ok(seal(keys, &request)?)
}


pub fn response_pdu(agent: &Agent, request_id: u32) -> Pdu {
    Pdu {
        kind: PduKind::Response,
        request_id: request_id.wrapping_add(agent.request_shift),
        error_status: agent.error_status,
        error_index: 0,
        varbinds: agent.varbinds.clone().unwrap_or_else(|| standard_varbinds(agent)),
    }
}


pub fn window_report(agent: &Agent, msg_id: u32) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    sealed(
        &agent.keys,
        msg_id.wrapping_add(agent.id_shift),
        agent.boots,
        agent.time,
        false,
        &report_pdu(NOT_IN_TIME_WINDOWS, PduKind::Report),
    )
}


pub fn response(agent: &Agent, msg_id: u32, request_id: u32) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    sealed(
        &agent.keys,
        msg_id.wrapping_add(agent.id_shift),
        agent.boots,
        agent.time,
        agent.encrypt_responses,
        &response_pdu(agent, request_id),
    )
}


pub fn in_window(agent: &Agent, boots: u32, time: u32) -> bool {
    boots == agent.boots && time.abs_diff(agent.time) <= WINDOW_SECONDS
}


/// What a standard Net-SNMP agent answers: a discovery report, a time-window report, then the response.
pub fn answer(agent: &Agent, request: &[u8]) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    if let Ok(discovery) = open_unverified(request) {
        Ok(vec![flags0_report(
            &ENGINE_ID,
            discovery.msg_id.wrapping_add(agent.id_shift),
            UNKNOWN_ENGINE_IDS,
        )?])
    } else if let Ok(asked) = open_verified(&agent.keys, request) {
        if in_window(agent, asked.engine_boots, asked.engine_time) {
            Ok(vec![response(agent, asked.msg_id, asked.pdu.request_id)?])
        } else {
            Ok(vec![window_report(agent, asked.msg_id)?])
        }
    } else {
        Ok(Vec::new())
    }
}


pub struct Setup {
    pub advance: bool,
    pub deliver_advance: Duration,
    pub new_id: fn() -> Result<u32, SnmpError>,
    pub new_salt: fn() -> Result<[u8; SALT_BYTES], SnmpError>,
    pub fail_send: bool,
    pub fail_receive: bool,
    pub oversize_length: Option<usize>,
}


pub fn fixed_id() -> Result<u32, SnmpError> {
    Ok(FIXED_ID)
}


pub fn counting_salt() -> Result<[u8; SALT_BYTES], SnmpError> {
    Ok([0; SALT_BYTES])
}


pub fn failing_id() -> Result<u32, SnmpError> {
    Err(SnmpError::Entropy)
}


pub fn failing_salt() -> Result<[u8; SALT_BYTES], SnmpError> {
    Err(SnmpError::Entropy)
}


impl Default for Setup {
    fn default() -> Self {
        Self {
            advance: true,
            deliver_advance: Duration::ZERO,
            new_id: fixed_id,
            new_salt: counting_salt,
            fail_send: false,
            fail_receive: false,
            oversize_length: None,
        }
    }
}


pub struct Trace {
    pub sent: Vec<Vec<u8>>,
    pub waits: Vec<Duration>,
    pub clock: Duration,
}


pub struct Run {
    pub result: Result<network_devices::snmp_client::SnmpReading, SnmpError>,
    pub discarded: Discards,
    pub trace: Trace,
}


pub fn run_scripted(
    credentials: &network_devices::snmp_credentials::Credentials,
    protocols: (AuthProtocol, PrivProtocol),
    settings: &network_devices::snmp_client::PollSettings,
    setup: &Setup,
    respond: &Responder,
) -> Run {
    let sent: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
    let queue: RefCell<VecDeque<(Vec<u8>, SocketAddr)>> = RefCell::new(VecDeque::new());
    let waits: RefCell<Vec<Duration>> = RefCell::new(Vec::new());
    let clock = Cell::new(Duration::ZERO);
    let mut send = |data: &[u8]| {
        let index = sent.borrow().len();
        sent.borrow_mut().push(data.to_vec());
        queue.borrow_mut().extend(respond(index, data));
        if setup.fail_send {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            Ok(())
        }
    };
    let mut receive = |buffer: &mut [u8], wait: Duration| {
        waits.borrow_mut().push(wait);
        let next = queue.borrow_mut().pop_front();
        match (setup.fail_receive, next) {
            (true, _) => Err(io::Error::from(io::ErrorKind::ConnectionReset)),
            (false, Some((datagram, from))) => {
                let copied = datagram.len().min(buffer.len());
                buffer.iter_mut().zip(datagram.iter()).for_each(|(slot, byte)| *slot = *byte);
                clock.set(clock.get() + setup.deliver_advance);
                Ok(Some((setup.oversize_length.unwrap_or(copied), from)))
            }
            (false, None) => {
                if setup.advance {
                    clock.set(clock.get() + wait);
                }
                Ok(None)
            }
        }
    };
    let mut elapsed = || clock.get();
    let mut wire = Wire {
        target: target(),
        send: &mut send,
        receive: &mut receive,
        elapsed: &mut elapsed,
        new_id: setup.new_id,
        new_salt: setup.new_salt,
    };
    let outcome = network_devices::snmp_client::poll_with(credentials, protocols, settings, &mut wire);
    Run {
        result: outcome.result,
        discarded: outcome.discarded,
        trace: Trace {
            sent: sent.take(),
            waits: waits.take(),
            clock: clock.get(),
        },
    }
}
