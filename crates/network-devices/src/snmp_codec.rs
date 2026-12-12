//! SNMP v3 message codec for one GET: encode and seal a request, open a reply. No socket, no clock, no randomness: the caller supplies every number.

use crate::snmp_ber::{integer, null, octet_string, oid, sequence, tlv, TAG_PDU_BASE, TAG_TIME_TICKS};
use crate::snmp_error::CodecError;
use crate::snmp_usm::{authenticate, decrypt, encrypt, initialisation_vector, mac_bytes, verify, UsmKeys, SALT_BYTES};
use snmp_parser::{
    parse_snmp_v3, ObjectSyntax, PduType, ScopedPduData, SecurityModel, SecurityParameters, SnmpPdu, UsmSecurityParameters, VarBindValue,
};


pub const MAX_DATAGRAM_BYTES: usize = 1472;


pub const MAX_VARBINDS: usize = 3;


pub const MAX_ENGINE_ID_BYTES: usize = 32;


pub const MSG_MAX_SIZE: i64 = 1472;


const VERSION_3: i64 = 3;


const VERSION_3_PARSED: u32 = 3;


const SECURITY_MODEL_USM: i64 = 3;


const FLAG_AUTH: u8 = 0b001;


const FLAG_PRIV: u8 = 0b010;


const FLAG_REPORTABLE: u8 = 0b100;


const PDU_GET: u8 = 0;


const PDU_RESPONSE: u8 = 2;


const PDU_REPORT: u8 = 8;


const NO_SUCH_OBJECT_TAG: u8 = 0x80;


const NO_SUCH_INSTANCE_TAG: u8 = 0x81;


const END_OF_MIB_VIEW_TAG: u8 = 0x82;


pub const USM_STATS_PREFIX: [u64; 9] = [1, 3, 6, 1, 6, 3, 15, 1, 1];


const USM_STATS_ARCS: usize = 11;


const USM_STATS_CLASS_INDEX: usize = 9;


const REPORT_UNSUPPORTED_SEC_LEVELS: u64 = 1;


const REPORT_NOT_IN_TIME_WINDOWS: u64 = 2;


const REPORT_UNKNOWN_USER_NAMES: u64 = 3;


const REPORT_UNKNOWN_ENGINE_IDS: u64 = 4;


const REPORT_WRONG_DIGESTS: u64 = 5;


const REPORT_DECRYPTION_ERRORS: u64 = 6;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduKind {
    Get,
    Response,
    Report,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarValue {
    Null,
    OctetString(Vec<u8>),
    TimeTicks(u32),
    Integer(i32),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
    Other,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarBind {
    pub oid: Vec<u64>,
    pub value: VarValue,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    pub kind: PduKind,
    pub request_id: u32,
    pub error_status: u32,
    pub error_index: u32,
    pub varbinds: Vec<VarBind>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsmParameters {
    pub engine_id: Vec<u8>,
    pub engine_boots: u32,
    pub engine_time: u32,
    pub user_name: String,
    pub authentication: Vec<u8>,
    pub privacy: Vec<u8>,
}


/// Everything `seal` needs besides the keys.
#[derive(Debug, Clone)]
pub struct SealRequest<'a> {
    pub msg_id: u32,
    pub engine_boots: u32,
    pub engine_time: u32,
    pub user_name: &'a str,
    pub salt: [u8; SALT_BYTES],
    pub encrypt: bool,
    pub reportable: bool,
    pub pdu: &'a Pdu,
}


/// An authenticated reply: the engine's boots and time are trustworthy only because the HMAC held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub msg_id: u32,
    pub engine_boots: u32,
    pub engine_time: u32,
    pub encrypted: bool,
    pub pdu: Pdu,
}


/// An unauthenticated reply (a discovery report): nothing but the engine id may be taken from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unverified {
    pub msg_id: u32,
    pub engine_id: Vec<u8>,
    pub pdu: Pdu,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReportClass {
    #[error("unsupported_security_level")]
    UnsupportedSecurityLevel,
    #[error("not_in_time_window")]
    NotInTimeWindow,
    #[error("unknown_user_name")]
    UnknownUserName,
    #[error("unknown_engine_id")]
    UnknownEngineId,
    #[error("wrong_digest")]
    WrongDigest,
    #[error("decryption_error")]
    DecryptionError,
    #[error("other")]
    Other,
}


pub fn pdu_tag(kind: PduKind) -> u8 {
    TAG_PDU_BASE
        | match kind {
            PduKind::Get => PDU_GET,
            PduKind::Response => PDU_RESPONSE,
            PduKind::Report => PDU_REPORT,
        }
}


pub fn encode_value(value: &VarValue) -> Result<Vec<u8>, CodecError> {
    match value {
        VarValue::Null | VarValue::Other => null(),
        VarValue::OctetString(content) => octet_string(content),
        VarValue::TimeTicks(ticks) => tlv(TAG_TIME_TICKS, &crate::snmp_ber::integer_octets(i64::from(*ticks))),
        VarValue::Integer(number) => integer(i64::from(*number)),
        VarValue::NoSuchObject => tlv(NO_SUCH_OBJECT_TAG, &[]),
        VarValue::NoSuchInstance => tlv(NO_SUCH_INSTANCE_TAG, &[]),
        VarValue::EndOfMibView => tlv(END_OF_MIB_VIEW_TAG, &[]),
    }
}


pub fn encode_pdu(pdu: &Pdu) -> Result<Vec<u8>, CodecError> {
    let varbinds = pdu
        .varbinds
        .iter()
        .map(|varbind| sequence(&[oid(&varbind.oid)?, encode_value(&varbind.value)?]))
        .collect::<Result<Vec<_>, _>>()?;
    tlv(
        pdu_tag(pdu.kind),
        &[
            integer(i64::from(pdu.request_id))?,
            integer(i64::from(pdu.error_status))?,
            integer(i64::from(pdu.error_index))?,
            sequence(&varbinds)?,
        ]
        .concat(),
    )
}


pub fn encode_scoped_pdu(context_engine_id: &[u8], pdu: &Pdu) -> Result<Vec<u8>, CodecError> {
    sequence(&[octet_string(context_engine_id)?, octet_string(&[])?, encode_pdu(pdu)?])
}


pub fn encode_usm(usm: &UsmParameters) -> Result<Vec<u8>, CodecError> {
    sequence(&[
        octet_string(&usm.engine_id)?,
        integer(i64::from(usm.engine_boots))?,
        integer(i64::from(usm.engine_time))?,
        octet_string(usm.user_name.as_bytes())?,
        octet_string(&usm.authentication)?,
        octet_string(&usm.privacy)?,
    ])
}


/// `data` is the scoped PDU sequence, or the OCTET STRING holding its ciphertext.
pub fn encode_message(msg_id: u32, flags: u8, usm: &UsmParameters, data: &[u8]) -> Result<Vec<u8>, CodecError> {
    let header_parts = [
        integer(i64::from(msg_id))?,
        integer(MSG_MAX_SIZE)?,
        octet_string(&[flags])?,
        integer(SECURITY_MODEL_USM)?,
    ];
    let header = sequence(&header_parts)?;
    sequence(&[integer(VERSION_3)?, header, octet_string(&encode_usm(usm)?)?, data.to_vec()])
}


/// The unauthenticated, reportable, empty GET that makes an agent answer with its engine id.
pub fn encode_discovery(msg_id: u32) -> Result<Vec<u8>, CodecError> {
    let pdu = Pdu {
        kind: PduKind::Get,
        request_id: msg_id,
        error_status: 0,
        error_index: 0,
        varbinds: Vec::new(),
    };
    let usm = UsmParameters {
        engine_id: Vec::new(),
        engine_boots: 0,
        engine_time: 0,
        user_name: String::new(),
        authentication: Vec::new(),
        privacy: Vec::new(),
    };
    encode_message(msg_id, FLAG_REPORTABLE, &usm, &encode_scoped_pdu(&[], &pdu)?)
}


/// An authenticated (and, when asked, encrypted) message: the HMAC covers the message with zeroed authentication parameters.
pub fn seal(keys: &UsmKeys, request: &SealRequest) -> Result<Vec<u8>, CodecError> {
    let scoped = encode_scoped_pdu(&keys.engine_id, request.pdu)?;
    let vector = initialisation_vector(request.engine_boots, request.engine_time, &request.salt);
    let mut ciphertext = scoped.clone();
    let (data, privacy, privacy_flag) = if request.encrypt {
        encrypt(keys, &vector, &mut ciphertext)?;
        (octet_string(&ciphertext)?, request.salt.to_vec(), FLAG_PRIV)
    } else {
        (scoped, Vec::new(), 0)
    };
    let flags = FLAG_AUTH | privacy_flag | if request.reportable { FLAG_REPORTABLE } else { 0 };
    let mut usm = UsmParameters {
        engine_id: keys.engine_id.clone(),
        engine_boots: request.engine_boots,
        engine_time: request.engine_time,
        user_name: request.user_name.to_string(),
        authentication: vec![0; mac_bytes(keys.auth_protocol)],
        privacy,
    };
    let unsigned = encode_message(request.msg_id, flags, &usm, &data)?;
    usm.authentication = authenticate(keys, &unsigned)?;
    encode_message(request.msg_id, flags, &usm, &data)
}


fn kind_of(pdu_type: PduType) -> Result<PduKind, CodecError> {
    match pdu_type {
        PduType::GetRequest => Ok(PduKind::Get),
        PduType::Response => Ok(PduKind::Response),
        PduType::Report => Ok(PduKind::Report),
        _ => Err(CodecError::Shape),
    }
}


fn value_of(value: &VarBindValue) -> VarValue {
    match value {
        VarBindValue::Value(ObjectSyntax::String(content)) => VarValue::OctetString(content.to_vec()),
        VarBindValue::Value(ObjectSyntax::Empty) => VarValue::OctetString(Vec::new()),
        VarBindValue::Value(ObjectSyntax::TimeTicks(ticks)) => VarValue::TimeTicks(*ticks),
        VarBindValue::Value(ObjectSyntax::Number(number)) => VarValue::Integer(*number),
        VarBindValue::Unspecified => VarValue::Null,
        VarBindValue::NoSuchObject => VarValue::NoSuchObject,
        VarBindValue::NoSuchInstance => VarValue::NoSuchInstance,
        VarBindValue::EndOfMibView => VarValue::EndOfMibView,
        VarBindValue::Value(_) => VarValue::Other,
    }
}


fn convert_pdu(pdu: &SnmpPdu) -> Result<Pdu, CodecError> {
    match pdu {
        SnmpPdu::Generic(generic) if generic.var.len() <= MAX_VARBINDS => {
            let varbinds = generic
                .var
                .iter()
                .map(|variable| {
                    let arcs = variable.oid.iter().ok_or(CodecError::Shape)?.collect::<Vec<u64>>();
                    Ok(VarBind {
                        oid: arcs,
                        value: value_of(&variable.val),
                    })
                })
                .collect::<Result<Vec<_>, CodecError>>()?;
            Ok(Pdu {
                kind: kind_of(generic.pdu_type)?,
                request_id: generic.req_id,
                error_status: generic.err.0,
                error_index: generic.err_index,
                varbinds,
            })
        }
        SnmpPdu::Generic(_) => Err(CodecError::TooManyVarbinds),
        _ => Err(CodecError::Shape),
    }
}


pub fn usm_of<'a, 'b>(security: &'b SecurityParameters<'a>) -> Result<&'b UsmSecurityParameters<'a>, CodecError> {
    match security {
        SecurityParameters::USM(usm) => Ok(usm),
        SecurityParameters::Raw(_) => Err(CodecError::SecurityModel),
    }
}


fn owned_usm(usm: &UsmSecurityParameters) -> UsmParameters {
    UsmParameters {
        engine_id: usm.msg_authoritative_engine_id.to_vec(),
        engine_boots: usm.msg_authoritative_engine_boots,
        engine_time: usm.msg_authoritative_engine_time,
        user_name: usm.msg_user_name.clone(),
        authentication: usm.msg_authentication_parameters.to_vec(),
        privacy: usm.msg_privacy_parameters.to_vec(),
    }
}


/// Size bound first, then one full parse; trailing bytes, other versions and other security models are refused.
fn parse_checked(datagram: &[u8]) -> Result<snmp_parser::SnmpV3Message<'_>, CodecError> {
    let size_ok = datagram.len() <= MAX_DATAGRAM_BYTES;
    let (rest, message) = size_ok
        .then(|| parse_snmp_v3(datagram))
        .ok_or(CodecError::TooLarge)?
        .map_err(|_| CodecError::Malformed)?;
    match (rest.is_empty(), message.version, message.header_data.msg_security_model) {
        (false, _, _) => Err(CodecError::Malformed),
        (true, VERSION_3_PARSED, SecurityModel::USM) => Ok(message),
        (true, VERSION_3_PARSED, _) => Err(CodecError::SecurityModel),
        (true, _, _) => Err(CodecError::Version),
    }
}


/// Parse a discovery report: no authentication flag, an engine id of at most 32 bytes.
pub fn open_unverified(datagram: &[u8]) -> Result<Unverified, CodecError> {
    let message = parse_checked(datagram)?;
    let usm = usm_of(&message.security_params)?;
    match (
        &message.data,
        message.header_data.msg_flags & (FLAG_AUTH | FLAG_PRIV),
        usm.msg_authoritative_engine_id.len() <= MAX_ENGINE_ID_BYTES,
    ) {
        (ScopedPduData::Plaintext(scoped), 0, true) => Ok(Unverified {
            msg_id: message.header_data.msg_id,
            engine_id: usm.msg_authoritative_engine_id.to_vec(),
            pdu: convert_pdu(&scoped.data)?,
        }),
        (_, 0, false) => Err(CodecError::Engine),
        _ => Err(CodecError::Flags),
    }
}


/// The datagram with the authentication parameters (a slice of it) zeroed, as the HMAC covers it.
pub fn authenticated_bytes(datagram: &[u8], authentication: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut zeroed = datagram.to_vec();
    let offset = authentication.as_ptr().addr().checked_sub(datagram.as_ptr().addr());
    offset
        .and_then(|start| zeroed.get_mut(start..start + authentication.len()))
        .ok_or(CodecError::Malformed)?
        .fill(0);
    Ok(zeroed)
}


fn decrypted_pdu(keys: &UsmKeys, message: &snmp_parser::SnmpV3Message, usm: &UsmSecurityParameters, ciphertext: &[u8]) -> Result<Pdu, CodecError> {
    let salt = <[u8; SALT_BYTES]>::try_from(usm.msg_privacy_parameters).map_err(|_| CodecError::Decryption)?;
    let vector = initialisation_vector(usm.msg_authoritative_engine_boots, usm.msg_authoritative_engine_time, &salt);
    let mut plaintext = ciphertext.to_vec();
    decrypt(keys, &vector, &mut plaintext)?;
    let flags = message.header_data.msg_flags & !FLAG_PRIV;
    let wrapped = encode_message(message.header_data.msg_id, flags, &owned_usm(usm), &plaintext).map_err(|_| CodecError::Decryption)?;
    let (_, inner) = parse_snmp_v3(&wrapped).map_err(|_| CodecError::Decryption)?;
    plain_pdu(&inner.data)
}


/// The PDU of a message whose scoped data is in clear; encrypted data here means the flags lied.
pub fn plain_pdu(data: &ScopedPduData) -> Result<Pdu, CodecError> {
    match data {
        ScopedPduData::Plaintext(scoped) => convert_pdu(&scoped.data),
        ScopedPduData::Encrypted(_) => Err(CodecError::Flags),
    }
}


/// Open an authenticated reply: the HMAC is verified before anything else of the message is trusted.
pub fn open_verified(keys: &UsmKeys, datagram: &[u8]) -> Result<Reply, CodecError> {
    let message = parse_checked(datagram)?;
    let usm = usm_of(&message.security_params)?;
    let header = message.header_data;
    let flags_ok = header.msg_flags & FLAG_AUTH != 0;
    let engine_ok = usm.msg_authoritative_engine_id == keys.engine_id.as_slice();
    let covered = authenticated_bytes(datagram, usm.msg_authentication_parameters)?;
    let authentic = verify(keys, &covered, usm.msg_authentication_parameters)?;
    let pdu = match (flags_ok, engine_ok, authentic, &message.data) {
        (false, _, _, _) => Err(CodecError::Flags),
        (_, false, _, _) => Err(CodecError::Engine),
        (_, _, false, _) => Err(CodecError::Authentication),
        (_, _, _, ScopedPduData::Plaintext(scoped)) => convert_pdu(&scoped.data),
        (_, _, _, ScopedPduData::Encrypted(ciphertext)) => decrypted_pdu(keys, &message, usm, ciphertext),
    }?;
    Ok(Reply {
        msg_id: header.msg_id,
        engine_boots: usm.msg_authoritative_engine_boots,
        engine_time: usm.msg_authoritative_engine_time,
        encrypted: header.msg_flags & FLAG_PRIV != 0,
        pdu,
    })
}


/// The usmStats counter of a report PDU's first varbind.
pub fn report_class(pdu: &Pdu) -> ReportClass {
    let counter = pdu
        .varbinds
        .first()
        .map(|varbind| &varbind.oid)
        .filter(|arcs| arcs.len() == USM_STATS_ARCS && arcs.starts_with(&USM_STATS_PREFIX));
    match (pdu.kind, counter.and_then(|arcs| arcs.get(USM_STATS_CLASS_INDEX))) {
        (PduKind::Report, Some(&REPORT_UNSUPPORTED_SEC_LEVELS)) => ReportClass::UnsupportedSecurityLevel,
        (PduKind::Report, Some(&REPORT_NOT_IN_TIME_WINDOWS)) => ReportClass::NotInTimeWindow,
        (PduKind::Report, Some(&REPORT_UNKNOWN_USER_NAMES)) => ReportClass::UnknownUserName,
        (PduKind::Report, Some(&REPORT_UNKNOWN_ENGINE_IDS)) => ReportClass::UnknownEngineId,
        (PduKind::Report, Some(&REPORT_WRONG_DIGESTS)) => ReportClass::WrongDigest,
        (PduKind::Report, Some(&REPORT_DECRYPTION_ERRORS)) => ReportClass::DecryptionError,
        _ => ReportClass::Other,
    }
}
