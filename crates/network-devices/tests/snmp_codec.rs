mod common;


use common::types::TestResult;
use network_devices::model::{AuthProtocol, PrivProtocol};
use network_devices::snmp_ber::{integer, null, octet_string, oid, sequence, tlv, TAG_OID};
use network_devices::snmp_codec::{
    authenticated_bytes, encode_discovery, encode_message, encode_pdu, encode_scoped_pdu, encode_value, open_unverified, open_verified, plain_pdu,
    report_class, seal, usm_of, Pdu, PduKind, ReportClass, SealRequest, UsmParameters, VarBind, VarValue, MAX_DATAGRAM_BYTES, MAX_ENGINE_ID_BYTES,
    MAX_VARBINDS, MSG_MAX_SIZE, USM_STATS_PREFIX,
};
use network_devices::snmp_error::CodecError;
use network_devices::snmp_usm::{authenticate, derive_keys, encrypt, initialisation_vector, UsmKeys, SALT_BYTES};
use snmp_parser::{ScopedPduData, SecurityParameters};


const ENGINE: &str = "000000000000000000000002";


const SALT: [u8; SALT_BYTES] = [1, 2, 3, 4, 5, 6, 7, 8];


const UPTIME: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];


const NAME: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 5, 0];


const DESCRIPTION: [u64; 9] = [1, 3, 6, 1, 2, 1, 1, 1, 0];


const DISCOVERY_HEX: &str =
    "303d0201033010020401020304020205c00401040201030410300e0400020100020100040004000400301404000400a00e0204010203040201000201003000";


const SEALED_HEX: &str = "3081a0020103300d020155020205c00401070201030440303e040c000000000000000000000002020105020203e804036c616204188e697984f91b00d3df7af65fedf3d793c41b8ce129fd9e9304080102030405060708044a2277dc64fa65283a754ff184497cc064f1ca1325b94ae43b0e0464561463c4b257d4147a26a13aa53c7324f155870e7e6b324df7af7a842a7836d1c03a5fa750316825f6c4667f49b930";


const MESSAGE_ID: u32 = 0x55;


const FORGED_ID: u32 = 7;


const REPORT_ID: u32 = 9;


const DISCOVERY_ID: u32 = 0x01020304;


const MAC_BYTES: usize = 24;


const LONG_STRING_BYTES: usize = 300;


const SHORT_MAC_BYTES: usize = 12;


const TAG_RESPONSE: u8 = 0xA2;


const TAG_GET_NEXT: u8 = 0xA1;


const TAG_SET: u8 = 0xA3;


const TAG_BULK: u8 = 0xA5;


const TAG_REPORT: u8 = 0xA8;


const TAG_COUNTER32: u8 = 0x41;


const NOT_IN_TIME_WINDOW_COUNTER: u64 = 2;


const NESTING_LEVELS: usize = 400;


const VERSION_2: i64 = 2;


const VERSION_3: i64 = 3;


const MODEL_USM: i64 = 3;


const MODEL_OTHER: i64 = 2;


const HUGE_LENGTH_HEX: &str = "308480000000020103";


const EMPTY_INDEFINITE_HEX: &str = "30800000";


const LONG_ARC_HEX: &str = "2b8181818181818181818101";


const SAMPLE_BYTES: usize = 64;


const SAMPLE_AUTH_BYTES: usize = 8;


const SAMPLE_AUTH_OFFSET: usize = 8;


const INVALID_FIRST_ARC: u64 = 3;


const FLAGS_AUTH_PRIV: u8 = 3;


const FLAGS_AUTH: u8 = 1;


const FLAGS_NONE: u8 = 0;


const BOOTS: u32 = 5;


const TIME: u32 = 1000;


const REQUEST_ID: u32 = 0x1234;


fn keys_with(auth: AuthProtocol, privacy: PrivProtocol, priv_password: &[u8]) -> Result<UsmKeys, hex::FromHexError> {
    Ok(derive_keys(auth, privacy, b"maplesyrup", priv_password, &hex::decode(ENGINE)?))
}


fn keys() -> Result<UsmKeys, hex::FromHexError> {
    keys_with(AuthProtocol::Sha256, PrivProtocol::Aes128, b"privsecret1")
}


fn get_pdu() -> Pdu {
    let varbinds = [UPTIME, NAME, DESCRIPTION]
        .iter()
        .map(|arcs| VarBind {
            oid: arcs.to_vec(),
            value: VarValue::Null,
        })
        .collect();
    Pdu {
        kind: PduKind::Get,
        request_id: REQUEST_ID,
        error_status: 0,
        error_index: 0,
        varbinds,
    }
}


fn response_pdu(varbinds: Vec<VarBind>) -> Pdu {
    Pdu {
        kind: PduKind::Response,
        request_id: REQUEST_ID,
        error_status: 0,
        error_index: 0,
        varbinds,
    }
}


fn reading_pdu() -> Pdu {
    response_pdu(vec![
        VarBind {
            oid: UPTIME.to_vec(),
            value: VarValue::TimeTicks(u32::MAX),
        },
        VarBind {
            oid: NAME.to_vec(),
            value: VarValue::OctetString(b"switch-1".to_vec()),
        },
        VarBind {
            oid: DESCRIPTION.to_vec(),
            value: VarValue::OctetString(vec![b'x'; LONG_STRING_BYTES]),
        },
    ])
}


fn request<'a>(pdu: &'a Pdu, encrypting: bool) -> SealRequest<'a> {
    SealRequest {
        msg_id: MESSAGE_ID,
        engine_boots: BOOTS,
        engine_time: TIME,
        user_name: "lab",
        salt: SALT,
        encrypt: encrypting,
        reportable: false,
        pdu,
    }
}


fn forge(keys: &UsmKeys, flags: u8, privacy: &[u8], data: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut usm = UsmParameters {
        engine_id: keys.engine_id.clone(),
        engine_boots: BOOTS,
        engine_time: TIME,
        user_name: "lab".to_string(),
        authentication: vec![0; MAC_BYTES],
        privacy: privacy.to_vec(),
    };
    let unsigned = encode_message(FORGED_ID, flags, &usm, data)?;
    usm.authentication = authenticate(keys, &unsigned)?;
    encode_message(FORGED_ID, flags, &usm, data)
}


fn encrypted_scoped(keys: &UsmKeys, scoped: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut buffer = scoped.to_vec();
    encrypt(keys, &initialisation_vector(BOOTS, TIME, &SALT), &mut buffer)?;
    octet_string(&buffer)
}


fn plain_usm(engine: &[u8]) -> UsmParameters {
    UsmParameters {
        engine_id: engine.to_vec(),
        engine_boots: 0,
        engine_time: 0,
        user_name: String::new(),
        authentication: Vec::new(),
        privacy: Vec::new(),
    }
}


fn raw_pdu(tag: u8, varbinds: &[Vec<u8>]) -> Result<Vec<u8>, CodecError> {
    tlv(tag, &[integer(1)?, integer(0)?, integer(0)?, sequence(varbinds)?].concat())
}


fn report_message(engine: &[u8], varbind: Vec<u8>) -> Result<Vec<u8>, CodecError> {
    let scoped = sequence(&[octet_string(engine)?, octet_string(&[])?, raw_pdu(TAG_REPORT, &[varbind])?])?;
    encode_message(REPORT_ID, FLAGS_NONE, &plain_usm(engine), &scoped)
}


fn counter_varbind(counter: u64) -> Result<Vec<u8>, CodecError> {
    let arcs = [USM_STATS_PREFIX.to_vec(), vec![counter, 0]].concat();
    sequence(&[oid(&arcs)?, tlv(TAG_COUNTER32, &[1])?])
}


#[test]
fn discovery_matches_an_independent_encoder() -> TestResult {
    assert_eq!(hex::encode(encode_discovery(DISCOVERY_ID)?), DISCOVERY_HEX);
    let opened = open_unverified(&encode_discovery(DISCOVERY_ID)?)?;
    assert_eq!(
        (opened.msg_id, opened.engine_id.len(), opened.pdu.kind, opened.pdu.varbinds.len()),
        (DISCOVERY_ID, 0, PduKind::Get, 0)
    );
    Ok(())
}


#[test]
fn sealed_get_matches_an_independent_encoder() -> TestResult {
    let pdu = Pdu {
        request_id: REQUEST_ID,
        ..get_pdu()
    };
    let message = seal(
        &keys()?,
        &SealRequest {
            reportable: true,
            ..request(&pdu, true)
        },
    )?;
    assert_eq!(hex::encode(&message), SEALED_HEX);
    Ok(())
}


#[test]
fn every_protocol_pair_round_trips() -> TestResult {
    [AuthProtocol::Sha256, AuthProtocol::Sha384, AuthProtocol::Sha512]
        .iter()
        .try_for_each(|auth| -> TestResult {
            [PrivProtocol::Aes128, PrivProtocol::Aes192, PrivProtocol::Aes256]
                .iter()
                .try_for_each(|privacy| -> TestResult {
                    let keys = keys_with(*auth, *privacy, b"privsecret1")?;
                    let pdu = reading_pdu();
                    let message = seal(&keys, &request(&pdu, true))?;
                    let reply = open_verified(&keys, &message)?;
                    assert_eq!(
                        (reply.msg_id, reply.engine_boots, reply.engine_time, reply.encrypted),
                        (MESSAGE_ID, BOOTS, TIME, true)
                    );
                    assert_eq!(reply.pdu, pdu);
                    Ok(())
                })
        })
}


#[test]
fn authenticated_report_without_privacy_round_trips() -> TestResult {
    let keys = keys()?;
    let counter = VarBind {
        oid: [USM_STATS_PREFIX.to_vec(), vec![NOT_IN_TIME_WINDOW_COUNTER, 0]].concat(),
        value: VarValue::Integer(-1),
    };
    let pdu = Pdu {
        kind: PduKind::Report,
        ..response_pdu(vec![counter])
    };
    let reply = open_verified(&keys, &seal(&keys, &request(&pdu, false))?)?;
    assert!(!reply.encrypted);
    assert_eq!(reply.pdu, pdu);
    assert_eq!(report_class(&reply.pdu), ReportClass::NotInTimeWindow);
    Ok(())
}


#[test]
fn every_value_kind_round_trips() -> TestResult {
    let keys = keys()?;
    let values = [
        VarValue::Null,
        VarValue::OctetString(Vec::new()),
        VarValue::TimeTicks(0),
        VarValue::Integer(i32::MIN),
        VarValue::NoSuchObject,
        VarValue::NoSuchInstance,
        VarValue::EndOfMibView,
    ];
    values.chunks(MAX_VARBINDS).try_for_each(|chunk| -> TestResult {
        let part = response_pdu(
            chunk
                .iter()
                .map(|value| VarBind {
                    oid: UPTIME.to_vec(),
                    value: value.clone(),
                })
                .collect(),
        );
        let opened = open_verified(&keys, &seal(&keys, &request(&part, true))?)?;
        assert_eq!(opened.pdu, part);
        Ok(())
    })
}


#[test]
fn other_value_types_are_reported_as_other() -> TestResult {
    let keys = keys()?;
    let varbind = sequence(&[oid(&UPTIME)?, tlv(TAG_COUNTER32, &[1])?])?;
    let scoped = sequence(&[octet_string(&keys.engine_id)?, octet_string(&[])?, raw_pdu(TAG_RESPONSE, &[varbind])?])?;
    let reply = open_verified(&keys, &forge(&keys, FLAGS_AUTH, &[], &scoped)?)?;
    assert_eq!(reply.pdu.varbinds.first().map(|decoded| decoded.value.clone()), Some(VarValue::Other));
    assert_eq!(encode_value(&VarValue::Other)?, null()?);
    Ok(())
}


#[test]
fn a_wrong_authentication_password_is_refused() -> TestResult {
    let ours = keys()?;
    let theirs = derive_keys(
        AuthProtocol::Sha256,
        PrivProtocol::Aes128,
        b"wrongpassword",
        b"privsecret1",
        &ours.engine_id,
    );
    let pdu = reading_pdu();
    let message = seal(&theirs, &request(&pdu, true))?;
    assert_eq!(open_verified(&ours, &message).err(), Some(CodecError::Authentication));
    Ok(())
}


#[test]
fn a_wrong_privacy_password_is_a_decryption_error() -> TestResult {
    let ours = keys()?;
    let theirs = keys_with(AuthProtocol::Sha256, PrivProtocol::Aes128, b"another-priv")?;
    let pdu = reading_pdu();
    let message = seal(&theirs, &request(&pdu, true))?;
    assert_eq!(open_verified(&ours, &message).err(), Some(CodecError::Decryption));
    Ok(())
}


#[test]
fn a_wrong_authentication_protocol_is_refused() -> TestResult {
    let ours = keys()?;
    let theirs = keys_with(AuthProtocol::Sha512, PrivProtocol::Aes128, b"privsecret1")?;
    let pdu = reading_pdu();
    assert_eq!(
        open_verified(&ours, &seal(&theirs, &request(&pdu, true))?).err(),
        Some(CodecError::Authentication)
    );
    Ok(())
}


#[test]
fn another_engine_is_refused_before_the_digest() -> TestResult {
    let ours = keys()?;
    let theirs = derive_keys(
        AuthProtocol::Sha256,
        PrivProtocol::Aes128,
        b"maplesyrup",
        b"privsecret1",
        b"another-engine",
    );
    let pdu = reading_pdu();
    assert_eq!(
        open_verified(&ours, &seal(&theirs, &request(&pdu, true))?).err(),
        Some(CodecError::Engine)
    );
    Ok(())
}


#[test]
fn no_single_byte_change_is_accepted() -> TestResult {
    let keys = keys()?;
    let pdu = reading_pdu();
    let message = seal(&keys, &request(&pdu, true))?;
    (0..message.len()).try_for_each(|index| -> TestResult {
        let mut changed = message.clone();
        changed.iter_mut().skip(index).take(1).for_each(|octet| *octet ^= 1);
        assert!(open_verified(&keys, &changed).is_err(), "byte {index}");
        Ok(())
    })
}


#[test]
fn no_truncation_is_accepted() -> TestResult {
    let keys = keys()?;
    let pdu = reading_pdu();
    let message = seal(&keys, &request(&pdu, true))?;
    (0..message.len()).try_for_each(|length| -> TestResult {
        assert!(open_verified(&keys, message.get(..length).unwrap_or(&[])).is_err(), "length {length}");
        Ok(())
    })
}


#[test]
fn trailing_bytes_are_refused() -> TestResult {
    let keys = keys()?;
    let pdu = reading_pdu();
    let message = [seal(&keys, &request(&pdu, true))?, vec![0]].concat();
    assert_eq!(open_verified(&keys, &message).err(), Some(CodecError::Malformed));
    Ok(())
}


#[test]
fn oversized_datagrams_are_never_parsed() -> TestResult {
    let keys = keys()?;
    let pdu = reading_pdu();
    let message = seal(&keys, &request(&pdu, true))?;
    let padded = [message.clone(), vec![0; MAX_DATAGRAM_BYTES - message.len() + 1]].concat();
    assert_eq!(padded.len(), MAX_DATAGRAM_BYTES + 1);
    assert_eq!(open_verified(&keys, &padded).err(), Some(CodecError::TooLarge));
    assert_eq!(open_unverified(&vec![b'0'; usize::from(u16::MAX) + 1]).err(), Some(CodecError::TooLarge));
    assert_eq!(open_unverified(&padded).err(), Some(CodecError::TooLarge));
    Ok(())
}


#[test]
fn hostile_encodings_are_malformed() -> TestResult {
    let keys = keys()?;
    let huge_length = hex::decode(HUGE_LENGTH_HEX)?;
    assert_eq!(open_verified(&keys, &huge_length).err(), Some(CodecError::Malformed));
    assert_eq!(open_unverified(&huge_length).err(), Some(CodecError::Malformed));
    let nested = (0..NESTING_LEVELS).try_fold(null()?, |inner, _| sequence(&[inner]))?;
    assert!(nested.len() <= MAX_DATAGRAM_BYTES);
    assert_eq!(open_verified(&keys, &nested).err(), Some(CodecError::Malformed));
    assert_eq!(open_unverified(&[]).err(), Some(CodecError::Malformed));
    assert_eq!(open_unverified(&hex::decode(EMPTY_INDEFINITE_HEX)?).err(), Some(CodecError::Malformed));
    Ok(())
}


#[test]
fn another_version_and_another_security_model_are_refused() -> TestResult {
    let usm = octet_string(&network_devices::snmp_codec::encode_usm(&plain_usm(b"e"))?)?;
    let header = |model: i64| sequence(&[integer(1)?, integer(MSG_MAX_SIZE)?, octet_string(&[0])?, integer(model)?]);
    let scoped = sequence(&[octet_string(b"e")?, octet_string(&[])?, raw_pdu(TAG_REPORT, &[])?])?;
    let version_two = sequence(&[integer(VERSION_2)?, header(MODEL_USM)?, usm.clone(), scoped.clone()])?;
    assert_eq!(open_unverified(&version_two).err(), Some(CodecError::Version));
    let model_two = sequence(&[integer(VERSION_3)?, header(MODEL_OTHER)?, usm, scoped])?;
    assert_eq!(open_unverified(&model_two).err(), Some(CodecError::SecurityModel));
    let raw_parameters = sequence(&[integer(VERSION_3)?, header(MODEL_USM)?, octet_string(&[1])?, sequence(&[])?])?;
    assert_eq!(open_unverified(&raw_parameters).err(), Some(CodecError::Malformed));
    Ok(())
}


#[test]
fn at_most_three_varbinds_are_accepted() -> TestResult {
    let keys = keys()?;
    let four = response_pdu(
        (0..=MAX_VARBINDS)
            .map(|_| VarBind {
                oid: UPTIME.to_vec(),
                value: VarValue::Null,
            })
            .collect(),
    );
    let scoped = encode_scoped_pdu(&keys.engine_id, &four)?;
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH, &[], &scoped)?).err(),
        Some(CodecError::TooManyVarbinds)
    );
    assert_eq!(
        open_verified(&keys, &seal(&keys, &request(&four, true))?).err(),
        Some(CodecError::TooManyVarbinds)
    );
    let three = response_pdu(
        (0..MAX_VARBINDS)
            .map(|_| VarBind {
                oid: UPTIME.to_vec(),
                value: VarValue::Null,
            })
            .collect(),
    );
    assert!(open_verified(&keys, &forge(&keys, FLAGS_AUTH, &[], &encode_scoped_pdu(&keys.engine_id, &three)?)?).is_ok());
    Ok(())
}


#[test]
fn other_pdu_types_and_huge_arcs_are_a_shape_error() -> TestResult {
    let keys = keys()?;
    [TAG_GET_NEXT, TAG_BULK, TAG_SET].iter().try_for_each(|tag| -> TestResult {
        let scoped = sequence(&[octet_string(&keys.engine_id)?, octet_string(&[])?, raw_pdu(*tag, &[])?])?;
        assert_eq!(
            open_verified(&keys, &forge(&keys, FLAGS_AUTH, &[], &scoped)?).err(),
            Some(CodecError::Shape)
        );
        Ok(())
    })?;
    let long_arc = hex::decode(LONG_ARC_HEX)?;
    let varbind = sequence(&[tlv(TAG_OID, &long_arc)?, null()?])?;
    let scoped = sequence(&[octet_string(&keys.engine_id)?, octet_string(&[])?, raw_pdu(TAG_RESPONSE, &[varbind])?])?;
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH, &[], &scoped)?).err(),
        Some(CodecError::Shape)
    );
    Ok(())
}


#[test]
fn flag_and_data_combinations_are_checked() -> TestResult {
    let keys = keys()?;
    let scoped = encode_scoped_pdu(&keys.engine_id, &reading_pdu())?;
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_NONE, &[], &scoped)?).err(),
        Some(CodecError::Flags)
    );
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH_PRIV, &SALT, &scoped)?).err(),
        Some(CodecError::Malformed)
    );
    assert!(open_verified(&keys, &forge(&keys, FLAGS_AUTH_PRIV, &SALT, &encrypted_scoped(&keys, &scoped)?)?).is_ok());
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH, &SALT, &encrypted_scoped(&keys, &scoped)?)?).err(),
        Some(CodecError::Malformed)
    );
    Ok(())
}


#[test]
fn bad_privacy_parameters_and_padding_are_decryption_errors() -> TestResult {
    let keys = keys()?;
    let scoped = encode_scoped_pdu(&keys.engine_id, &reading_pdu())?;
    let data = encrypted_scoped(&keys, &scoped)?;
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH_PRIV, SALT.get(..SALT_BYTES - 1).unwrap_or(&[]), &data)?).err(),
        Some(CodecError::Decryption)
    );
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH_PRIV, &[], &data)?).err(),
        Some(CodecError::Decryption)
    );
    let not_a_pdu = encrypted_scoped(&keys, &[b'z'; MAC_BYTES])?;
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH_PRIV, &SALT, &not_a_pdu)?).err(),
        Some(CodecError::Decryption)
    );
    let get_inside = encode_scoped_pdu(
        &keys.engine_id,
        &Pdu {
            varbinds: Vec::new(),
            ..reading_pdu()
        },
    )?;
    assert!(open_verified(&keys, &forge(&keys, FLAGS_AUTH_PRIV, &SALT, &encrypted_scoped(&keys, &get_inside)?)?).is_ok());
    let bulk = sequence(&[octet_string(&keys.engine_id)?, octet_string(&[])?, raw_pdu(TAG_BULK, &[])?])?;
    assert_eq!(
        open_verified(&keys, &forge(&keys, FLAGS_AUTH_PRIV, &SALT, &encrypted_scoped(&keys, &bulk)?)?).err(),
        Some(CodecError::Shape)
    );
    Ok(())
}


#[test]
fn authentication_parameters_outside_the_datagram_are_refused() -> TestResult {
    let datagram = vec![b'a'; SAMPLE_BYTES];
    let foreign = vec![b'b'; SAMPLE_AUTH_BYTES];
    let first = authenticated_bytes(&datagram, &foreign);
    let second = authenticated_bytes(&foreign, &datagram);
    assert_eq!((first.err(), second.err()), (Some(CodecError::Malformed), Some(CodecError::Malformed)));
    let inside = datagram.get(SAMPLE_AUTH_OFFSET..SAMPLE_AUTH_OFFSET + SAMPLE_AUTH_BYTES).unwrap_or(&[]);
    let zeroed = authenticated_bytes(&datagram, inside)?;
    assert_eq!(zeroed.iter().filter(|octet| **octet == 0).count(), SAMPLE_AUTH_BYTES);
    Ok(())
}


#[test]
fn authentication_of_a_wrong_length_is_refused() -> TestResult {
    let keys = keys()?;
    let scoped = encode_scoped_pdu(&keys.engine_id, &reading_pdu())?;
    let mut usm = UsmParameters {
        authentication: vec![0; SHORT_MAC_BYTES],
        ..plain_usm(&keys.engine_id)
    };
    usm.privacy = Vec::new();
    let message = encode_message(FORGED_ID, FLAGS_AUTH, &usm, &scoped)?;
    assert_eq!(open_verified(&keys, &message).err(), Some(CodecError::Authentication));
    Ok(())
}


#[test]
fn reports_name_their_counter() -> TestResult {
    let engine = hex::decode(ENGINE)?;
    let expected = [
        ReportClass::UnsupportedSecurityLevel,
        ReportClass::NotInTimeWindow,
        ReportClass::UnknownUserName,
        ReportClass::UnknownEngineId,
        ReportClass::WrongDigest,
        ReportClass::DecryptionError,
        ReportClass::Other,
    ];
    expected.iter().zip(1u64..).try_for_each(|(class, counter)| -> TestResult {
        let opened = open_unverified(&report_message(&engine, counter_varbind(counter)?)?)?;
        assert_eq!(
            (opened.engine_id.clone(), opened.msg_id, report_class(&opened.pdu)),
            (engine.clone(), REPORT_ID, *class)
        );
        Ok(())
    })?;
    let words: Vec<String> = expected.iter().map(|class| class.to_string()).collect();
    assert_eq!(words.first().map(String::as_str), Some("unsupported_security_level"));
    assert_eq!(words.last().map(String::as_str), Some("other"));
    let other_oid = sequence(&[oid(&UPTIME)?, null()?])?;
    let unrelated = open_unverified(&report_message(&engine, other_oid)?)?;
    assert_eq!(report_class(&unrelated.pdu), ReportClass::Other);
    let short = sequence(&[oid(&USM_STATS_PREFIX)?, null()?])?;
    assert_eq!(report_class(&open_unverified(&report_message(&engine, short)?)?.pdu), ReportClass::Other);
    let not_a_report = Pdu {
        kind: PduKind::Response,
        ..open_unverified(&report_message(&engine, counter_varbind(NOT_IN_TIME_WINDOW_COUNTER)?)?)?.pdu
    };
    assert_eq!(report_class(&not_a_report), ReportClass::Other);
    let empty = Pdu {
        varbinds: Vec::new(),
        ..not_a_report
    };
    assert_eq!(report_class(&empty), ReportClass::Other);
    Ok(())
}


#[test]
fn unverified_messages_carry_no_authentication_and_a_short_engine_id() -> TestResult {
    let scoped = sequence(&[octet_string(b"e")?, octet_string(&[])?, raw_pdu(TAG_REPORT, &[])?])?;
    assert_eq!(
        open_unverified(&encode_message(1, FLAGS_AUTH, &plain_usm(b"e"), &scoped)?).err(),
        Some(CodecError::Flags)
    );
    assert_eq!(
        open_unverified(&encode_message(1, FLAGS_AUTH_PRIV, &plain_usm(b"e"), &octet_string(&[1])?)?).err(),
        Some(CodecError::Flags)
    );
    assert!(open_unverified(&encode_message(1, FLAGS_NONE, &plain_usm(&[b'e'; MAX_ENGINE_ID_BYTES]), &scoped)?).is_ok());
    assert_eq!(
        open_unverified(&encode_message(1, FLAGS_NONE, &plain_usm(&[b'e'; MAX_ENGINE_ID_BYTES + 1]), &scoped)?).err(),
        Some(CodecError::Engine)
    );
    Ok(())
}


#[test]
fn encoders_refuse_what_cannot_be_encoded() -> TestResult {
    let long = Pdu {
        varbinds: Vec::new(),
        ..get_pdu()
    };
    assert!(encode_pdu(&long).is_ok());
    let bad_oid = Pdu {
        varbinds: vec![VarBind {
            oid: vec![INVALID_FIRST_ARC, 1],
            value: VarValue::Null,
        }],
        ..get_pdu()
    };
    assert_eq!(encode_pdu(&bad_oid).err(), Some(CodecError::Oid));
    let huge = Pdu {
        varbinds: vec![VarBind {
            oid: UPTIME.to_vec(),
            value: VarValue::OctetString(vec![0; usize::from(u16::MAX) + 1]),
        }],
        ..get_pdu()
    };
    assert_eq!(encode_pdu(&huge).err(), Some(CodecError::Length));
    assert_eq!(seal(&keys()?, &request(&huge, true)).err(), Some(CodecError::Length));
    Ok(())
}


#[test]
fn raw_security_parameters_and_encrypted_data_in_clear_are_refused() -> TestResult {
    assert_eq!(usm_of(&SecurityParameters::Raw(&[])).err(), Some(CodecError::SecurityModel));
    assert_eq!(plain_pdu(&ScopedPduData::Encrypted(&[])).err(), Some(CodecError::Flags));
    Ok(())
}
