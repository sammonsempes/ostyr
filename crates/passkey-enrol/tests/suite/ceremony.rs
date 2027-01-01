use data_encoding::BASE64URL_NOPAD;
use passkey_enrol::ceremony::{check_credential, creation_options, is_encoded, keep_options, parse_credential, split_fragment, KeptOptions};
use passkey_enrol::error::CeremonyError;
use passkey_enrol::limits::OPTIONS_BODY_MAX;
use serde::Serialize;
use serde_bytes::ByteBuf;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;


const RP_ID: &str = "enrol.example.test";


const ORIGIN: &str = "https://enrol.example.test";


const CHALLENGE: &str = "Y2hhbGxlbmdlLWNoYWxsZW5nZQ";


const KEY: [u8; 4] = [1, 2, 3, 4];


const ID_BYTES: [u8; 16] = [9; 16];


const FLAGS_ALL: u8 = 0x45;


const FIXED_BYTES: usize = 37;


const AAGUID_BYTES: usize = 16;


const TOO_MANY_KEYS: usize = 17;


const DEEP: usize = 300;


const NAME_CHARS: usize = 64;


const CBOR_ARRAY_OF_ONE: u8 = 0x81;


const CBOR_TEXT_BASE: u8 = 0x60;


const CBOR_MAP_EMPTY: u8 = 0xa0;


const CBOR_MAP_OF_ONE: u8 = 0xa1;


const CBOR_MAP_OF_THREE: u8 = 0xa3;


const CBOR_MAP_OF_FOUR: u8 = 0xa4;


const CBOR_BYTES_EMPTY: u8 = 0x40;


const CBOR_BYTES_U64_LENGTH: u8 = 0x5b;


const U64_FILL: u8 = 0xff;


const U64_BYTES: usize = 8;


const OTHER_ID: [u8; 16] = [8; 16];


const HALF_ID_BYTES: usize = 8;


const LONG_FILL: u8 = 9;


const SHORT_AUTH: usize = 10;


const SIGN_COUNT_BYTES: usize = 4;


const LENGTH_BYTES: usize = 2;


const FLAGS_NO_PRESENCE: u8 = 0x44;


const FLAGS_NO_VERIFICATION: u8 = 0x41;


const FLAGS_NO_ATTESTED: u8 = 0x05;


const CODE_CHARS: usize = 43;


const CEREMONY_SECONDS: u64 = 300;


const ES256: i32 = -7;


const RS256: i32 = -257;


const TIMEOUT_MILLIS: u64 = 300_000;


const SHORT_TEXT: usize = 6;


const MANY: usize = 5_463;


const LONG_ID: usize = 1_367;


const TRANSPORT_COUNT: usize = 9;


const LONG_CREDENTIAL: usize = 1_024;


const OVERSIZE_BODY: usize = 16_385;


#[derive(Serialize)]
struct Attestation {
    fmt: &'static str,
    #[serde(rename = "attStmt")]
    statement: BTreeMap<String, String>,
    #[serde(rename = "authData")]
    auth_data: ByteBuf,
}


fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
        .to_string()
        .into_bytes()
}


fn good_client_data() -> Vec<u8> {
    client_data("webauthn.create", CHALLENGE, ORIGIN)
}


fn auth_data(rp_id: &str, flags: u8, id: &[u8], key: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Sha256::digest(rp_id.as_bytes()).to_vec();
    bytes.push(flags);
    bytes.extend_from_slice(&[0; SIGN_COUNT_BYTES]);
    bytes.extend_from_slice(&[0; AAGUID_BYTES]);
    bytes.extend_from_slice(&u16::try_from(id.len())?.to_be_bytes());
    bytes.extend_from_slice(id);
    bytes.extend_from_slice(key);
    Ok(bytes)
}


fn good_auth() -> Result<Vec<u8>, Box<dyn Error>> {
    auth_data(RP_ID, FLAGS_ALL, &ID_BYTES, &KEY)
}


fn attestation(fmt: &'static str, auth: Vec<u8>, statement: &[(&str, &str)]) -> Result<Vec<u8>, Box<dyn Error>> {
    let map = statement.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect();
    Ok(serde_cbor_2::to_vec(&Attestation {
        fmt,
        statement: map,
        auth_data: ByteBuf::from(auth),
    })?)
}


fn good_attestation() -> Result<Vec<u8>, Box<dyn Error>> {
    attestation("none", good_auth()?, &[])
}


fn credential_json(client: &[u8], attested: &[u8], id: &str) -> Value {
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {"clientDataJSON": BASE64URL_NOPAD.encode(client), "attestationObject": BASE64URL_NOPAD.encode(attested)},
    })
}


fn set(value: &mut Value, pointer: &str, new: Value) -> Result<(), Box<dyn Error>> {
    let (parent, key) = pointer.rsplit_once('/').ok_or("pointer")?;
    let map = value.pointer_mut(parent).and_then(Value::as_object_mut).ok_or("parent")?;
    map.insert(key.to_owned(), new);
    Ok(())
}


fn run_json(value: &Value) -> Result<Option<CeremonyError>, Box<dyn Error>> {
    let body = value.to_string();
    match parse_credential(body.as_bytes()) {
        Ok(credential) => Ok(check_credential(&credential, CHALLENGE, (RP_ID, ORIGIN)).err()),
        Err(refusal) => Ok(Some(refusal)),
    }
}


fn run(client: &[u8], attested: &[u8]) -> Result<Option<CeremonyError>, Box<dyn Error>> {
    run_json(&credential_json(client, attested, &BASE64URL_NOPAD.encode(&ID_BYTES)))
}


fn parse_refusal(value: &Value) -> Option<CeremonyError> {
    parse_credential(value.to_string().as_bytes()).err()
}


fn good_json() -> Result<Value, Box<dyn Error>> {
    Ok(credential_json(
        &good_client_data(),
        &good_attestation()?,
        &BASE64URL_NOPAD.encode(&ID_BYTES),
    ))
}


#[test]
fn a_good_credential_passes_every_check() -> Result<(), Box<dyn Error>> {
    assert_eq!(run(&good_client_data(), &good_attestation()?)?, None);
    Ok(())
}


#[test]
fn the_browser_extras_are_accepted_and_dropped() -> Result<(), Box<dyn Error>> {
    let mut value = good_json()?;
    set(&mut value, "/authenticatorAttachment", json!("platform"))?;
    set(&mut value, "/clientExtensionResults", json!({}))?;
    set(&mut value, "/response/transports", json!(["internal", "hybrid"]))?;
    assert_eq!(run_json(&value)?, None);
    Ok(())
}


#[test]
fn a_credential_that_is_not_the_typed_shape_is_malformed() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_credential(b"not json").err(), Some(CeremonyError::Malformed));
    let mut extra = good_json()?;
    set(&mut extra, "/surprise", json!(1))?;
    assert_eq!(parse_refusal(&extra), Some(CeremonyError::Malformed));
    let mut nested = good_json()?;
    set(&mut nested, "/response/surprise", json!(1))?;
    assert_eq!(parse_refusal(&nested), Some(CeremonyError::Malformed));
    let mut ids = good_json()?;
    set(&mut ids, "/rawId", json!("AAAA"))?;
    assert_eq!(parse_refusal(&ids), Some(CeremonyError::Malformed));
    let mut kind = good_json()?;
    set(&mut kind, "/type", json!("password"))?;
    assert_eq!(parse_refusal(&kind), Some(CeremonyError::Malformed));
    Ok(())
}


#[test]
fn the_encoded_lengths_are_checked_before_any_decoding() -> Result<(), Box<dyn Error>> {
    let mut long_id = good_json()?;
    set(&mut long_id, "/id", json!("A".repeat(LONG_ID)))?;
    set(&mut long_id, "/rawId", json!("A".repeat(LONG_ID)))?;
    assert_eq!(parse_refusal(&long_id), Some(CeremonyError::Malformed));
    let mut empty_id = good_json()?;
    set(&mut empty_id, "/id", json!(""))?;
    set(&mut empty_id, "/rawId", json!(""))?;
    assert_eq!(parse_refusal(&empty_id), Some(CeremonyError::Malformed));
    let mut padded = good_json()?;
    set(&mut padded, "/id", json!("AA=="))?;
    set(&mut padded, "/rawId", json!("AA=="))?;
    assert_eq!(parse_refusal(&padded), Some(CeremonyError::Malformed));
    let mut client = good_json()?;
    set(&mut client, "/response/clientDataJSON", json!("A".repeat(MANY)))?;
    assert_eq!(parse_refusal(&client), Some(CeremonyError::Malformed));
    let mut attested = good_json()?;
    set(&mut attested, "/response/attestationObject", json!("A".repeat(MANY)))?;
    assert_eq!(parse_refusal(&attested), Some(CeremonyError::Malformed));
    let oversize = vec![b' '; OVERSIZE_BODY];
    assert_eq!(parse_credential(&oversize).err(), Some(CeremonyError::Malformed));
    Ok(())
}


#[test]
fn transports_and_extension_results_are_bounded() -> Result<(), Box<dyn Error>> {
    let mut transports = good_json()?;
    set(&mut transports, "/response/transports", json!(vec!["usb"; TRANSPORT_COUNT]))?;
    assert_eq!(parse_refusal(&transports), Some(CeremonyError::Malformed));
    let mut extensions = good_json()?;
    set(&mut extensions, "/clientExtensionResults", json!({"credProps": {"rk": true}}))?;
    assert_eq!(parse_refusal(&extensions), Some(CeremonyError::Malformed));
    Ok(())
}


#[test]
fn the_client_data_type_is_webauthn_create() -> Result<(), Box<dyn Error>> {
    let get = client_data("webauthn.get", CHALLENGE, ORIGIN);
    assert_eq!(run(&get, &good_attestation()?)?, Some(CeremonyError::ClientData));
    Ok(())
}


#[test]
fn the_client_data_challenge_must_equal_ours() -> Result<(), Box<dyn Error>> {
    let other = client_data("webauthn.create", "b3RoZXItY2hhbGxlbmdlLXh4", ORIGIN);
    assert_eq!(run(&other, &good_attestation()?)?, Some(CeremonyError::ClientData));
    Ok(())
}


#[test]
fn the_expected_origin_is_compared_in_its_browser_serialisation() -> Result<(), Box<dyn Error>> {
    let credential_text = good_json()?.to_string();
    let credential = parse_credential(credential_text.as_bytes())?;
    let same = [
        "https://enrol.example.test/",
        "https://ENROL.example.test",
        "https://enrol.example.test:443",
        "https://enrol.example.test/.",
        "https://enrol%2eexample.test",
        "https://enrol.example.test/path?query#fragment",
    ];
    for form in same {
        assert_eq!(check_credential(&credential, CHALLENGE, (RP_ID, form)), Ok(()), "{form}");
    }
    let different = [
        "https://evil.example.test",
        "http://enrol.example.test",
        "https://enrol.example.test:8443",
        "not a url",
        "data:text/plain,x",
        "",
    ];
    for form in different {
        assert_eq!(
            check_credential(&credential, CHALLENGE, (RP_ID, form)),
            Err(CeremonyError::ClientData),
            "{form}"
        );
    }
    let slashed = client_data("webauthn.create", CHALLENGE, "https://enrol.example.test/");
    assert_eq!(run(&slashed, &good_attestation()?)?, Some(CeremonyError::ClientData));
    assert_eq!(
        passkey_enrol::ceremony::canonical_origin("https://A.example.test:443/x"),
        Some("https://a.example.test".to_owned())
    );
    Ok(())
}


#[test]
fn the_client_data_origin_must_equal_ours() -> Result<(), Box<dyn Error>> {
    let foreign = client_data("webauthn.create", CHALLENGE, "https://evil.example.test");
    assert_eq!(run(&foreign, &good_attestation()?)?, Some(CeremonyError::ClientData));
    Ok(())
}


#[test]
fn a_cross_origin_client_data_is_refused() -> Result<(), Box<dyn Error>> {
    let crossed = json!({"type": "webauthn.create", "challenge": CHALLENGE, "origin": ORIGIN, "crossOrigin": true})
        .to_string()
        .into_bytes();
    assert_eq!(run(&crossed, &good_attestation()?)?, Some(CeremonyError::ClientData));
    let absent = json!({"type": "webauthn.create", "challenge": CHALLENGE, "origin": ORIGIN})
        .to_string()
        .into_bytes();
    assert_eq!(run(&absent, &good_attestation()?)?, None);
    Ok(())
}


#[test]
fn a_duplicated_client_data_key_is_refused() -> Result<(), Box<dyn Error>> {
    let text =
        format!("{{\"type\":\"webauthn.create\",\"challenge\":\"{CHALLENGE}\",\"origin\":\"https://evil.example.test\",\"origin\":\"{ORIGIN}\"}}");
    assert_eq!(run(text.as_bytes(), &good_attestation()?)?, Some(CeremonyError::ClientData));
    Ok(())
}


#[test]
fn a_case_folded_client_data_key_is_refused() -> Result<(), Box<dyn Error>> {
    let folded = json!({"type": "webauthn.create", "challenge": CHALLENGE, "origin": ORIGIN, "Origin": "x"})
        .to_string()
        .into_bytes();
    assert_eq!(run(&folded, &good_attestation()?)?, Some(CeremonyError::ClientData));
    let cross = json!({"type": "webauthn.create", "challenge": CHALLENGE, "origin": ORIGIN, "CROSSORIGIN": true})
        .to_string()
        .into_bytes();
    assert_eq!(run(&cross, &good_attestation()?)?, Some(CeremonyError::ClientData));
    let unrelated = json!({"type": "webauthn.create", "challenge": CHALLENGE, "origin": ORIGIN, "other_keys_can_be_added_here": "x"})
        .to_string()
        .into_bytes();
    assert_eq!(run(&unrelated, &good_attestation()?)?, None);
    Ok(())
}


#[test]
fn too_many_client_data_keys_are_refused_before_the_typed_parse() -> Result<(), Box<dyn Error>> {
    let mut value = json!({"type": "webauthn.create", "challenge": CHALLENGE, "origin": ORIGIN});
    (0..TOO_MANY_KEYS).try_for_each(|index| {
        set(&mut value, &format!("/extra{index}"), json!(index))?;
        Ok::<(), Box<dyn Error>>(())
    })?;
    assert_eq!(run(value.to_string().as_bytes(), &good_attestation()?)?, Some(CeremonyError::ClientData));
    Ok(())
}


#[test]
fn a_client_data_that_is_not_json_text_is_refused() -> Result<(), Box<dyn Error>> {
    let attested = good_attestation()?;
    assert_eq!(run(b"nope", &attested)?, Some(CeremonyError::ClientData));
    let invalid = [
        b"{\"type\":\"webauthn.create\",\"challenge\":\"c\",\"origin\":\"".as_slice(),
        &[U64_FILL],
        b"\"}",
    ]
    .concat();
    assert_eq!(run(&invalid, &attested)?, Some(CeremonyError::ClientData));
    let mut undecodable = good_json()?;
    set(&mut undecodable, "/response/clientDataJSON", json!("AAAAA"))?;
    assert_eq!(run_json(&undecodable)?, Some(CeremonyError::ClientData));
    Ok(())
}


#[test]
fn an_attestation_format_other_than_none_is_refused() -> Result<(), Box<dyn Error>> {
    let packed = attestation("packed", good_auth()?, &[])?;
    assert_eq!(run(&good_client_data(), &packed)?, Some(CeremonyError::Attestation));
    Ok(())
}


#[test]
fn an_attestation_statement_is_an_empty_map() -> Result<(), Box<dyn Error>> {
    let filled = attestation("none", good_auth()?, &[("alg", "x")])?;
    assert_eq!(run(&good_client_data(), &filled)?, Some(CeremonyError::Attestation));
    Ok(())
}


fn text(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = vec![CBOR_TEXT_BASE + u8::try_from(value.len())?];
    bytes.extend_from_slice(value.as_bytes());
    Ok(bytes)
}


fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}


fn head(map_head: u8) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    Ok(vec![vec![map_head], text("fmt")?, text("none")?])
}


fn tail_stmt() -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    Ok(vec![text("attStmt")?, vec![CBOR_MAP_EMPTY]])
}


fn deep_arrays() -> Vec<u8> {
    let mut bytes = vec![CBOR_ARRAY_OF_ONE; DEEP];
    bytes.push(0);
    bytes
}


#[test]
fn a_cbor_bomb_is_refused_without_descending() -> Result<(), Box<dyn Error>> {
    let mut extra = head(CBOR_MAP_OF_FOUR)?;
    extra.extend(tail_stmt()?);
    extra.extend([text("authData")?, vec![CBOR_BYTES_EMPTY], text("x")?, deep_arrays()]);
    assert_eq!(run(&good_client_data(), &concat(&extra))?, Some(CeremonyError::Attestation));
    let mut deep = head(CBOR_MAP_OF_THREE)?;
    deep.extend([text("attStmt")?, vec![CBOR_MAP_OF_ONE], text("x")?, deep_arrays()]);
    assert_eq!(run(&good_client_data(), &concat(&deep))?, Some(CeremonyError::Attestation));
    Ok(())
}


#[test]
fn a_shallow_unknown_cbor_key_or_filled_statement_is_refused() -> Result<(), Box<dyn Error>> {
    let mut extra = head(CBOR_MAP_OF_FOUR)?;
    extra.extend(tail_stmt()?);
    extra.extend([text("authData")?, vec![CBOR_BYTES_EMPTY], text("x")?, vec![0]]);
    assert_eq!(run(&good_client_data(), &concat(&extra))?, Some(CeremonyError::Attestation));
    let mut filled = head(CBOR_MAP_OF_THREE)?;
    filled.extend([
        text("attStmt")?,
        vec![CBOR_MAP_OF_ONE],
        text("x")?,
        vec![0],
        text("authData")?,
        vec![CBOR_BYTES_EMPTY],
    ]);
    assert_eq!(run(&good_client_data(), &concat(&filled))?, Some(CeremonyError::Attestation));
    Ok(())
}


#[test]
fn a_huge_declared_length_is_refused() -> Result<(), Box<dyn Error>> {
    let mut huge = head(CBOR_MAP_OF_THREE)?;
    huge.extend(tail_stmt()?);
    huge.extend([text("authData")?, vec![CBOR_BYTES_U64_LENGTH], vec![U64_FILL; U64_BYTES]]);
    assert_eq!(run(&good_client_data(), &concat(&huge))?, Some(CeremonyError::Attestation));
    Ok(())
}


#[test]
fn a_duplicated_cbor_key_trailing_bytes_and_garbage_are_refused() -> Result<(), Box<dyn Error>> {
    let mut duplicated = head(CBOR_MAP_OF_FOUR)?;
    duplicated.extend([text("fmt")?, text("none")?]);
    duplicated.extend(tail_stmt()?);
    assert_eq!(run(&good_client_data(), &concat(&duplicated))?, Some(CeremonyError::Attestation));
    let mut trailing = good_attestation()?;
    trailing.push(0);
    assert_eq!(run(&good_client_data(), &trailing)?, Some(CeremonyError::Attestation));
    assert_eq!(run(&good_client_data(), &[U64_FILL, U64_FILL])?, Some(CeremonyError::Attestation));
    let mut undecodable = good_json()?;
    set(&mut undecodable, "/response/attestationObject", json!("AAAAA"))?;
    assert_eq!(run_json(&undecodable)?, Some(CeremonyError::Attestation));
    Ok(())
}


fn with_auth(auth: Vec<u8>) -> Result<Option<CeremonyError>, Box<dyn Error>> {
    run(&good_client_data(), &attestation("none", auth, &[])?)
}


#[test]
fn the_rp_id_hash_must_be_ours() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        with_auth(auth_data("evil.example.test", FLAGS_ALL, &ID_BYTES, &KEY)?)?,
        Some(CeremonyError::AuthData)
    );
    assert_eq!(with_auth(vec![0; SHORT_AUTH])?, Some(CeremonyError::AuthData));
    Ok(())
}


#[test]
fn user_presence_verification_and_attestation_flags_are_each_required() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        with_auth(auth_data(RP_ID, FLAGS_NO_PRESENCE, &ID_BYTES, &KEY)?)?,
        Some(CeremonyError::AuthData)
    );
    assert_eq!(
        with_auth(auth_data(RP_ID, FLAGS_NO_VERIFICATION, &ID_BYTES, &KEY)?)?,
        Some(CeremonyError::AuthData)
    );
    assert_eq!(
        with_auth(auth_data(RP_ID, FLAGS_NO_ATTESTED, &ID_BYTES, &KEY)?)?,
        Some(CeremonyError::AuthData)
    );
    Ok(())
}


#[test]
fn the_attested_credential_id_must_equal_the_raw_id() -> Result<(), Box<dyn Error>> {
    assert_eq!(with_auth(auth_data(RP_ID, FLAGS_ALL, &OTHER_ID, &KEY)?)?, Some(CeremonyError::AuthData));
    let shorter = auth_data(RP_ID, FLAGS_ALL, ID_BYTES.get(..HALF_ID_BYTES).ok_or("half")?, &KEY)?;
    assert_eq!(with_auth(shorter)?, Some(CeremonyError::AuthData));
    Ok(())
}


#[test]
fn the_credential_id_length_and_the_key_after_it_are_bounded() -> Result<(), Box<dyn Error>> {
    let long = vec![LONG_FILL; LONG_CREDENTIAL];
    let mut long_auth = auth_data(RP_ID, FLAGS_ALL, &long, &KEY)?;
    let long_text = BASE64URL_NOPAD.encode(&long);
    let value = credential_json(
        &good_client_data(),
        &attestation("none", std::mem::take(&mut long_auth), &[])?,
        &long_text,
    );
    assert_eq!(run_json(&value)?, Some(CeremonyError::AuthData));
    assert_eq!(with_auth(auth_data(RP_ID, FLAGS_ALL, &ID_BYTES, &[])?)?, Some(CeremonyError::AuthData));
    let mut truncated = auth_data(RP_ID, FLAGS_ALL, &ID_BYTES, &[])?;
    truncated.truncate(FIXED_BYTES + AAGUID_BYTES);
    assert_eq!(with_auth(truncated)?, Some(CeremonyError::AuthData));
    let mut declares_more = auth_data(RP_ID, FLAGS_ALL, &ID_BYTES, &KEY)?;
    declares_more.truncate(FIXED_BYTES + AAGUID_BYTES + LENGTH_BYTES + KEY.len());
    assert_eq!(with_auth(declares_more)?, Some(CeremonyError::AuthData));
    Ok(())
}


#[test]
fn a_raw_id_that_does_not_decode_is_refused() -> Result<(), Box<dyn Error>> {
    let value = credential_json(&good_client_data(), &good_attestation()?, "AAAAA");
    assert_eq!(run_json(&value)?, Some(CeremonyError::Malformed));
    Ok(())
}


fn zitadel_options() -> Value {
    json!({
        "challenge": CHALLENGE,
        "rp": {"id": RP_ID, "name": "Zitadel"},
        "user": {"id": "dXNlci1pZA", "name": "alice@example.test", "displayName": "Alice Example"},
        "pubKeyCredParams": [{"type": "public-key", "alg": ES256}],
        "authenticatorSelection": {"userVerification": "discouraged"},
        "timeout": 1
    })
}


fn kept(value: &Value) -> Result<KeptOptions, Option<CeremonyError>> {
    keep_options(value.to_string().as_bytes(), RP_ID).map_err(Some)
}


#[test]
fn only_the_kept_zitadel_fields_survive_and_the_reply_is_rebuilt() -> Result<(), Box<dyn Error>> {
    let options = kept(&zitadel_options()).map_err(|_| "kept")?;
    assert_eq!(options.user_display_name, "Alice Example");
    let rebuilt = creation_options(&options, (RP_ID, "Ostyr"), CEREMONY_SECONDS);
    assert_eq!(
        rebuilt,
        json!({
            "rp": {"id": RP_ID, "name": "Ostyr"},
            "user": {"id": "dXNlci1pZA", "name": "alice@example.test", "displayName": "Alice Example"},
            "challenge": CHALLENGE,
            "pubKeyCredParams": [{"type": "public-key", "alg": ES256}, {"type": "public-key", "alg": RS256}],
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
            "attestation": "none",
            "timeout": TIMEOUT_MILLIS,
        })
    );
    assert!(!rebuilt.to_string().contains("excludeCredentials"));
    Ok(())
}


const EXCLUDED_READ: usize = 32;


const PASSKEY_ID_CHARS: usize = 43;


/// 1 023 bytes, the longest credential id of the standard.
const LONGEST_ID_CHARS: usize = 1_364;


/// 1 024 bytes.
const TOO_MANY_BYTES_CHARS: usize = 1_366;


const FULL_LIST: usize = 225;


fn entry(id: &str) -> Value {
    json!({"id": id, "type": "public-key"})
}


/// A 43-character id of its own for each position.
fn numbered_id(position: usize) -> String {
    format!("{position:0>width$}", width = PASSKEY_ID_CHARS - 1) + "A"
}


fn options_listing(list: &Value) -> Result<Value, Box<dyn Error>> {
    let mut options = zitadel_options();
    options
        .as_object_mut()
        .ok_or("not a map")?
        .insert("excludeCredentials".to_owned(), list.clone());
    Ok(options)
}


fn kept_listing(list: &Value) -> Result<KeptOptions, Box<dyn Error>> {
    Ok(kept(&options_listing(list)?).map_err(|_| "refused")?)
}


fn reply_to(options: &KeptOptions) -> Value {
    creation_options(options, (RP_ID, "Ostyr"), CEREMONY_SECONDS)
}


#[test]
fn an_excluded_entry_is_rebuilt_from_its_type_and_id() -> Result<(), Box<dyn Error>> {
    let options = kept_listing(&json!([{"id": "AAAA", "type": "public-key", "transports": ["internal"], "extra": {"deep": [1]}}]))?;
    assert_eq!(options.left_out, 0);
    assert_eq!(
        reply_to(&options).get("excludeCredentials"),
        Some(&json!([{"type": "public-key", "id": "AAAA"}]))
    );
    Ok(())
}


#[test]
fn the_first_32_entries_are_kept_in_order() -> Result<(), Box<dyn Error>> {
    let ids: Vec<String> = (0..=EXCLUDED_READ).map(numbered_id).collect();
    let options = kept_listing(&ids.iter().map(|id| entry(id)).collect())?;
    assert_eq!(options.excluded.as_slice(), ids.get(..EXCLUDED_READ).ok_or("32 ids")?);
    assert_eq!(options.left_out, 1);
    let exact = kept_listing(&ids.iter().take(EXCLUDED_READ).map(|id| entry(id)).collect())?;
    assert_eq!((exact.excluded.len(), exact.left_out), (EXCLUDED_READ, 0));
    Ok(())
}


#[test]
fn an_entry_after_the_first_32_is_left_out_unread() -> Result<(), Box<dyn Error>> {
    let list: Value = std::iter::repeat_n(json!(0), EXCLUDED_READ).chain([entry("AAAA")]).collect();
    let options = kept_listing(&list)?;
    assert_eq!((options.excluded.len(), options.left_out), (0, EXCLUDED_READ + 1));
    assert_eq!(reply_to(&options).get("excludeCredentials"), None);
    Ok(())
}


#[test]
fn a_bad_entry_is_left_out_alone() -> Result<(), Box<dyn Error>> {
    let good = numbered_id(1);
    for bad in [
        entry(&"A".repeat(TOO_MANY_BYTES_CHARS + 1)),
        entry(&"A".repeat(TOO_MANY_BYTES_CHARS)),
        entry("AAAAA"),
        entry(""),
        entry("a+b/"),
        entry("AAAA===="),
        json!({"type": "public-key"}),
        json!({"id": "AAAA"}),
        json!({"id": "AAAA", "type": "other"}),
        json!({"id": 1, "type": "public-key"}),
        json!(0),
        Value::Null,
    ] {
        for list in [json!([bad, entry(&good)]), json!([entry(&good), bad])] {
            let options = kept_listing(&list)?;
            assert_eq!(options.excluded, [good.as_str()], "{bad}");
            assert_eq!(options.left_out, 1, "{bad}");
        }
    }
    Ok(())
}


#[test]
fn the_longest_credential_id_is_kept() -> Result<(), Box<dyn Error>> {
    let longest = "A".repeat(LONGEST_ID_CHARS);
    let options = kept_listing(&json!([entry(&longest)]))?;
    assert_eq!((options.excluded, options.left_out), (vec![longest], 0));
    Ok(())
}


#[test]
fn a_list_of_another_form_gives_the_reply_of_a_user_with_no_passkey() -> Result<(), Box<dyn Error>> {
    let without = reply_to(&kept(&zitadel_options()).map_err(|_| "refused")?).to_string();
    for (list, left_out) in [
        (json!("AAAA"), 1),
        (json!({"id": "AAAA", "type": "public-key"}), 1),
        (json!(0), 1),
        (Value::Null, 0),
        (json!([]), 0),
    ] {
        let options = kept_listing(&list)?;
        assert_eq!(options.left_out, left_out, "{list}");
        assert_eq!(reply_to(&options).to_string(), without, "{list}");
    }
    Ok(())
}


#[test]
fn a_list_that_takes_the_options_over_the_cap_is_refused() -> Result<(), Box<dyn Error>> {
    let options = options_listing(&(0..FULL_LIST).map(|position| entry(&numbered_id(position))).collect())?;
    assert!(options.to_string().len() > OPTIONS_BODY_MAX);
    assert_eq!(kept(&options).err(), Some(Some(CeremonyError::Options)));
    Ok(())
}


#[test]
fn zitadel_options_that_are_not_ours_are_refused() -> Result<(), Box<dyn Error>> {
    let mut foreign = zitadel_options();
    set(&mut foreign, "/rp/id", json!("evil.example.test"))?;
    assert_eq!(kept(&foreign).err(), Some(Some(CeremonyError::Options)));
    let mut challenge = zitadel_options();
    set(&mut challenge, "/challenge", json!("short"))?;
    assert_eq!(kept(&challenge).err(), Some(Some(CeremonyError::Options)));
    let mut user_id = zitadel_options();
    set(&mut user_id, "/user/id", json!("not base64!"))?;
    assert_eq!(kept(&user_id).err(), Some(Some(CeremonyError::Options)));
    let mut name = zitadel_options();
    set(&mut name, "/user/name", json!("a\u{202e}b"))?;
    assert_eq!(kept(&name).err(), Some(Some(CeremonyError::Options)));
    let mut empty = zitadel_options();
    set(&mut empty, "/user/displayName", json!(""))?;
    assert_eq!(kept(&empty).err(), Some(Some(CeremonyError::Options)));
    let mut control = zitadel_options();
    set(&mut control, "/user/displayName", json!("a\u{1b}[31m"))?;
    assert_eq!(kept(&control).err(), Some(Some(CeremonyError::Options)));
    let mut missing = zitadel_options();
    set(&mut missing, "/user", json!({}))?;
    assert_eq!(kept(&missing).err(), Some(Some(CeremonyError::Options)));
    assert_eq!(keep_options(&vec![b' '; OVERSIZE_BODY], RP_ID).err(), Some(CeremonyError::Options));
    Ok(())
}


#[test]
fn readable_names_are_kept_and_invisible_or_long_ones_refused() -> Result<(), Box<dyn Error>> {
    let longest = "a".repeat(NAME_CHARS);
    for shown in ["Zo\u{eb}", "\u{674e}\u{96f7}", "alice@example.test", longest.as_str()] {
        let mut value = zitadel_options();
        set(&mut value, "/user/displayName", json!(shown))?;
        set(&mut value, "/user/name", json!(shown))?;
        let options = kept(&value).map_err(|_| "kept")?;
        assert_eq!(options.user_name, shown);
        assert_eq!(options.user_display_name, shown);
    }
    let too_long = "a".repeat(NAME_CHARS + 1);
    for hidden in [
        "\u{202e}",
        "\u{200b}",
        "\u{3164}",
        "a\u{200b}",
        "a\u{3164}",
        "a\nb",
        "",
        " ",
        "***",
        too_long.as_str(),
    ] {
        let mut value = zitadel_options();
        set(&mut value, "/user/displayName", json!(hidden))?;
        assert_eq!(kept(&value).err(), Some(Some(CeremonyError::Options)), "{hidden:?}");
        let mut named = zitadel_options();
        set(&mut named, "/user/name", json!(hidden))?;
        assert_eq!(kept(&named).err(), Some(Some(CeremonyError::Options)), "{hidden:?}");
    }
    Ok(())
}


fn padded_past_the_cap(value: &Value) -> Vec<u8> {
    let mut body = value.to_string().into_bytes();
    body.resize(OVERSIZE_BODY, b' ');
    body
}


#[test]
fn a_valid_credential_padded_past_the_body_cap_is_refused() -> Result<(), Box<dyn Error>> {
    let credential = good_json()?;
    assert!(parse_credential(credential.to_string().as_bytes()).is_ok());
    assert_eq!(parse_credential(&padded_past_the_cap(&credential)).err(), Some(CeremonyError::Malformed));
    Ok(())
}


#[test]
fn valid_zitadel_options_padded_past_the_body_cap_are_refused() -> Result<(), Box<dyn Error>> {
    let options = zitadel_options();
    assert!(keep_options(options.to_string().as_bytes(), RP_ID).is_ok());
    assert_eq!(keep_options(&padded_past_the_cap(&options), RP_ID).err(), Some(CeremonyError::Options));
    Ok(())
}


#[test]
fn the_link_fragment_splits_at_the_last_dot() -> Result<(), Box<dyn Error>> {
    let code = "a".repeat(CODE_CHARS);
    let dotted = format!("acme.corp.{code}");
    let (scope, found) = split_fragment(&dotted).map_err(|_| "split")?;
    assert_eq!(core_pg::scope::tenant_of(&scope), "acme.corp");
    assert_eq!(found, code);
    let simple = format!("acme.{code}");
    let (plain, _) = split_fragment(&simple).map_err(|_| "split")?;
    assert_eq!(core_pg::scope::tenant_of(&plain), "acme");
    Ok(())
}


#[test]
fn a_bad_fragment_is_one_refusal() -> Result<(), Box<dyn Error>> {
    let code = "a".repeat(CODE_CHARS);
    assert_eq!(split_fragment(&code).err(), Some(CeremonyError::Link));
    assert_eq!(split_fragment("acme.short").err(), Some(CeremonyError::Link));
    assert_eq!(split_fragment(&format!("-x.{code}")).err(), Some(CeremonyError::Link));
    assert_eq!(split_fragment(&format!(".{code}")).err(), Some(CeremonyError::Link));
    Ok(())
}


#[test]
fn the_encoded_grammar_is_the_url_safe_alphabet() -> Result<(), Box<dyn Error>> {
    assert!(is_encoded("aZ09-_", 1, SHORT_TEXT));
    assert!(!is_encoded("aZ09-_", 1, SHORT_TEXT - 1));
    assert!(!is_encoded("a+", 1, SHORT_TEXT - 1));
    Ok(())
}
