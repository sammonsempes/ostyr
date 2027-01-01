"""Software WebAuthn authenticator (none attestation, ES256): a registration and assertions signed by a key that lives only in memory (standard library plus python3-cryptography)."""
import base64
import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

FLAGS_CREATE = 0x45
FLAGS_GET = 0x05
COORDINATE_BYTES = 32
CREDENTIAL_ID_BYTES = 32
AAGUID_BYTES = 16
SHORT_LIMIT = 24
BYTE_LIMIT = 256
WORD_LIMIT = 65536
COSE_ES256 = -7
COSE_P256 = 1
COSE_EC2 = 2


def b64u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def head(major, value):
    if value < SHORT_LIMIT:
        return bytes([(major << 5) + value])
    if value < BYTE_LIMIT:
        return bytes([(major << 5) + SHORT_LIMIT, value])
    if value < WORD_LIMIT:
        return bytes([(major << 5) + SHORT_LIMIT + 1]) + struct.pack("!H", value)
    return bytes([(major << 5) + SHORT_LIMIT + 2]) + struct.pack("!I", value)


def cbor(value):
    if isinstance(value, int):
        return head(1, -1 - value) if value < 0 else head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    pairs = list(value.items()) if isinstance(value, dict) else value
    return head(5, len(pairs)) + b"".join(cbor(key) + cbor(item) for key, item in pairs)


def public_key_options(options):
    return options.get("publicKey", options)


def client_data(kind, challenge, origin):
    return json.dumps({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}, separators=(",", ":")).encode()


def create(options, origin, flags=FLAGS_CREATE):
    """Returns the credential JSON for a creation request and the state that signs later assertions."""
    request = public_key_options(options)
    rp_id = request["rp"]["id"]
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    credential_id = os.urandom(CREDENTIAL_ID_BYTES)
    cose = cbor([(1, COSE_EC2), (3, COSE_ES256), (-1, COSE_P256), (-2, numbers.x.to_bytes(COORDINATE_BYTES, "big")), (-3, numbers.y.to_bytes(COORDINATE_BYTES, "big"))])
    authenticator = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack("!I", 0) + bytes(AAGUID_BYTES) + struct.pack("!H", len(credential_id)) + credential_id + cose
    attestation = cbor({"fmt": "none", "attStmt": {}, "authData": authenticator})
    credential = {
        "id": b64u(credential_id),
        "rawId": b64u(credential_id),
        "type": "public-key",
        "response": {"attestationObject": b64u(attestation), "clientDataJSON": b64u(client_data("webauthn.create", request["challenge"], origin))},
    }
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return credential, {"rp_id": rp_id, "credential_id": b64u(credential_id), "user_id": request["user"]["id"], "counter": 0, "key": pem}


def assertion(options, origin, state, flags=FLAGS_GET, challenge=None, rp_id=None):
    """Returns the assertion JSON for a request, signed by the key of `state`; the counter in `state` moves on."""
    request = public_key_options(options)
    state["counter"] += 1
    authenticator = hashlib.sha256((rp_id or request.get("rpId") or state["rp_id"]).encode()).digest() + bytes([flags]) + struct.pack("!I", state["counter"])
    data = client_data("webauthn.get", challenge or request["challenge"], origin)
    key = serialization.load_pem_private_key(state["key"].encode(), None)
    signature = key.sign(authenticator + hashlib.sha256(data).digest(), ec.ECDSA(hashes.SHA256()))
    return {
        "id": state["credential_id"],
        "rawId": state["credential_id"],
        "type": "public-key",
        "response": {"authenticatorData": b64u(authenticator), "clientDataJSON": b64u(data), "signature": b64u(signature), "userHandle": state["user_id"]},
    }
