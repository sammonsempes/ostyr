#!/usr/bin/env python3
"""Usage: python3 -I rd-2fa-values.py      (on the device VM: prints the TOML option lines `2fa = '...'` and `bot = '...'` that the stock endpoint accepts)
The values follow hbb_common password_security.rs: version text "00" then base64 of FORMAT_V1 (1), a 24 byte nonce and crypto_secretbox_easy of the secret,
keyed by the first 32 bytes of the machine id (machine_uid), zero padded. libsodium is the system library. The secrets are random per run and never printed
apart from the encrypted TOML line, which only the device's own file receives."""
import base64
import ctypes
import json
import os
import sys

FORMAT_V1 = 1
KEY_BYTES = 32
NONCE_BYTES = 24
MAC_BYTES = 16
TOTP_SECRET_BYTES = 20
TOTP_DIGITS = 6
BOT_TOKEN = b"123456789:ostyr-lab-token"
BOT_CHAT_ID = "1"
MACHINE_ID_PATH = "/etc/machine-id"
SODIUM = "libsodium.so.23"


def encrypt(plain, key):
    sodium = ctypes.CDLL(SODIUM)
    nonce = os.urandom(NONCE_BYTES)
    out = ctypes.create_string_buffer(len(plain) + MAC_BYTES)
    if sodium.crypto_secretbox_easy(out, plain, ctypes.c_ulonglong(len(plain)), nonce, key) != 0:
        raise SystemExit("crypto_secretbox_easy failed")
    sealed = bytes([FORMAT_V1]) + nonce + out.raw
    return b"00" + base64.b64encode(sealed)


def main():
    with open(MACHINE_ID_PATH) as handle:
        machine_id = handle.read().strip().encode()
    key = machine_id[:KEY_BYTES].ljust(KEY_BYTES, b"\0")
    totp = {"name": "lab", "secret": list(encrypt(os.urandom(TOTP_SECRET_BYTES), key)), "digits": TOTP_DIGITS, "created_at": 0}
    bot = {"token": list(encrypt(BOT_TOKEN, key)), "chat_id": BOT_CHAT_ID}
    sys.stdout.write("2fa = '" + json.dumps(totp, separators=(",", ":")) + "'\n")
    sys.stdout.write("bot = '" + json.dumps(bot, separators=(",", ":")) + "'\n")
    return 0


sys.exit(main())
