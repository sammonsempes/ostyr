"""Print the current TOTP code (RFC 6238, SHA-1, 6 digits, 30 s) of the base32 secret held in the file named by the first argument."""
import base64
import hashlib
import hmac
import struct
import sys
import time

STEP_SECONDS = 30
DIGITS_MODULUS = 1000000
LOW_NIBBLE = 15
TRUNCATE_MASK = 0x7FFFFFFF
OFFSET_BYTES = 4


def code_for(secret: str, now: float) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(now // STEP_SECONDS)), hashlib.sha1).digest()
    offset = digest[-1] & LOW_NIBBLE
    value = struct.unpack(">I", digest[offset : offset + OFFSET_BYTES])[0] & TRUNCATE_MASK
    return "%06d" % (value % DIGITS_MODULUS)


with open(sys.argv[1], encoding="ascii") as handle:
    print(code_for(handle.read().strip(), time.time()))
