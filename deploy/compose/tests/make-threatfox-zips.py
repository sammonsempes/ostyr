#!/usr/bin/env python3
# Usage: python3 -I make-threatfox-zips.py <out-dir> [full]      (lab VM only: the archives include bombs; never on the host)
# Writes the ThreatFox archives of fetch-feeds-test.sh and fetch-feeds-threatfox-proof.sh, the CSV files a good one must publish and rows.txt: "<archive> <outcome> [<published csv>]".
# Outcomes: publish, shape (refused before gzip), gzip (refused by gzip), cap (inflates past the cap), header (inflated, no header line). Same bytes at every run.
# `full` also writes the 194 265-row copy, the 10 GiB bombs, cap_exact and cap_plus_one at the production cap and the two slow inputs.
import gzip
import io
import os
import random
import struct
import sys
import zipfile
import zlib

OUT = sys.argv[1]
FULL = sys.argv[2:] == ["full"]
SMALL_CAP = 300000
PRODUCTION_CAP = 134217728
GZIP_INPUT_BUFFER = 262144
FULL_ROWS = 194265
SLOW_BYTES = 63 << 20
MIB = 1 << 20
NAME = b"full.csv"
STAMP = (2026, 1, 1, 0, 0, 0)
HEADER = ('################################################################\n# ThreatFox IOCs: full export (shape copy)\n#\n'
          '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable",'
          '"last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"\n').encode()
MALWARE = [("win.cobalt_strike", "Agentemis,BEACON,CobaltStrike", "Cobalt Strike"), ("unknown", "None", "Unknown malware"), ("osx.amos", "Atomic macOS Stealer", "AMOS")]
TAGS = ["c2,shodan", "antifox,antifox-console-gzip-teamserver", "AMOS,ClickFix,Foxveil,macOS"]
rows = []


def csv(count):
    pick = random.Random(7)
    lines = []
    for i in range(count):
        kind = i % 10
        if kind < 5:
            value = "%d.%d.%d.%d:%d" % (pick.randint(1, 223), pick.randint(0, 255), pick.randint(0, 255), pick.randint(1, 254), pick.randint(1, 65535))
            ioc, threat = "ip:port", "botnet_cc"
        elif kind < 7:
            value, ioc, threat = "%s.%s.example" % (pick.randbytes(5).hex(), pick.randbytes(4).hex()), "domain", "payload_delivery"
        elif kind < 8:
            value, ioc, threat = "https://%s.example/%s" % (pick.randbytes(5).hex(), pick.randbytes(8).hex()), "url", "payload_delivery"
        else:
            value, ioc, threat = pick.randbytes(32).hex(), "sha256_hash", "payload"
        seen = "2026-%02d-%02d %02d:%02d:%02d" % (pick.randint(6, 12), pick.randint(1, 20), pick.randint(0, 23), pick.randint(0, 59), pick.randint(0, 59))
        malware = pick.choice(MALWARE)
        reference = pick.choice(["None", "https://reference.example.test/finding/%s" % pick.randbytes(16).hex()])
        fields = [seen, str(2112666 - i), value, ioc, threat, *malware, "", str(pick.choice([50, 75, 80, 100])), "False", reference, pick.choice(TAGS), "0",
                  pick.choice(["abuse_ch", "reporter_1", "reporter_2"])]
        lines.append(", ".join('"%s"' % field for field in fields) + "\n")
    return HEADER + "".join(lines).encode()


def padded(size):
    body = csv(300)
    return body + b"# " + b"p" * (size - len(body) - 3) + b"\n"


def deflate(data):
    packer = zlib.compressobj(6, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


def local(crc, packed, size, method=8, name=NAME):
    return struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, method, 0, 0x5C21, crc, len(packed), size, len(name), 0) + name + packed


def central(crc, packed, size, method=8, name=NAME, offset=0):
    return struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, method, 0, 0x5C21, crc, len(packed), size, len(name), 0, 0, 0, 0, 0, offset) + name


def end(entries, size, offset, comment=0):
    return struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, entries, entries, size, offset, comment)


def single(crc, packed, size, method=8, name=NAME):
    first, listing = local(crc, packed, size, method, name), central(crc, packed, size, method, name)
    return first + listing + end(1, len(listing), len(first))


def one(data, name=NAME, method=8):
    return single(zlib.crc32(data), deflate(data) if method else data, len(data), method, name)


def pair(first, second, gap=b"", entries=2):
    (name_a, data_a, method_a), (name_b, data_b, method_b) = first, second
    pack_a, pack_b = (deflate(data_a) if method_a else data_a), (deflate(data_b) if method_b else data_b)
    head_a = local(zlib.crc32(data_a), pack_a, len(data_a), method_a, name_a) + gap
    head_b = local(zlib.crc32(data_b), pack_b, len(data_b), method_b, name_b)
    listing = central(zlib.crc32(data_a), pack_a, len(data_a), method_a, name_a) + central(zlib.crc32(data_b), pack_b, len(data_b), method_b, name_b, len(head_a))
    return head_a + head_b + listing + end(entries, len(listing), len(head_a) + len(head_b))


class Stream(io.RawIOBase):
    def __init__(self):
        self.data = bytearray()

    def writable(self):
        return True

    def seekable(self):
        return False

    def write(self, chunk):
        self.data += bytes(chunk)
        return len(chunk)


def library(data, target, zip64):
    entry = zipfile.ZipInfo("full.csv", STAMP)
    entry.compress_type = zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        with archive.open(entry, "w", force_zip64=zip64) as member:
            member.write(data)
    return bytes(target.data) if isinstance(target, Stream) else target.getvalue()


def patch(data, offset, value):
    return data[:offset] + value + data[offset + len(value):]


def row(name, outcome, data, published=""):
    with open(os.path.join(OUT, name + ".zip"), "wb") as file:
        file.write(data)
    rows.append(" ".join([name, outcome, published]).strip())


def plain(name, data):
    with open(os.path.join(OUT, name), "wb") as file:
        file.write(data)


def repeated(block, plain_block, count):
    crc = 0
    for _ in range(count):
        crc = zlib.crc32(plain_block, crc)
    return crc, block * count + b"\x01\x00\x00\xff\xff"


def flushed(data):
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush(zlib.Z_FULL_FLUSH)


def gz_ending_as_a_zip():
    data = csv(50) + b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00"
    stored = b"\x01" + struct.pack("<HH", len(data), len(data) ^ 0xFFFF) + data
    return b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + stored + struct.pack("<II", zlib.crc32(data), len(data))


def small_form():
    data = csv(300)
    good = one(data)
    listing = good.rfind(b"PK\x01\x02")
    record = central(zlib.crc32(data), deflate(data), len(data))
    second = (b"b.csv", b"second\n", 8)
    gap = pair((NAME, data, 8), second, b"GAPGAPGAP")
    straddling = padded(GZIP_INPUT_BUFFER - 2 - 30 - len(NAME))
    plain("good.csv", data)
    plain("straddle.csv", straddling)
    row("good", "publish", good, "good.csv")
    row("library", "publish", library(data, io.BytesIO(), False), "good.csv")
    row("descriptor", "publish", library(data, Stream(), False), "good.csv")
    row("stored", "publish", one(data, method=0), "good.csv")
    row("name_dotdot", "publish", one(data, b"../../../../etc/cron.d/x"), "good.csv")
    row("name_absolute", "publish", one(data, b"/etc/cron.d/x"), "good.csv")
    row("forged_end_in_comment", "publish", gap[:-2] + struct.pack("<H", 22) + end(1, 54, len(gap) - 76), "good.csv")
    row("straddle_forged_count", "publish", pair((NAME, straddling, 0), (b"b.csv", b"second\n", 0), entries=1), "straddle.csv")
    row("two_members", "shape", pair((NAME, data, 8), second))
    row("two_gap", "shape", gap)
    row("straddle", "shape", pair((NAME, straddling, 0), (b"b.csv", b"second\n", 0)))
    row("directory_first", "shape", pair((b"d/", b"", 0), (b"d/full.csv", data, 8)))
    row("cut_data", "shape", good[:len(good) // 2])
    row("cut_directory", "shape", good[:listing])
    row("cut_end", "shape", good[:-22])
    row("cut_last_byte", "shape", good[:-1])
    row("two_entries_one_member", "shape", good[:listing] + record + record + end(2, 2 * len(record), listing))
    row("comment", "shape", good[:-2] + struct.pack("<H", 5) + b"hello")
    row("comment_cut", "shape", good[:-2] + struct.pack("<H", 40))
    row("trailing_junk", "shape", good + b"junkjunk")
    row("leading_junk", "shape", b"#!/bin/sh\n" + good)
    row("gz_renamed", "shape", gzip.compress(data, mtime=0))
    row("gz_ending_as_a_zip", "shape", gz_ending_as_a_zip())
    row("html", "shape", b"<html><body>error</body></html>\n")
    row("empty_file", "shape", b"")
    row("empty_zip", "shape", end(0, 0, 0))
    row("forged_count", "gzip", pair((NAME, data, 8), second, entries=1))
    row("encrypted", "gzip", patch(patch(good, 6, b"\x01\x00"), listing + 8, b"\x01\x00"))
    row("bad_crc", "gzip", patch(patch(good, 14, b"\x00" * 4), listing + 16, b"\x00" * 4))
    row("bad_length", "gzip", patch(patch(good, 22, struct.pack("<I", 5)), listing + 24, struct.pack("<I", 5)))
    row("deflate64", "gzip", patch(patch(good, 8, b"\x09\x00"), listing + 10, b"\x09\x00"))
    row("zip64_header", "gzip", library(data, io.BytesIO(), True))
    row("zip64_descriptor", "gzip", library(data, Stream(), True))
    row("symlink", "header", symlink())


def symlink():
    target = b"/etc/shadow"
    archive = one(target)
    return patch(archive, archive.rfind(b"PK\x01\x02") + 38, struct.pack("<I", 0o120777 << 16))


def small_limits():
    exact = padded(SMALL_CAP)
    zeros = b"0" * (8 * MIB)
    plain("cap_exact.csv", exact)
    row("cap_exact", "publish", one(exact), "cap_exact.csv")
    row("cap_plus_one", "cap", one(padded(SMALL_CAP + 1)))
    row("bomb", "cap", one(zeros))
    row("bomb_lying", "cap", single(zlib.crc32(zeros), deflate(zeros), 1000))


def full_limits():
    copy = csv(FULL_ROWS)
    plain("full_copy.csv", copy)
    row("full_copy", "publish", one(copy), "full_copy.csv")
    row("cap_exact", "header", one(b"x" * PRODUCTION_CAP))
    row("cap_plus_one", "cap", one(b"x" * (PRODUCTION_CAP + 1)))
    zeros = b"0" * MIB
    crc, packed = repeated(flushed(zeros), zeros, 10240)
    row("bomb", "cap", single(crc, packed, (10240 * MIB) & 0xFFFFFFFF))
    row("bomb_lying", "cap", single(crc, packed, 1000))
    text = bytes(range(32, 127)) + b"aaaaabbbbbcccccdddddeeeeefffffaaabbbcccdddeee" * 3
    block = flushed(text)
    count = min(SLOW_BYTES // len(block), PRODUCTION_CAP // len(text))
    crc, packed = repeated(block, text, count)
    row("slow_small_blocks", "header", single(crc, packed, count * len(text)))
    row("slow_empty_blocks", "header", single(0, b"\x00\x00\x00\xff\xff" * (SLOW_BYTES // 5) + b"\x01\x00\x00\xff\xff", 0))


os.makedirs(OUT, exist_ok=True)
small_form()
if FULL:
    full_limits()
else:
    small_limits()
plain("rows.txt", ("\n".join(rows) + "\n").encode())
