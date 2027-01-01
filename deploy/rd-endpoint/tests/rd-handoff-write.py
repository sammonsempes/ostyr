"""Usage: python3 -I rd-handoff-write.py <variant> <runtime-dir> <uid>      (as root; three lines on stdin: session id, token, password)

Writes the one-use handoff file of RD3B-S4A (<runtime-dir>/ostyr-rd-handoff: three ASCII lines, created O_EXCL at 0600, then chowned to <uid>) or a hostile variant of it:
good, symlink (to a valid file whose access time is older than its modification time), fifo, hardlink, owner (root-owned 0644), empty, oversize (600 bytes), then the grammar variants
token-eq, token-plus, token-nul, token-newline, token-513, line1-31, line1-33, fourth-line, crlf, nonascii, noeol, upperhex. The values are never printed.
"""
import os
import sys
import time

NAME = "ostyr-rd-handoff"
TARGET_NAME = "ostyr-rd-target"
LINK_NAME = "ostyr-rd-other"
OVERSIZE_BYTES = 600
LONG_TOKEN = 513
OLD_SECONDS = 3600
FILE_MODE = 0o600
WORLD_READABLE = 0o644


def lines_of(session, token, password):
    return [session, token, password]


def render(lines, ending="\n", final=True):
    text = ending.join(lines)
    return (text + ending if final else text).encode("latin-1")


def content_for(variant, session, token, password):
    chosen = {
        "token-eq": (session, token + "=", password),
        "token-plus": (session, token[:8] + "+" + token[9:], password),
        "token-nul": (session, token[:8] + "\0" + token[9:], password),
        "token-newline": (session, token[:8] + "\n" + token[9:], password),
        "token-513": (session, "A" * LONG_TOKEN, password),
        "line1-31": (session[:-1], token, password),
        "line1-33": (session + "0", token, password),
        "upperhex": (session, token, password.upper()),
    }
    if variant in chosen:
        return render(list(chosen[variant]))
    if variant == "fourth-line":
        return render([session, token, password, "extra"])
    if variant == "crlf":
        return render(lines_of(session, token, password), ending="\r\n")
    if variant == "nonascii":
        return render([session, token[:8] + "é" + token[9:], password])
    if variant == "noeol":
        return render(lines_of(session, token, password), final=False)
    if variant == "oversize":
        padding = "A" * (OVERSIZE_BYTES - len(render(lines_of(session, token, password))) - 1)
        return render([session, token, password, padding])
    if variant == "empty":
        return b""
    return render(lines_of(session, token, password))


def create(path, data, uid, mode=FILE_MODE):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, FILE_MODE)
    os.fchown(descriptor, uid, -1)
    os.write(descriptor, data)
    os.fchmod(descriptor, mode)
    os.close(descriptor)


def main():
    variant, directory, uid = sys.argv[1], sys.argv[2], int(sys.argv[3])
    session, token, password = (sys.stdin.readline().strip() for _ in range(3))
    path = os.path.join(directory, NAME)
    data = content_for(variant, session, token, password)
    if variant == "symlink":
        target = os.path.join(directory, TARGET_NAME)
        create(target, data, uid)
        past = time.time() - OLD_SECONDS
        os.utime(target, (past, past + 1))
        os.symlink(target, path)
    elif variant == "fifo":
        os.mkfifo(path, FILE_MODE)
        os.chown(path, uid, -1)
    elif variant == "hardlink":
        create(path, data, uid)
        os.link(path, os.path.join(directory, LINK_NAME))
    elif variant == "owner":
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, WORLD_READABLE)
        os.write(descriptor, data)
        os.fchmod(descriptor, WORLD_READABLE)
        os.close(descriptor)
    else:
        create(path, data, uid)
    return 0


sys.exit(main())
