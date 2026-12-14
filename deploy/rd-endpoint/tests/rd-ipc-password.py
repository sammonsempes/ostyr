"""Usage: python3 -I rd-ipc-password.py <ipc socket path>      (the candidate password is read from stdin, one line)

Asks the --server process of the same user for its in-process temporary password over the main IPC socket (the read the endpoint answers for its own user) and prints only
"same" or "different" for the candidate, never a value. Exit status 0 when the answer was read, 1 otherwise.
"""
import json
import socket
import sys

READ_LIMIT = 65536
TIMEOUT_SECONDS = 10
HEADER_MASK = 3
SHIFT = 2
ONE_BYTE_LIMIT = 64
TWO_BYTE_LIMIT = 16384
MAX_MESSAGES = 8
MAX_CHUNKS = 4096
QUESTION = {"t": "Config", "c": ["temporary-password", None]}


def frame(payload):
    size = len(payload)
    if size < ONE_BYTE_LIMIT:
        return bytes([size << SHIFT]) + payload
    if size < TWO_BYTE_LIMIT:
        return ((size << SHIFT) | 1).to_bytes(2, "little") + payload
    raise SystemExit(1)


def read_exact(connection, count):
    data = b""
    for _ in range(MAX_CHUNKS):
        if len(data) >= count:
            break
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise SystemExit(1)
        data += chunk
    if len(data) != count:
        raise SystemExit(1)
    return data


def read_frame(connection):
    first = read_exact(connection, 1)
    head_len = (first[0] & HEADER_MASK) + 1
    head = first + read_exact(connection, head_len - 1)
    size = int.from_bytes(head, "little") >> SHIFT
    if size > READ_LIMIT:
        raise SystemExit(1)
    return read_exact(connection, size)


def main():
    candidate = sys.stdin.readline().strip()
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(TIMEOUT_SECONDS)
    connection.connect(sys.argv[1])
    connection.sendall(frame(json.dumps(QUESTION, separators=(",", ":")).encode()))
    for _ in range(MAX_MESSAGES):
        message = json.loads(read_frame(connection))
        config = message.get("c") if isinstance(message, dict) and message.get("t") == "Config" else None
        if config and config[0] == "temporary-password":
            print("same" if config[1] == candidate else "different")
            return 0
    return 1


sys.exit(main())
