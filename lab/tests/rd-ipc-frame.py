"""Usage: python3 -I rd-ipc-frame.py <socket path> <wait seconds> <json frame>...

RD3BS2e0: connects to a RustDesk IPC socket, sends each JSON frame with the endpoint's length header and prints one line per step: the connect result (errno
name on refusal), the bytes sent, and for each reply its length, its `t` tag and, for a SyncConfig reply, the key names of the two configurations. A reply is
never printed as text (it holds the device's key pair and password material); a reply of an Options or Config frame prints its tag and length only.
A frame written `@option:<name>=<value>` is not sent as is: the script sends Options(None), merges the pair into the options map of the reply and sends
Options(Some(map)), so every other option survives (Options(Some) replaces the whole map).
"""
import errno
import json
import socket
import sys

MAX_REPLY = 4 * 1024 * 1024
LENGTH_BITS = 2


def encode(payload):
    length = len(payload)
    value = length << LENGTH_BITS
    if length <= 0x3F:
        head = bytes([value])
    elif length <= 0x3FFF:
        head = (value | 1).to_bytes(2, "little")
    elif length <= 0x3FFFFF:
        head = (value | 2).to_bytes(3, "little")
    else:
        head = (value | 3).to_bytes(4, "little")
    return head + payload


def read_exact(connection, count):
    data = b""
    for _ in range(count):
        if len(data) >= count:
            break
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise EOFError("closed")
        data += chunk
    return data


def read_frame(connection):
    first = read_exact(connection, 1)
    head_length = (first[0] & 0x3) + 1
    head = first + read_exact(connection, head_length - 1)
    length = int.from_bytes(head, "little") >> LENGTH_BITS
    if length > MAX_REPLY:
        raise ValueError("reply over %d bytes" % MAX_REPLY)
    return read_exact(connection, length)


def describe(reply):
    try:
        data = json.loads(reply)
    except ValueError:
        return "not JSON"
    tag = data.get("t")
    content = data.get("c")
    if tag == "SyncConfig" and isinstance(content, list):
        return "t=SyncConfig keys=%s" % [sorted(part) if isinstance(part, dict) else None for part in content]
    if tag == "Config" and isinstance(content, list) and content[:1] == ["id"]:
        return "t=Config id=%s" % content[1]
    return "t=%s" % tag


def merged_options_frame(connection, pair):
    name, value = pair.split("=", 1)
    connection.sendall(encode(b'{"t":"Options","c":null}'))
    current = json.loads(read_frame(connection)).get("c") or {}
    current[name] = value
    return json.dumps({"t": "Options", "c": current}).encode()


def main():
    path, wait = sys.argv[1], float(sys.argv[2])
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(wait)
    try:
        connection.connect(path)
    except OSError as error:
        print("connect: refused %s" % errno.errorcode.get(error.errno, error.errno))
        return
    print("connect: ok")
    for text in sys.argv[3:]:
        try:
            payload = merged_options_frame(connection, text[len("@option:"):]) if text.startswith("@option:") else text.encode()
            connection.sendall(encode(payload))
            print("sent %d bytes" % len(payload))
            reply = read_frame(connection)
            print("reply: %d bytes %s" % (len(reply), describe(reply)))
        except (OSError, EOFError, ValueError) as error:
            print("reply: none (%s)" % type(error).__name__)


main()
