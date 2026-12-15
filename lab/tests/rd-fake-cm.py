"""Usage: python3 -I rd-fake-cm.py <socket path> <log path> [authorize]

Stands in for the RustDesk connection manager process: listens on the IPC socket the stock server connects to, accepts connections, reads and
discards what arrives and never answers; with the third argument `authorize` it answers the first frame of each connection with the frame
{"t":"Authorize"}, which is what the stock connection manager sends when the user clicks Accept (RD3BS2e0 M5). The log gets one line per accept and per read with the byte count only, never the bytes.
"""
import os
import socket
import sys
import threading

READ_BYTES = 65536
BACKLOG = 4
AUTHORIZE_FRAME = bytes([17 << 2]) + b'{"t":"Authorize"}'


def serve(connection, log, authorize):
    count = 0
    while True:
        data = connection.recv(READ_BYTES)
        if not data:
            break
        count += 1
        log.write("read %d bytes (read %d)\n" % (len(data), count))
        log.flush()
        if authorize and count == 1:
            connection.sendall(AUTHORIZE_FRAME)
            log.write("sent Authorize\n")
            log.flush()
    log.write("closed after %d reads\n" % count)
    log.flush()


def main():
    path, log_path = sys.argv[1], sys.argv[2]
    authorize = len(sys.argv) > 3 and sys.argv[3] == "authorize"
    if os.path.exists(path):
        os.unlink(path)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    os.chmod(path, 0o600)
    listener.listen(BACKLOG)
    log = open(log_path, "w")
    log.write("listening\n")
    log.flush()
    while True:
        connection, _ = listener.accept()
        log.write("accepted\n")
        log.flush()
        threading.Thread(target=serve, args=(connection, log, authorize), daemon=True).start()


main()
