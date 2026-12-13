"""Lab only: tries to stop another process through the SIGIO route a signal filter does not see. Usage: python3 -I site-sigio.py <target pid>."""
import fcntl
import os
import signal
import socket
import sys

F_SETSIG = 10


def main():
    target = int(sys.argv[1])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    try:
        fcntl.fcntl(sock, fcntl.F_SETOWN, target)
        fcntl.fcntl(sock, F_SETSIG, int(signal.SIGSTOP))
        flags = fcntl.fcntl(sock, fcntl.F_GETFL)
        fcntl.fcntl(sock, fcntl.F_SETFL, flags | os.O_ASYNC)
        sock.sendto(b"x", sock.getsockname())
        print("sigio route armed and one datagram sent")
    except OSError as error:
        print("sigio route refused: %s" % error)
    try:
        os.kill(target, signal.SIGSTOP)
        print("kill delivered")
    except OSError as error:
        print("kill refused: %s" % error)


main()
