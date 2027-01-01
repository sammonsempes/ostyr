"""Opens COUNT TCP connections to HOST:PORT, holds the open ones for HOLD seconds, prints the open and refused counts (lab VM only)."""
import socket
import sys
import time

CONNECT_TIMEOUT = 5
PEEK_TIMEOUT = 0.05

host, port, count, hold = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
held = []
refused = 0
other = 0
for _ in range(count):
    candidate = socket.socket()
    candidate.settimeout(CONNECT_TIMEOUT)
    try:
        candidate.connect((host, port))
        candidate.settimeout(PEEK_TIMEOUT)
        try:
            if candidate.recv(1) == b"":
                refused += 1
                candidate.close()
                continue
        except socket.timeout:
            pass
        except ConnectionResetError:
            refused += 1
            candidate.close()
            continue
        held.append(candidate)
    except ConnectionRefusedError:
        refused += 1
    except OSError as error:
        other += 1
        print("other", type(error).__name__)
print("open", len(held), "refused", refused, "other", other, flush=True)
time.sleep(hold)
