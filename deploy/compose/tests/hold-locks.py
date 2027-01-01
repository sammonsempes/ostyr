"""Usage: hold-locks.py <place>...: as an account without rights, holds a shared lock on every file and directory of the places that it can open, prints them, then the word held, and stays until it is ended (an hour at most)."""
import fcntl
import os
import resource
import stat
import sys
import time

_, most = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
held = []


def hold(path):
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode) and not stat.S_ISDIR(os.lstat(path).st_mode):
            return
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return
    try:
        fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        return
    held.append(descriptor)
    print(path)


for place in sys.argv[1:]:
    hold(place)
    for parent, directories, files in os.walk(place):
        for name in directories + files:
            hold(os.path.join(parent, name))
print("held", flush=True)
time.sleep(3600)
