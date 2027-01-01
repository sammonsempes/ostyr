"""Run as root in the ubuntu-docker VM: mounted-live-remote.py <shell_mounted>; each state of the recordings directory, asked in a container."""

import ctypes
import os
import pathlib
import re
import subprocess
import sys

BASE = "gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2"
IMAGE = "ostyr-mounted-proof"
WORK = pathlib.Path("/srv/mounted-proof")
SERVICE = 65532
HANG_SECONDS = "60"
MNT_DETACH = 2
IDS = ["%032x" % number for number in range(1, 5)]
LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
FAILURES = []


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def report(name, wanted, line):
    found = re.search(r"\b(?:root|mounted)=(\w+)", line)
    answer = found.group(1) if found else line
    verdict = "PASS" if answer == wanted else "FAIL"
    if verdict == "FAIL":
        FAILURES.append(name)
    print(f"{verdict} {name}: wanted {wanted}, got {answer} | {line}", flush=True)


def own(path, mode=0o700):
    path.mkdir(parents=True, exist_ok=True)
    os.chown(path, SERVICE, SERVICE)
    path.chmod(mode)
    return path


def in_mount_namespace(pid, call):
    child = os.fork()
    if child == 0:
        os.setns(os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY), os.CLONE_NEWNS)
        os._exit(0 if call() == 0 else ctypes.get_errno() or 1)
    status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    if status != 0:
        raise OSError(status, os.strerror(status))


class Held:
    def __init__(self, options, directory="/rec"):
        self.name = f"mounted-proof-{os.getpid()}-{next(COUNTER)}"
        command = ["timeout", HANG_SECONDS, "docker", "run", "--rm", "-i", "--name", self.name, "--user", f"{SERVICE}:{SERVICE}", "--read-only"]
        command += ["--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--network", "none", *options, IMAGE, directory]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.first = self.process.stdout.readline().strip()

    def say(self, text=""):
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip()

    def pid(self):
        return int(run("docker", "inspect", "-f", "{{.State.Pid}}", self.name))

    def end(self):
        self.process.stdin.close()
        self.process.wait()


COUNTER = iter(range(1000))


def once(name, wanted, options, directory="/rec"):
    held = Held(options, directory)
    report(name, wanted, held.first)
    held.end()


def prepare(binary):
    subprocess.run(["rm", "-rf", str(WORK)], check=True)
    context = WORK / "context"
    own(context / "tree" / "rec")
    run("cp", binary, str(context / "proof"))
    copies = f"COPY proof /proof\nCOPY --chown={SERVICE}:{SERVICE} tree/ /"
    (context / "Dockerfile").write_text(f'FROM {BASE}\n{copies}\nENTRYPOINT ["/proof"]\n')
    run("docker", "build", "-q", "-t", IMAGE, str(context))
    subprocess.run(["docker", "volume", "rm", "-f", "proofrec"], check=True, capture_output=True)
    run("docker", "volume", "create", "proofrec")
    return pathlib.Path(run("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", "proofrec"))


def table(volume):
    named = ["-v", "proofrec:/rec"]
    once("named volume", "true", named)
    once("named volume again", "true", named)
    once("named volume, read only", "true", ["-v", "proofrec:/rec:ro"])
    folder = own(WORK / "folder")
    once("host folder mounted", "true", ["-v", f"{folder}:/rec"])
    once("image's own directory, no volume", "false", [])
    own(volume / "inner")
    once("folder inside a mounted volume", "false", named, "/rec/inner")
    once("tmpfs", "true", ["--tmpfs", f"/rec:uid={SERVICE},gid={SERVICE},mode=0700"])

    held = Held(named)
    report("volume held", "true", held.first)
    in_mount_namespace(held.pid(), lambda: LIBC.umount2(b"/rec", MNT_DETACH))
    gone = "/rec" not in [line.split()[4] for line in pathlib.Path(f"/proc/{held.pid()}/mountinfo").read_text().splitlines()]
    report("the mount left the container's table", "true", f"mounted={str(gone).lower()}")
    report("volume taken away by a lazy umount", "true", held.say())
    print("   the file:", held.say(IDS[0]))
    kept = [entry.name for entry in volume.iterdir() if entry.name.startswith(IDS[0])]
    report("a file made through the held handle is in the volume", "true", f"mounted={str(len(kept) == 1).lower()} {kept}")
    held.end()

    held = Held([])
    cover = lambda: LIBC.mount(b"tmpfs", b"/rec", b"tmpfs", 0, b"uid=65532,mode=0700")
    in_mount_namespace(held.pid(), cover)
    report("a mount over the image's directory after the opening", "false", held.say())
    held.end()

    held = Held(named)
    in_mount_namespace(held.pid(), cover)
    report("a mount over the held volume", "true", held.say())
    print("   the file:", held.say(IDS[1]))
    kept = [entry.name for entry in volume.iterdir() if entry.name.startswith(IDS[1])]
    report("its files still go to the volume", "true", f"mounted={str(len(kept) == 1).lower()} {kept}")
    held.end()


def attacks(volume):
    named = ["-v", "proofrec:/rec"]
    swapped = own(volume / "swapped")
    held = Held(named, "/rec/swapped")
    swapped.rename(volume / "moved")
    swapped.symlink_to("/proc")
    report("an ordinary folder replaced by a link to a mount root", "false", held.say())
    held.end()
    once("a start on that link", "refused", named, "/rec/swapped")

    folder = own(WORK / "swapped-source")
    held = Held(["-v", f"{folder}:/rec"])
    folder.rename(WORK / "moved-source")
    folder.symlink_to("/etc")
    report("the source of the mount replaced by a link", "true", held.say())
    held.end()

    closed = own(WORK / "closed")
    held = Held(["-v", f"{closed}:/rec"])
    closed.chmod(0)
    report("the held directory set to mode 0", "true", held.say())
    held.end()
    once("a start on a directory of mode 0", "refused", ["-v", f"{closed}:/rec"])

    held = Held(named)
    print("   1 000 calls:", held.say("many"))
    report("after 1 000 calls", "true", held.say())
    held.end()


VOLUME = prepare(sys.argv[1])
DOCKER = run("docker", "version", "-f", "{{.Server.Version}}")
print("kernel", os.uname().release, "| docker", DOCKER, "| storage", run("docker", "info", "-f", "{{.Driver}}"))
table(VOLUME)
if "measure" not in sys.argv:
    attacks(VOLUME)
run("docker", "volume", "rm", "-f", "proofrec")
print(f"{len(FAILURES)} failures {FAILURES}")
sys.exit(1 if FAILURES else 0)
