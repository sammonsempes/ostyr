"""Runs a command at a new terminal and types at it: at-terminal.py <directory> <step>... -- <command>...

Steps: wait:<text>, send:<file>, answer:<text>|<file> (the file each time the text is asked, until the command ends), key:<file> (the last private key the screen showed, then the file), run:<program> (given <directory>, and that key on its input), raw (the line mode went off), signal:<name> (to the command), exists:<name> (a file of <directory>), close (the terminal goes away).
The command is the job of a shell (at-terminal.sh) that, once it is over, writes how it left the terminal and what the next reader gets.
In <directory>: stdout, stderr, pid, status, terminal, next and screen (all the terminal showed). Needs pexpect, in a lab VM only.
"""
import os
import re
import signal
import subprocess
import sys
import termios
import time

import pexpect

HANG_GUARD_SECONDS = 60
POLLS = 2000
PAUSE_SECONDS = 0.01
LOCAL_MODES = 3
SHELL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "at-terminal.sh")


def shown_key(directory):
    with open(os.path.join(directory, "screen"), "rb") as screen:
        return re.findall(rb"AGE-SECRET-KEY-1[A-Z0-9]{58}", screen.read())[-1]


def main():
    directory = sys.argv[1]
    split = sys.argv.index("--")
    status = os.path.join(directory, "status")
    with open(os.path.join(directory, "screen"), "wb") as screen:
        shell = pexpect.spawn(SHELL, [directory, *sys.argv[split + 1:]], timeout=HANG_GUARD_SECONDS)
        shell.logfile_read = screen
        shell.delaybeforesend = None
        for step in sys.argv[2:split]:
            kind, _, value = step.partition(":")
            if kind == "wait":
                shell.expect_exact(value)
            elif kind == "send":
                with open(value, "rb") as file:
                    shell.send(file.read())
            elif kind == "answer":
                question, _, file_name = value.partition("|")
                with open(file_name, "rb") as file:
                    typed = file.read()
                for _ in range(POLLS):
                    if shell.expect_exact([question, pexpect.EOF]) == 1:
                        break
                    shell.send(typed)
            elif kind == "key":
                with open(value, "rb") as file:
                    screen.flush()
                    shell.send(shown_key(directory) + file.read())
            elif kind == "run":
                screen.flush()
                subprocess.run([value, directory], input=shown_key(directory), check=True, timeout=HANG_GUARD_SECONDS)
            elif kind == "raw":
                for _ in range(POLLS):
                    if os.path.exists(status) or not termios.tcgetattr(shell.child_fd)[LOCAL_MODES] & termios.ICANON:
                        break
                    time.sleep(PAUSE_SECONDS)
            elif kind == "signal":
                with open(os.path.join(directory, "pid"), encoding="ascii") as file:
                    os.kill(int(file.read()), getattr(signal, "SIG" + value))
            elif kind == "exists":
                for _ in range(POLLS):
                    if os.path.exists(os.path.join(directory, value)):
                        break
                    time.sleep(PAUSE_SECONDS)
            elif kind == "close":
                os.close(shell.child_fd)
                return
        shell.expect(pexpect.EOF)
        shell.close()


main()
