#!/bin/bash
# The shell that at-terminal.py starts at a new terminal: at-terminal.sh <directory> <command>... runs the command as its job, then writes how it left the terminal and what the next reader gets.
# at-terminal.sh run <directory> <command>... is that job: it writes its process id and becomes the command.
if [ "$1" = run ]; then
    echo $$ >"$2/pid"
    exec "${@:3}"
fi
set -m
trap : INT QUIT
"$0" run "$@" >"$1/stdout" 2>"$1/stderr"
echo $? >"$1/status"
stty -a >"$1/terminal"
stty -icanon -echo min 0 time 5
head -c 8192 >"$1/next"
