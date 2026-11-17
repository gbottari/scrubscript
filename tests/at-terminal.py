#!/usr/bin/env python3
"""Run a command on a terminal of its own, the way a person at a terminal would run it.

    at-terminal.py [--answer PROMPT REPLY | --run PROMPT SHELL-COMMAND]... -- command [args...]

Each PROMPT, once it shows in the output, is answered with REPLY and a newline, in the
order given; a prompt is waited for, because getpass drops what was typed before it
asked. --run runs a shell command once its prompt shows, while the command waits there,
before the next answer. Everything the command printed goes to standard output, and the exit status is
the command's own. A command still running after a minute is killed.
"""
import os
import pty
import select
import signal
import subprocess
import sys
import time


def main():
    args, answers = sys.argv[1:], []
    while args and args[0] in ("--answer", "--run"):
        answers.append((args[0], args[1].encode(), args[2]))
        args = args[3:]
    if args[:1] == ["--"]:
        args = args[1:]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(args[0], args)
    seen, unanswered, deadline = b"", 0, time.time() + 60
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
            seen += chunk
        while answers and answers[0][1] in seen[unanswered:]:
            kind, prompt, reply = answers.pop(0)
            found = seen.index(prompt, unanswered)
            if kind == "--run":
                subprocess.run(reply, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                unanswered = found  # the next answer may be to this same prompt
            else:
                unanswered = found + len(prompt)
                os.write(fd, reply.encode() + b"\n")
    else:
        os.kill(pid, signal.SIGKILL)
    sys.stdout.buffer.flush()
    _, status = os.waitpid(pid, 0)
    sys.exit(os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode")
             else (status >> 8 if os.WIFEXITED(status) else 1))


if __name__ == "__main__":
    main()
