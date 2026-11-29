"""Helpers the live-redaction suites share: a run that keeps standard error apart, and the pieces of a live session.

live-redaction pieces are filtered with --filter --live, as hooks/live.ts runs it, and
then stored in a transcript the way Claude Code writes them.
"""

import importlib
import io
import json
import os
import subprocess
import sys
from dataclasses import dataclass

import scrubscript
from conftest import REPO, guard


@dataclass
class Split:
    code: int
    out: bytes  # standard output, byte for byte
    err: str  # standard error

    def __str__(self):
        return f"exit {self.code}: {self.out.decode('utf-8', 'replace')} {self.err}"


def split(*argv, stdin=b""):
    """Run main(argv) in-process like sandbox.run, with standard output and error kept apart."""
    guard()
    saved_env, saved_argv = dict(os.environ), sys.argv
    saved = sys.stdin, sys.stdout, sys.stderr
    out_bytes, err_bytes = io.BytesIO(), io.BytesIO()
    out = io.TextIOWrapper(out_bytes, encoding="utf-8", write_through=True)
    err = io.TextIOWrapper(err_bytes, encoding="utf-8", write_through=True)
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
    sys.stdout, sys.stderr = out, err
    sys.argv = [str(REPO / "scrubscript.py"), *argv]
    code = 0
    try:
        importlib.reload(scrubscript).main(list(argv))
    except SystemExit as stop:
        code = stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 1)
        if not isinstance(stop.code, (int, type(None))):
            print(stop.code, file=err)
    finally:
        sys.stdin, sys.stdout, sys.stderr = saved
        sys.argv = saved_argv
        os.environ.clear()
        os.environ.update(saved_env)
    return Split(code, out_bytes.getvalue(), err_bytes.getvalue().decode("utf-8", "replace"))


def live(transcript, text, as_json=False):
    """The text as live redaction filters it for this transcript; it must be printed."""
    argv = ["--filter", "--live", str(transcript)] + (["--json"] if as_json else [])
    result = split(*argv, stdin=text.encode() if isinstance(text, str) else text)
    assert result.code == 0, f"the live filter prints the text: {result}"
    return result.out.decode()


def store(transcript, piece):
    """Append a filtered piece as a message's text, the way Claude Code writes it."""
    line = {"type": "user", "message": {"content": [{"type": "text", "text": piece}]}}
    with open(transcript, "a") as f:
        f.write(json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n")


def at_terminal(*args):
    """Run a command on a terminal of its own, answering prompts: tests/at-terminal.py."""
    guard()
    proc = subprocess.run([sys.executable, str(REPO / "tests" / "at-terminal.py"), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return proc.stdout.decode("utf-8", "replace")


def script():
    """The command line that runs scrubscript.py by path."""
    return [sys.executable, str(REPO / "scrubscript.py")]
