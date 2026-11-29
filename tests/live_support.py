"""Helpers the live-redaction suites share: a run that keeps standard error apart, and the pieces of a live session.

live-redaction pieces are filtered with --filter --live, as hooks/live.ts runs it, and
then stored in a transcript the way Claude Code writes them.
"""

import json
import sys

from conftest import REPO, run_main


def split(*argv, stdin=b""):
    """Run main(argv) in-process; the Result's out holds standard output byte for byte."""
    return run_main(argv, stdin)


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


def script():
    """The command line that runs scrubscript.py by path."""
    return [sys.executable, str(REPO / "scrubscript.py")]
