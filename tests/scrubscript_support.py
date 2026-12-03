"""Shared by the test_scrubscript_* files: a session holding fake credentials, a prompt
history beside it, and a run that keeps standard output apart from standard error.

The credentials have real shapes (two GitHub tokens, a GitLab token, an AWS key id).
Each is made at run time or joined from pieces, so the tree holds no credential-shaped
literal: a secret scanner run over the repo finds nothing, and the files written in a
test still carry whole ones.
"""

import base64
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

import conftest
from conftest import fresh_token, session_id

# Joined at run time: two adjacent literals are folded into one in the compiled file.
GITLAB = "".join(["gl", "pat-x7Kq2mVb9TzL4pNc8RyH"])
AWS = "".join(["AK", "IAZ7Q2M4N6P5R3TXV2"])
# Long before any test runs, so no file dated then is in a quiet period.
OLD = time.mktime((2026, 1, 2, 3, 4, 5, 0, 0, -1))

DASHES = "-" * 5
BEGIN = DASHES + "BEGIN RSA PRIVATE " + "KEY" + DASHES
END = DASHES + "END RSA PRIVATE " + "KEY" + DASHES


def key_lines():
    """The body of a private key as it is printed: three lines of base64."""
    return [base64.b64encode(bytes(range(i, i + 48))).decode() for i in (7, 60, 120)]


def aged(minutes, *paths):
    """Date each path the given minutes back; a negative count dates it ahead."""
    t = time.time() - 60 * minutes
    for path in paths:
        os.utime(path, (t, t), follow_symlinks=False)


def tree(root):
    """Every file under root by its relative path, with its bytes, or a link's target."""
    root = Path(root)
    out = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            out[rel] = ("link", os.readlink(path))
        elif path.is_file():
            out[rel] = path.read_bytes()
        else:
            out[rel] = "dir"
    return out


def every_line_parses(path):
    try:
        for line in Path(path).read_text().splitlines():
            json.loads(line)
    except ValueError:
        return False
    return True


def keypair(path):
    """Make an age key at path; its public half."""
    subprocess.run(["age-keygen", "-pq", "-o", str(path)], check=True, capture_output=True)
    return subprocess.run(["age-keygen", "-y", str(path)], check=True, capture_output=True,
                          text=True).stdout.strip()


def script(path, text):
    """A command at path, outside PATH, for SCRUBSCRIPT_GITLEAKS or SCRUBSCRIPT_AGE to name."""
    path = Path(path)
    path.write_text(text)
    path.chmod(0o755)
    return path


@dataclass
class Split:
    code: int
    out: str
    err: str

    def __str__(self):
        return f"exit {self.code}: {self.out}{self.err}"


def run_split(*argv, stdin=b"", patch=None):
    """Run main(argv) in-process, with standard output and standard error kept apart.
    patch, if given, is called with the freshly loaded module first."""
    result = conftest.run_main(argv, stdin, patch)
    return Split(result.code, result.out.decode("utf-8", "replace"), result.err)


class Session:
    """A session with three credentials in its transcript and one in a tool result."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.sid = session_id("11111111")
        self.proj = sandbox.projects / "-home-someone"
        self.transcript = self.proj / f"{self.sid}.jsonl"
        self.tool_result = self.proj / self.sid / "tool-results" / "out.txt"
        self.tool_result.parent.mkdir(parents=True)
        self.key1, self.key2, self.key3, self.aws = fresh_token(), GITLAB, fresh_token(), AWS
        lines = [
            {"type": "user", "message": {"content": "line\nGITHUB_TOKEN=" + self.key1 + "\n  'name': 'ci'"}},
            {"type": "assistant", "message": {"content": "curl -H 'PRIVATE-TOKEN: " + self.key2 + "' https://x"}},
            {"type": "assistant", "message": {"content": "export AWS_ACCESS_KEY_ID=" + self.aws}},
            {"type": "user", "message": {"content": "KeyError: 'abcdefghijkl' Error:SomethingWentWrong Time:1234567890123"}},
            # Joined for the same reason: a stock scan reads the flag after "oauth-..." as a key.
            {"type": "assistant", "message": {"betas": ["oauth-2025-04-20", "interleaved-" + "thinking-2025-05-14"]}},
        ]
        self.transcript.write_text("".join(json.dumps(line) + "\n" for line in lines))
        self.tool_result.write_text(f'header\n"token {self.key3}",\n')
        for path in [sandbox.projects, *sandbox.projects.rglob("*")]:
            os.utime(path, (OLD, OLD))
        self.orig = sandbox.root / "orig"
        shutil.copytree(sandbox.projects, self.orig, symlinks=True)

    @property
    def keys(self):
        return [self.key1, self.key2, self.key3, self.aws]

    def leaks(self, where):
        """Whether a text, or the file at a path, holds any of the session's keys."""
        text = where.read_text() if isinstance(where, Path) else where
        return any(key in text for key in self.keys)

    def restore(self):
        """Put the projects folder back as it was made."""
        shutil.rmtree(self.sandbox.projects)
        shutil.copytree(self.orig, self.sandbox.projects, symlinks=True)

    def unchanged(self):
        return tree(self.sandbox.projects) == tree(self.orig)


@pytest.fixture
def session(sandbox):
    """The session, with backups on: without a backup key no scrub rewrites a file."""
    sandbox.backups_on()
    return Session(sandbox)


def prompt(n, display, sid, pasted=None):
    return {"display": display, "pastedContents": {"1": dict(pasted, id=1, type="text")} if pasted else {},
            "timestamp": n, "project": "/home/someone", "sessionId": sid}


class History:
    """Claude Code's prompt history and paste cache, beside the projects folder: the
    session's prompts, one naming a paste, and a prompt of a session whose transcript is
    gone. A second paste no prompt names."""

    def __init__(self, session):
        claude = session.sandbox.claude
        self.path = claude / "history.jsonl"
        self.lock = claude / "history.jsonl.lock"
        self.pastes = claude / "paste-cache"
        self.pastes.mkdir()
        self.named_paste = self.pastes / "0123456789abcdef.txt"
        self.stray_paste = self.pastes / "fedcba9876543210.txt"
        self.gone = session_id("99999999")
        self.key4 = fresh_token()
        self.named_paste.write_text(f"pasted\ntoken {session.key3}\n")
        self.stray_paste.write_text(f"stray\ntoken {session.key2}\n")
        lines = [
            prompt(1, "deploy with GITHUB_TOKEN=" + session.key1, session.sid),
            prompt(2, "[Pasted text #1 +1 lines]", session.sid, {"contentHash": "0123456789abcdef"}),
            prompt(3, "[Pasted text #1]", session.sid, {"content": "export AWS_ACCESS_KEY_ID=" + session.aws}),
            prompt(4, "GITHUB_TOKEN=" + self.key4, self.gone),
        ]
        self.path.write_text("".join(json.dumps(line) + "\n" for line in lines))
        self.orig = self.path.read_bytes()

    def append(self, display):
        with open(self.path, "a") as f:
            f.write(json.dumps(prompt(9, display, self.gone)) + "\n")


@pytest.fixture
def history(session):
    return History(session)
