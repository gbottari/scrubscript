"""The audit a first-time visitor runs.

The package built from this tree, run through uvx with a fresh home folder that has no
rules, no backup choice and no plugin, reports what it would redact, ends with the
count, and rewrites nothing. Needs uv and gitleaks on PATH; run it with -m package.
"""

import os
import subprocess
import time

import pytest

from conftest import REPO, fresh_token

pytestmark = pytest.mark.package


def test_the_audit_reports_the_count_and_changes_nothing(tmp_path):
    dist = tmp_path / "dist"
    subprocess.run(["uv", "build", "--quiet", "--wheel", "--out-dir", str(dist), str(REPO)], check=True)
    wheel, = dist.glob("*.whl")

    home = tmp_path / "home"
    transcript = home / ".claude/projects/-home-visitor/11111111-2222-4333-8444-555555555555.jsonl"
    transcript.parent.mkdir(parents=True)
    token = fresh_token()
    transcript.write_text(f'{{"type":"user","message":{{"content":"GITHUB_TOKEN={token}"}}}}\n')
    # Older than the quiet period, as a finished session is.
    old = time.time() - 7200
    os.utime(transcript, (old, old))
    before = transcript.read_bytes()

    # Only the visitor's own environment: nothing set for scrubscript, and no config folder.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SCRUBSCRIPT_") and k not in ("XDG_CONFIG_HOME", "XDG_STATE_HOME",
                                                            "CLAUDE_CONFIG_DIR", "CLAUDECODE")}
    env["HOME"] = str(home)
    # Run from inside the fresh home, as a visitor would: from this checkout, tools that look
    # for config in parent folders (mise does) find the real home's files and refuse them.
    run = subprocess.run(["uvx", "--from", str(wheel), "scrubscript", "--all"], cwd=home, env=env,
                         capture_output=True, text=True)
    said = run.stdout + run.stderr

    assert run.returncode == 0, f"the audit exits 0: exit {run.returncode} {said}"
    assert run.stdout.splitlines()[-1:] == ["found 1 secret in 1 session: 1 github-pat"], \
        f"the audit ends with the count: {run.stdout}"
    assert transcript.read_bytes() == before, "the audit rewrites nothing"
    assert token not in said, "the audit prints no secret"
    assert not (home / ".config/scrubscript").exists(), "the audit writes no config"
