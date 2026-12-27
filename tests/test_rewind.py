"""The way back from a rewind of a scrubbed session, in a real Claude Code session.

It needs claude and a login, so it runs only by hand, with -m manual; CI does not run
it. A headless session edits a file that holds a fake token; the session is scrubbed
with backups on, so its file-history copy of the file is redacted; a rewind writes that
redacted copy over the real file; the copies are restored with the recovery code; and
a second rewind gives back the original file, byte for byte.

The session is saved in your own ~/.claude, as any session is. scrubscript's choice and
state are this test's own, under ~/.cache, and the test scrubs the session again when
it is done.

A run leaves the session's project folder and its file-history copies in your config
folder, and its state in ~/.cache/scrubscript-rewind-test-state until the next run deletes
it. An installed scrubscript also scrubs the session 10 minutes after it ends.
docs/testing.md says how to clear up.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from conftest import REPO, fresh_token

# It writes sessions into your real config folder, so a -m that happens to select it is
# not enough: it runs only when asked for by name in the environment too.
pytestmark = [pytest.mark.manual,
              pytest.mark.skipif(os.environ.get("SCRUBSCRIPT_MANUAL_TESTS") != "1",
                                 reason="touches your real config folder; set SCRUBSCRIPT_MANUAL_TESTS=1"),
              pytest.mark.skipif(not shutil.which("claude"), reason="claude is not on PATH")]

SCRIPT = [sys.executable, str(REPO / "scrubscript.py")]
TERMINAL = [sys.executable, str(REPO / "tests/at-terminal.py")]


def test_restored_copies_let_a_second_rewind_give_back_the_file():
    config = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    # A session started from inside another one saves no transcript, so its marks are dropped.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("HERDR_", "CLAUDE_CODE_", "CLAUDE_PID", "CLAUDE_EFFORT")) and k != "CLAUDECODE"}
    # A headless session keeps file-history copies only with this switch.
    env["CLAUDE_CODE_ENABLE_SDK_FILE_CHECKPOINTING"] = "1"
    # Outlives the work folder: a scrubscript installed here may still run its own
    # session-end scrub with this state, after the delay, once the test is over.
    state = Path.home() / ".cache/scrubscript-rewind-test-state"
    env.update(SCRUBSCRIPT_STATE=str(state / "last-full-scrub.json"), SCRUBSCRIPT_HOOK_LOG=str(state / "hooks.log"),
               SCRUBSCRIPT_DELAY_SECONDS="600")
    shutil.rmtree(state, ignore_errors=True)
    # A sweep counts as just started, so no session start here begins one over your other sessions.
    state.mkdir()
    (state / "sweep-started").write_text("1")
    work = Path(tempfile.mkdtemp(prefix="scrubscript-rewind-", dir=Path.home() / ".cache"))
    scrub_env = dict(env, XDG_CONFIG_HOME=str(work / "config"))
    token = fresh_token()
    target = work / "deploy.env"
    original = f"REGION=us-west-2\nGITHUB_TOKEN={token}\n"
    target.write_text(original)
    sid = None

    def hidden(text):
        return text.replace(token, "<token>")[:400]

    try:
        # --setup ends in a sweep of its own, whatever the mark says: give it no sessions to find.
        said = subprocess.run([*TERMINAL, "--answer", "Press Enter", "", "--", *SCRIPT, "--setup"],
                              env=dict(scrub_env, SCRUBSCRIPT_PROJECTS=str(work / "no-projects")),
                              capture_output=True, text=True).stdout
        code = next(iter(re.findall(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+", said)), None)
        assert code is not None, "setup shows a recovery code"

        run = subprocess.run(
            ["claude", "-p", "--model", "haiku", "--allowedTools", "Edit", "Read", "--output-format", "json",
             "Use the Edit tool to change REGION=us-west-2 to REGION=eu-west-1 in the file deploy.env in the "
             "current directory. Read it first if you need to. Then reply with the single word done."],
            cwd=work, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        sid = json.loads(run.stdout)["session_id"]
        assert "eu-west-1" in target.read_text(), f"the session edited the file: {hidden(run.stdout + run.stderr)}"
        transcript = next(config.glob(f"projects/*/{sid}.jsonl"))
        copies = [c for c in sorted((config / "file-history" / sid).glob("*")) if c.is_file()]
        assert any(token in c.read_text() for c in copies), "Claude Code kept a copy of the file before the edit"
        prompt = next(e["uuid"] for e in map(json.loads, open(transcript))
                      if e.get("type") == "user" and isinstance(e.get("message", {}).get("content"), str))

        scrub = subprocess.run([*SCRIPT, "--apply", "--ended", sid], env=scrub_env, capture_output=True, text=True)
        assert not any(token in c.read_text() for c in copies), \
            f"the scrub redacts the copy: {hidden(scrub.stdout + scrub.stderr)}"

        rewind = ["claude", "--resume", sid, "--rewind-files", prompt]
        subprocess.run(rewind, cwd=work, env=env, capture_output=True, stdin=subprocess.DEVNULL)
        assert "[redacted]" in target.read_text(), \
            f"a rewind writes the redacted copy into the real file: {hidden(target.read_text())}"

        names = [str(c) for c in sorted((config / "file-history" / sid).glob("*")) if c.is_file()]
        restored = subprocess.run([*TERMINAL, "--answer", "Recovery code: ", code, "--answer", "Keep which?", "",
                                   "--", *SCRIPT, "--restore", *names], env=scrub_env, capture_output=True, text=True)
        assert restored.returncode == 0, f"the copies are restored with the recovery code: {hidden(restored.stdout)}"

        subprocess.run(rewind, cwd=work, env=env, capture_output=True, stdin=subprocess.DEVNULL)
        assert target.read_text() == original, \
            f"a second rewind gives back the original file, byte for byte: {hidden(repr(target.read_text()))}"
    finally:
        # The restored copies hold the token again: redact them.
        if sid:
            subprocess.run([*SCRIPT, "--apply", "--ended", sid], env=scrub_env, capture_output=True)
        shutil.rmtree(work)
