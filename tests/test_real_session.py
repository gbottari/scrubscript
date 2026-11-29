"""One real Claude Code session with the plugin loaded, and what the two hooks did to it.

With backups not set up the session is left as it is; --setup then scrubs it. It needs
claude and age on PATH and no login: the hooks run, and the prompt reaches the
transcript, before the session finds out it has none. The config folder and
scrubscript's state are temporary, so nothing of yours is touched. Run it with
-m real_session.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time

import pytest

from conftest import REPO, fresh_token

pytestmark = [pytest.mark.real_session,
              pytest.mark.skipif(not shutil.which("claude"), reason="claude is not on PATH")]

# With a credential in the environment the session would log in and spend money.
DROP = {"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDECODE"}


def wait_for(check, seconds):
    deadline = time.time() + seconds
    while not check() and time.time() < deadline:
        time.sleep(0.2)
    return check()


def test_the_hooks_leave_the_session_until_setup_scrubs_it(tmp_path):
    state = tmp_path / "state"
    # A session started from inside another one saves no transcript, so its marks are dropped.
    env = {k: v for k, v in os.environ.items()
           if k not in DROP and not k.startswith(("CLAUDE_CODE_", "SCRUBSCRIPT_"))}
    env.update(CLAUDE_CONFIG_DIR=str(tmp_path / "config"), SCRUBSCRIPT_STATE=str(state / "last-full-scrub.json"),
               SCRUBSCRIPT_HOOK_LOG=str(state / "hooks.log"), SCRUBSCRIPT_DELAY_SECONDS="2",
               XDG_CONFIG_HOME=str(tmp_path / "xdg"))
    token = fresh_token()
    work = tmp_path / "work"
    work.mkdir()

    run = subprocess.run(["claude", "-p", f"A fake token for a redaction test: {token}. Reply with the single word ok.",
                          "--plugin-dir", str(REPO)], cwd=work, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    transcripts = sorted((tmp_path / "config/projects").glob("*/*.jsonl"))
    assert transcripts, f"the session wrote a transcript: {run.stdout}"
    transcript = transcripts[0]
    sid = transcript.stem

    started = state / "started" / sid
    assert started.exists() and started.read_text().strip().isdigit(), \
        f"the SessionStart hook recorded the session's process: {sorted(p.name for p in started.parent.glob('*'))}"
    log = state / "hooks.log"
    said = re.compile(rf"SessionEnd reason=.* session={sid}: not scheduled \(backups not set up\)")
    assert wait_for(lambda: log.exists() and said.search(log.read_text()), 10), \
        f"with backups not set up, the SessionEnd hook scheduled nothing: {log.read_text() if log.exists() else ''}"
    # Longer than the delay a scheduled scrub would have waited.
    time.sleep(4)
    assert token in transcript.read_text(), "and the transcript is left as it was"

    # Setup, at a terminal, scrubs the session that ended before it ran. Its output holds
    # the recovery code, so it is shown only with that line taken out.
    setup = subprocess.run([sys.executable, str(REPO / "tests/at-terminal.py"), "--answer", "Press Enter", "", "--",
                            str(REPO / "scrubscript.py"), "--setup"], env=env, capture_output=True, text=True)
    text = transcript.read_text()
    shown = "\n".join(line for line in setup.stdout.splitlines() if "SECRET" not in line)
    assert token not in text and "[redacted]" in text, \
        f"setup redacts the token from the transcript: {shown} {log.read_text() if log.exists() else ''}"
    for line in text.splitlines():
        json.loads(line)  # every line still parses
