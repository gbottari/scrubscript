#!/usr/bin/env bash
# Tests the way back from a rewind of a scrubbed session, in a real Claude Code
# session. It needs `claude` and a login, so CI does not run it. A headless session
# edits a file that holds a fake token; the session is scrubbed with backups on, so
# its file-history copy of the file is redacted; a rewind writes that redacted copy
# over the real file; the copies are restored with the recovery code; and a second
# rewind gives back the original file, byte for byte.
#
# The session is saved in your own ~/.claude, as any session is. scrubscript's choice
# and state are this test's own, under ~/.cache, and the test scrubs the session again
# when it is done.
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
command -v claude > /dev/null || { echo "claude is not on PATH"; exit 1; }
python3 - "$here" <<'EOF'
import hashlib, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

here = Path(sys.argv[1])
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
work = Path(tempfile.mkdtemp(prefix="scrubscript-rewind-", dir=Path.home() / ".cache"))
scrub_env = dict(env, XDG_CONFIG_HOME=str(work / "config"))
script, terminal = [sys.executable, str(here / "scrubscript.py")], [sys.executable, str(here / "tests/at-terminal.py")]
# Built here, so this file holds no credential-shaped literal.
token = "gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36]
target = work / "deploy.env"
original = f"REGION=us-west-2\nGITHUB_TOKEN={token}\n"
target.write_text(original)
fails = 0


def check(passed, what, detail=""):
    global fails
    print(("ok   " if passed else "FAIL ") + what + ("" if passed else f": {detail}".replace(token, "<token>")[:400]))
    fails += not passed


try:
    said = subprocess.run([*terminal, "--answer", "Press Enter", "", "--", *script, "--setup"],
                          env=scrub_env, capture_output=True, text=True).stdout
    code = next(iter(re.findall(r"AGE-SECRET-KEY-1[0-9A-Z]+", said)), None)
    check(code is not None, "setup shows a recovery code", said)

    run = subprocess.run(
        ["claude", "-p", "--model", "haiku", "--allowedTools", "Edit", "Read", "--output-format", "json",
         "Use the Edit tool to change REGION=us-west-2 to REGION=eu-west-1 in the file deploy.env in the "
         "current directory. Read it first if you need to. Then reply with the single word done."],
        cwd=work, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    sid = json.loads(run.stdout)["session_id"]
    check("eu-west-1" in target.read_text(), "the session edited the file", run.stdout + run.stderr)
    transcript = next(config.glob(f"projects/*/{sid}.jsonl"))
    copies = [c for c in sorted((config / "file-history" / sid).glob("*")) if c.is_file()]
    check(any(token in c.read_text() for c in copies), "Claude Code kept a copy of the file before the edit")
    prompt = next(e["uuid"] for e in map(json.loads, open(transcript))
                  if e.get("type") == "user" and isinstance(e.get("message", {}).get("content"), str))

    scrub = subprocess.run([*script, "--apply", "--ended", sid], env=scrub_env, capture_output=True, text=True)
    check(not any(token in c.read_text() for c in copies), "the scrub redacts the copy", scrub.stdout + scrub.stderr)

    rewind = ["claude", "--resume", sid, "--rewind-files", prompt]
    subprocess.run(rewind, cwd=work, env=env, capture_output=True, stdin=subprocess.DEVNULL)
    check("[redacted]" in target.read_text(), "a rewind writes the redacted copy into the real file", target.read_text())

    copies = [str(c) for c in sorted((config / "file-history" / sid).glob("*")) if c.is_file()]
    restored = subprocess.run([*terminal, "--answer", "Recovery code: ", code, "--answer", "Keep which?", "", "--",
                               *script, "--restore", *copies], env=scrub_env, capture_output=True, text=True)
    check(restored.returncode == 0, "the copies are restored with the recovery code", restored.stdout)

    subprocess.run(rewind, cwd=work, env=env, capture_output=True, stdin=subprocess.DEVNULL)
    check(target.read_text() == original, "a second rewind gives back the original file, byte for byte",
          repr(target.read_text()))
finally:
    # The restored copies hold the token again: redact them.
    if "sid" in globals():
        subprocess.run([*script, "--apply", "--ended", sid], env=scrub_env, capture_output=True)
    shutil.rmtree(work)
sys.exit(1 if fails else print("all passed"))
EOF
