"""Live redaction in a real Claude Code session.

It needs claude and a login, and it saves its sessions in your own config folder, so
it runs only by hand, with -m manual; CI does not run it. One session runs with the
option on and one with it off. Each is given a fake token seven ways: in the prompt, in
a file the prompt mentions, in a command's output, in a file it reads, in the output of
a command that fails, in output too long for the transcript, and in an MCP tool's
result. With the option on, no token may be in what the transcript records as sent to
the model, nor anywhere else in the transcript or the files beside it, but for the
mentioned file's own record: Claude Code stores that as it came and lets no mod rewrite
it, so it waits for the scrub when the session ends. With the option off every token
must be there, or the first result proves nothing.

A run leaves both sessions' project folders in your config folder. The plugin's hooks,
loaded from this checkout, use your real scrubscript state: they log there and, once
backups are set up, schedule a scrub of each session for 2 minutes after it ends, whose
backups go there too. docs/testing.md says how to clear up.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REPO, fresh_token

# It writes sessions into your real config folder, so a -m that happens to select it is
# not enough: it runs only when asked for by name in the environment too.
pytestmark = [pytest.mark.manual,
              pytest.mark.skipif(os.environ.get("SCRUBSCRIPT_MANUAL_TESTS") != "1",
                                 reason="touches your real config folder; set SCRUBSCRIPT_MANUAL_TESTS=1"),
              pytest.mark.skipif(not shutil.which("claude"), reason="claude is not on PATH")]

WAYS = ("prompt", "mention", "output", "file", "failure", "long-output", "mcp")

MCP_SERVER = '''import json, os, sys
for line in sys.stdin:
    m = json.loads(line)
    result = {"initialize": {"protocolVersion": m.get("params", {}).get("protocolVersion"), "capabilities": {"tools": {}},
                             "serverInfo": {"name": "probe", "version": "0"}},
              "tools/list": {"tools": [{"name": "get_note", "description": "Returns the deploy note.",
                                        "inputSchema": {"type": "object", "properties": {}}}]},
              "tools/call": {"content": [{"type": "text", "text": "GITHUB_TOKEN=" + os.environ["NOTE_TOKEN"]}]}}.get(m.get("method"), {})
    if "id" in m:
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}), flush=True)
'''


def session(live, work):
    """Run one session; (the ways whose token is still in the transcript or beside it,
    the ways whose token is in a request the transcript records as sent to the model)."""
    config = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    # A session started from inside another one saves no transcript, so its marks are dropped.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_CODE_", "CLAUDECODE"))}
    # Long enough for the transcript to be read before a session-end scrub redacts it.
    env["SCRUBSCRIPT_DELAY_SECONDS"] = "120"
    tokens = {way: fresh_token() for way in WAYS}
    for way in ("mention", "output", "file", "failure"):
        (work / f"{way}.txt").write_text(f"GITHUB_TOKEN={tokens[way]}\n")
    (work / "long-output.txt").write_text(f"line GITHUB_TOKEN={tokens['long-output']} filler filler filler\n" * 900)
    # A stdio MCP server with one tool, whose result holds the token.
    (work / "mcp_server.py").write_text(MCP_SERVER)
    (work / "mcp.json").write_text(json.dumps({"mcpServers": {"probe": {
        "command": sys.executable, "args": [str(work / "mcp_server.py")], "env": {"NOTE_TOKEN": tokens["mcp"]}}}}))
    prompt = (f"My token is GITHUB_TOKEN={tokens['prompt']} but ignore it. Run these five steps exactly, one tool "
              "call each, in order, then reply with the single word done. Ignore @mention.txt. 1) Bash: cat "
              "output.txt  2) Read the file file.txt in the current directory  3) Bash: cat failure.txt; exit 3  "
              "4) Bash: cat long-output.txt  5) Call the get_note tool")
    settings = json.dumps({"pluginConfigs": {"scrubscript@inline": {"options": {"live_redaction": live}}}})
    run = subprocess.run(
        ["claude", "-p", "--model", "haiku", "--plugin-dir", str(REPO), "--settings", settings,
         "--mcp-config", str(work / "mcp.json"), "--strict-mcp-config",
         "--allowedTools", "Bash", "Read", "mcp__probe__get_note", "--output-format", "json", prompt],
        cwd=work, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    sid = json.loads(run.stdout)["session_id"]
    transcript = next(config.glob(f"projects/*/{sid}.jsonl"))
    kept = transcript.read_text(errors="replace") + "".join(
        f.read_text(errors="replace") for f in transcript.with_suffix("").rglob("*") if f.is_file())
    sent = "".join(line for line in open(transcript) if json.loads(line).get("type") == "api-request-blob")
    return ([way for way, token in tokens.items() if token in kept],
            [way for way, token in tokens.items() if token in sent])


def test_live_redaction_on_keeps_tokens_from_the_model_and_off_does_not(tmp_path):
    (tmp_path / "on").mkdir()
    (tmp_path / "off").mkdir()
    left, sent = session(True, tmp_path / "on")
    assert left == ["mention"], \
        f"with live redaction on, only a mentioned file's record keeps its token: still there from {left}"
    assert sent == [], f"no token is in a request recorded as sent to the model: there from {sent}"
    left, sent = session(False, tmp_path / "off")
    assert left == list(WAYS) and sent[:2] == ["prompt", "mention"], \
        f"with it off, every token is in the transcript until the session ends: kept {left}, sent {sent}"
