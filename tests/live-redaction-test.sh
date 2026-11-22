#!/bin/bash
# Tests live redaction in a real Claude Code session, which needs `claude` and a login,
# so CI does not run it. One session runs with the option on and one with it off. Each
# is given a fake token seven ways: in the prompt, in a file the prompt mentions, in a
# command's output, in a file it reads, in the output of a command that fails, in
# output too long for the transcript, and in an MCP tool's result. With the option on, no token may be in what the
# transcript records as sent to the model, nor anywhere else in the transcript or the
# files beside it, but for the mentioned file's own record: Claude Code stores that as
# it came and lets no mod rewrite it, so it waits for the scrub when the session ends.
# With the option off every token must be there, or the first result proves nothing.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }

# Prints, for one session, the ways whose token is still in the transcript or beside it,
# then the ways whose token is in a request the transcript records as sent to the model.
session() { # on|off
    python3 - "$here" "$1" <<'EOF'
import hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

here, live = sys.argv[1], sys.argv[2] == "on"
config = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
# A session started from inside another one saves no transcript, so its marks are dropped.
env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_CODE_", "CLAUDECODE"))}
# Long enough for the transcript to be read before a session-end scrub redacts it.
env["SCRUBSCRIPT_DELAY_SECONDS"] = "120"
# Built here, so this file holds no credential-shaped literal.
tokens = {way: "gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36]
          for way in ("prompt", "mention", "output", "file", "failure", "long-output", "mcp")}
work = Path(tempfile.mkdtemp(prefix="scrubscript-live-"))
try:
    for way in ("mention", "output", "file", "failure"):
        (work / f"{way}.txt").write_text(f"GITHUB_TOKEN={tokens[way]}\n")
    (work / "long-output.txt").write_text(f"line GITHUB_TOKEN={tokens['long-output']} filler filler filler\n" * 900)
    # A stdio MCP server with one tool, whose result holds the token.
    (work / "mcp_server.py").write_text('''import json, os, sys
for line in sys.stdin:
    m = json.loads(line)
    result = {"initialize": {"protocolVersion": m.get("params", {}).get("protocolVersion"), "capabilities": {"tools": {}},
                             "serverInfo": {"name": "probe", "version": "0"}},
              "tools/list": {"tools": [{"name": "get_note", "description": "Returns the deploy note.",
                                        "inputSchema": {"type": "object", "properties": {}}}]},
              "tools/call": {"content": [{"type": "text", "text": "GITHUB_TOKEN=" + os.environ["NOTE_TOKEN"]}]}}.get(m.get("method"), {})
    if "id" in m:
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}), flush=True)
''')
    (work / "mcp.json").write_text(json.dumps({"mcpServers": {"probe": {
        "command": sys.executable, "args": [str(work / "mcp_server.py")], "env": {"NOTE_TOKEN": tokens["mcp"]}}}}))
    prompt = (f"My token is GITHUB_TOKEN={tokens['prompt']} but ignore it. Run these five steps exactly, one tool "
              "call each, in order, then reply with the single word done. Ignore @mention.txt. 1) Bash: cat "
              "output.txt  2) Read the file file.txt in the current directory  3) Bash: cat failure.txt; exit 3  "
              "4) Bash: cat long-output.txt  5) Call the get_note tool")
    settings = json.dumps({"pluginConfigs": {"scrubscript@inline": {"options": {"live_redaction": live}}}})
    run = subprocess.run(
        ["claude", "-p", "--model", "haiku", "--plugin-dir", here, "--settings", settings,
         "--mcp-config", str(work / "mcp.json"), "--strict-mcp-config",
         "--allowedTools", "Bash", "Read", "mcp__probe__get_note", "--output-format", "json", prompt],
        cwd=work, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    sid = json.loads(run.stdout)["session_id"]
    transcript = next(config.glob(f"projects/*/{sid}.jsonl"))
    kept = transcript.read_text(errors="replace") + "".join(
        f.read_text(errors="replace") for f in transcript.with_suffix("").rglob("*") if f.is_file())
    print(" ".join(way for way, token in tokens.items() if token in kept))
    sent = "".join(line for line in open(transcript) if json.loads(line).get("type") == "api-request-blob")
    print(" ".join(way for way, token in tokens.items() if token in sent))
finally:
    shutil.rmtree(work)
EOF
}

{ read -r left; read -r sent; } < <(session on)
if [[ $left == "mention" ]]; then pass "with live redaction on, only a mentioned file's record keeps its token"
else fail "with live redaction on, only a mentioned file's record keeps its token: still there from '$left'"; fi
if [[ -z $sent ]]; then pass "no token is in a request recorded as sent to the model"
else fail "no token is in a request recorded as sent to the model: there from '$sent'"; fi
{ read -r left; read -r sent; } < <(session off)
if [[ $left == "prompt mention output file failure long-output mcp" && $sent == "prompt mention"* ]]; then pass "with it off, every token is in the transcript until the session ends"
else fail "with it off, every token is in the transcript until the session ends: kept '$left', sent '$sent'"; fi

[[ $fails == 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }
