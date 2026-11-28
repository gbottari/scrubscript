#!/usr/bin/env bash
# Tests the audit a first-time visitor runs: the package built from this tree, run
# through uvx with a fresh home folder that has no rules, no backup choice and no
# plugin, reports what it would redact, ends with the count, and rewrites nothing.
# Needs uv and gitleaks on PATH.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

uv build --quiet --wheel --out-dir "$tmp/dist" "$here" || { echo "FAIL the package builds"; exit 1; }
wheel=$(ls "$tmp/dist"/*.whl)

home="$tmp/home"
transcript="$home/.claude/projects/-home-visitor/11111111-2222-4333-8444-555555555555.jsonl"
mkdir -p "$(dirname "$transcript")"
# Joined from two pieces so this file holds no credential-shaped literal.
token="gh""p_R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"
printf '{"type":"user","message":{"content":"GITHUB_TOKEN=%s"}}\n' "$token" > "$transcript"
# Older than the quiet period, as a finished session is.
python3 -c 'import os, sys, time; t = time.time() - 7200; os.utime(sys.argv[1], (t, t))' "$transcript"
cp "$transcript" "$tmp/before.jsonl"

# Only the visitor's own environment: nothing set for scrubscript, and no config folder.
# Run from inside the fresh home, as a visitor would: from this checkout, tools that look
# for config in parent folders (mise does) find the real home's files and refuse them.
cd "$home" && HOME="$home" env -u XDG_CONFIG_HOME -u XDG_STATE_HOME -u SCRUBSCRIPT_RULES -u SCRUBSCRIPT_PROJECTS \
    -u SCRUBSCRIPT_STATE -u SCRUBSCRIPT_REGISTRY -u SCRUBSCRIPT_HOOK_LOG -u CLAUDE_CONFIG_DIR -u CLAUDECODE \
    uvx --from "$wheel" scrubscript --all > "$tmp/out" 2> "$tmp/err"
rc=$?
[ $rc = 0 ] && ok "the audit exits 0" || bad "the audit exits 0: exit $rc $(cat "$tmp/out" "$tmp/err")"
if tail -1 "$tmp/out" | grep -qx 'found 1 secret in 1 session: 1 github-pat'; then ok "the audit ends with the count"
else bad "the audit ends with the count: $(cat "$tmp/out")"; fi
cmp -s "$transcript" "$tmp/before.jsonl" && ok "the audit rewrites nothing" || bad "the audit rewrites nothing"
grep -qF "$token" "$tmp/out" "$tmp/err" && bad "the audit prints no secret" || ok "the audit prints no secret"
[ -e "$home/.config/scrubscript" ] && bad "the audit writes no config" || ok "the audit writes no config"

[ $fail = 0 ] && echo "all passed"
exit $fail
