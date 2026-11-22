#!/usr/bin/env bash
# Runs one real Claude Code session with the plugin loaded and checks what the two
# hooks did to it. With backups not set up the session is left as it is; --setup then
# scrubs it. It needs `claude` and age on PATH and no login: the hooks run, and the
# prompt reaches the transcript, before the session finds out it has none. The config
# folder and scrubscript's state are temporary, so nothing of yours is touched.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
command -v claude > /dev/null || { echo "claude is not on PATH"; exit 1; }
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
export CLAUDE_CONFIG_DIR="$tmp/config" SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json"
export SCRUBSCRIPT_HOOK_LOG="$tmp/state/hooks.log" SCRUBSCRIPT_DELAY_SECONDS=2 XDG_CONFIG_HOME="$tmp/xdg"
# With a credential in the environment the session would log in and spend money.
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS SCRUBSCRIPT_REGISTRY
# A session started from inside another one saves no transcript, so its marks are dropped.
# shellcheck disable=SC2046  # one name per word, by construction
unset CLAUDECODE $(env | sed -n 's/^\(CLAUDE_CODE_[A-Z_]*\)=.*/\1/p')

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# The token is joined from two pieces so this file holds no credential-shaped literal.
token="gh""p_R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"

mkdir -p "$tmp/work" && cd "$tmp/work" || exit 1
claude -p "A fake token for a redaction test: $token. Reply with the single word ok." --plugin-dir "$here" \
    < /dev/null > "$tmp/claude.out" 2>&1
transcript=$(find "$tmp/config/projects" -name '*.jsonl' 2> /dev/null | head -1)
if [ -n "$transcript" ]; then ok "the session wrote a transcript"
else bad "the session wrote a transcript: $(cat "$tmp/claude.out")"; echo "nothing more to check"; exit 1; fi
sid=$(basename "$transcript" .jsonl)

case "$(cat "$tmp/state/started/$sid" 2> /dev/null)" in
    ''|*[!0-9]*) bad "the SessionStart hook recorded the session's process: $(ls "$tmp/state/started" 2>&1)" ;;
    *) ok "the SessionStart hook recorded the session's process" ;;
esac
grep -q "SessionEnd reason=.* session=$sid: not scheduled (backups not set up)" "$tmp/state/hooks.log" 2> /dev/null \
    && ok "with backups not set up, the SessionEnd hook scheduled nothing" \
    || bad "with backups not set up, the SessionEnd hook scheduled nothing: $(cat "$tmp/state/hooks.log" 2>&1)"
sleep 4
grep -qF "$token" "$transcript" && ok "and the transcript is left as it was" || bad "and the transcript is left as it was"

# Setup, at a terminal, scrubs the session that ended before it ran. Its output holds
# the recovery code, so it goes to no file.
said=$(python3 "$here/tests/at-terminal.py" --answer 'Press Enter' '' -- "$here/scrubscript.py" --setup 2>&1)
if ! grep -qF "$token" "$transcript" && grep -qF '[redacted]' "$transcript"; then ok "setup redacts the token from the transcript"
else bad "setup redacts the token from the transcript: $(printf '%s' "$said" | grep -v SECRET; cat "$tmp/state/hooks.log" 2>&1)"; fi
python3 -c 'import json, sys
for line in open(sys.argv[1]): json.loads(line)' "$transcript" && ok "every line still parses" || bad "every line still parses"

[ $fail = 0 ] && echo "all passed" || exit 1
