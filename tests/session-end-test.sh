#!/usr/bin/env bash
# Tests session-end.sh with a fake systemd-run: a session end schedules a
# delayed, memory-capped --apply --ended for that id; bad or missing input schedules
# nothing; a systemd-run failure is logged; the hook always exits 0.
set -u
here=$(cd "$(dirname "$0")" && pwd); fail=0
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat > "$tmp/bin/systemd-run" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > "$tmp/args"
exit \${FAKE_EXIT:-0}
EOF
chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" SCRUBSCRIPT_HOOK_LOG="$tmp/log" SCRUBSCRIPT_BIN=/x/scrubscript
sid=11111111-2222-4333-8444-555555555555
mkdir -p "$tmp/projects/-x" && : > "$tmp/projects/-x/$sid.jsonl"
tp="$tmp/projects/-x/$sid.jsonl"

run() { rm -f "$tmp/args"; printf '%s' "$1" | "$here/../hooks/session-end.sh"; echo $?; }
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

[ "$(run "{\"session_id\":\"$sid\",\"reason\":\"prompt_input_exit\",\"transcript_path\":\"$tp\"}")" = 0 ] && ok "exits 0" || bad "exits 0"
# --setenv=HOME: a unit gets the user manager's HOME, so a second Claude Code install
# with its own HOME would scrub this install's sessions instead of its own.
if grep -qx -- '--on-active=15m' "$tmp/args" && grep -qx -- 'MemoryMax=2G' "$tmp/args" \
    && grep -qx -- '--setenv=HOME' "$tmp/args" \
    && grep -qx -- "--setenv=SCRUBSCRIPT_PROJECTS=$tmp/projects" "$tmp/args" \
    && grep -qx -- "--unit=scrubscript-$sid" "$tmp/args" \
    && [ "$(tail -4 "$tmp/args" | tr '\n' ' ')" = "/x/scrubscript --apply --ended $sid " ]; then
    ok "schedules a delayed, capped --apply --ended for the session"
else bad "schedules a delayed, capped --apply --ended for the session: $(tr '\n' ' ' < "$tmp/args")"; fi
grep -q "reason=prompt_input_exit session=$sid: scrub scheduled" "$tmp/log" && ok "logs the end" || bad "logs the end"

for input in '{"session_id":"../../etc"}' '{}' 'not json' '' "{\"session_id\":\"$sid\",\"transcript_path\":\"$tmp/none.jsonl\"}"; do
    [ "$(run "$input")" = 0 ] && [ ! -e "$tmp/args" ] && ok "nothing scheduled for: ${input:-empty input}" \
        || bad "nothing scheduled for: ${input:-empty input}"
done

[ "$(FAKE_EXIT=1 run "{\"session_id\":\"$sid\",\"reason\":\"clear\",\"transcript_path\":\"$tp\"}")" = 0 ] \
    && grep -q "reason=clear session=$sid: not scheduled" "$tmp/log" && ok "systemd-run failure logged, exit 0" \
    || bad "systemd-run failure logged, exit 0"

[ $fail = 0 ] && echo "all passed" || exit 1
