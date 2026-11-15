#!/usr/bin/env bash
# Tests `scrubscript --session-end`, the SessionEnd hook. With a systemd user manager
# (a fake systemd-run here) a session end schedules a delayed, memory-capped
# --apply --ended for that id; bad or missing input schedules nothing; a systemd-run
# failure is logged. Without one, a detached process waits out the delay and scrubs
# the session, and a second end of the same session does not start a second one.
# The hook always exits 0.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
# The probe for a user manager is the --scope call; every other call is a schedule.
cat > "$tmp/bin/systemd-run" <<EOF
#!/bin/sh
case " \$* " in *" --scope "*) exit \${FAKE_PROBE_EXIT:-0} ;; esac
printf '%s\n' "\$@" > "$tmp/args"
exit \${FAKE_EXIT:-0}
EOF
chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" SCRUBSCRIPT_HOOK_LOG="$tmp/log" SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json"
export SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS
sid=11111111-2222-4333-8444-555555555555
mkdir -p "$tmp/projects/-x" && : > "$tmp/projects/-x/$sid.jsonl"
tp="$tmp/projects/-x/$sid.jsonl"

run() { rm -f "$tmp/args"; printf '%s' "$1" | "$here/scrubscript.py" --session-end; echo $?; }
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

[ "$(run "{\"session_id\":\"$sid\",\"reason\":\"prompt_input_exit\",\"transcript_path\":\"$tp\"}")" = 0 ] && ok "exits 0" || bad "exits 0"
if grep -qx -- '--on-active=900s' "$tmp/args" && grep -qx -- 'MemoryMax=2G' "$tmp/args" \
    && grep -qx -- '--setenv=HOME' "$tmp/args" \
    && grep -qx -- "--setenv=SCRUBSCRIPT_PROJECTS=$tmp/projects" "$tmp/args" \
    && grep -qx -- "--unit=scrubscript-$sid" "$tmp/args" \
    && [ "$(tail -4 "$tmp/args" | tr '\n' ' ')" = "$here/scrubscript.py --apply --ended $sid " ]; then
    ok "schedules a delayed, capped --apply --ended for the session"
else bad "schedules a delayed, capped --apply --ended for the session: $(tr '\n' ' ' < "$tmp/args")"; fi
grep -q "reason=prompt_input_exit session=$sid: scrub scheduled in 15 min" "$tmp/log" && ok "logs the end" || bad "logs the end"

for input in '{"session_id":"../../etc"}' '{}' '[]' 'not json' '' "{\"session_id\":\"$sid\",\"transcript_path\":\"$tmp/none.jsonl\"}"; do
    [ "$(run "$input")" = 0 ] && [ ! -e "$tmp/args" ] && ok "nothing scheduled for: ${input:-empty input}" \
        || bad "nothing scheduled for: ${input:-empty input}"
done

[ "$(FAKE_EXIT=1 run "{\"session_id\":\"$sid\",\"reason\":\"clear\",\"transcript_path\":\"$tp\"}")" = 0 ] \
    && grep -q "reason=clear session=$sid: not scheduled" "$tmp/log" && ok "systemd-run failure logged, exit 0" \
    || bad "systemd-run failure logged, exit 0"

[ "$(SCRUBSCRIPT_SCANNER="$tmp/no-scanner" run "{\"session_id\":\"$sid\",\"reason\":\"other\",\"transcript_path\":\"$tp\"}")" = 0 ] \
    && [ ! -e "$tmp/args" ] && grep -q "reason=other session=$sid: not scheduled (no secret scanner is installed)" "$tmp/log" \
    && ok "no scanner: nothing scheduled, logged, exit 0" || bad "no scanner: nothing scheduled, logged, exit 0"

# No user manager: the scrub runs from a detached process. The token is joined from
# two pieces so this file holds no credential-shaped literal.
token="gh""p_R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"
printf '{"m":"token %s"}\n' "$token" > "$tp"
python3 -c 'import os, sys, time; old = time.time() - 3600; os.utime(sys.argv[1], (old, old))' "$tp"
export FAKE_PROBE_EXIT=1 SCRUBSCRIPT_DELAY_MINUTES=0.05 SCRUBSCRIPT_ENDED_QUIET_MINUTES=0
: > "$tmp/log"
first=$(run "{\"session_id\":\"$sid\",\"reason\":\"logout\",\"transcript_path\":\"$tp\"}")
second=$(run "{\"session_id\":\"$sid\",\"reason\":\"logout\",\"transcript_path\":\"$tp\"}")
if [ "$first$second" = 00 ] && [ ! -e "$tmp/args" ] && [ -s "$tmp/state/pending/$sid" ] \
    && [ "$(grep -c 'scrub scheduled in 0.05 min (detached process)' "$tmp/log")" = 1 ] \
    && grep -q 'not scheduled (one is already pending)' "$tmp/log"; then
    ok "no user manager: one detached scrub per session"
else bad "no user manager: one detached scrub per session: $(cat "$tmp/log")"; fi
if grep -qF "$token" "$tp"; then ok "the scrub waits out the delay"; else bad "the scrub waits out the delay"; fi
for _ in $(seq 40); do grep -qF "$token" "$tp" || break; sleep 0.5; done
if grep -qF '"token [redacted]"' "$tp" && [ ! -e "$tmp/state/pending/$sid" ]; then
    ok "the detached scrub redacts the session and clears its lock"
else bad "the detached scrub redacts the session and clears its lock: $(cat "$tmp/log")"; fi

[ $fail = 0 ] && echo "all passed" || exit 1
