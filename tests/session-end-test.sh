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
ls -l "$tmp/log" 2> /dev/null | cut -c1-10 > "$tmp/mode-at-run"
exit \${FAKE_EXIT:-0}
EOF
chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" SCRUBSCRIPT_HOOK_LOG="$tmp/log" SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json"
export SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS CLAUDECODE
# As a user who set up backups: without a backup key no scrub rewrites a file.
mkdir -p "$tmp/config/scrubscript"
age-keygen 2> /dev/null | age-keygen -y > "$tmp/config/scrubscript/backup-recipients.txt"
# Ends in this run's process id: a suite running beside this one must not hold a
# session of the same name, or each sees the other's as in use.
sid=$(printf '11111111-2222-4333-8444-%012d' "$$")
mkdir -p "$tmp/projects/-x" && : > "$tmp/projects/-x/$sid.jsonl"
tp="$tmp/projects/-x/$sid.jsonl"

run() { rm -f "$tmp/args"; printf '%s' "$1" | "$here/scrubscript.py" --session-end; echo $?; }
# The payload for an end of $sid with the given reason. Built here and passed as a
# variable: bash 3.2, the bash macOS ships, misreads \" inside "$(...)".
payload() { printf '{"session_id":"%s","reason":"%s","transcript_path":"%s"}' "$sid" "$1" "$tp"; }
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

p=$(payload prompt_input_exit)
[ "$(run "$p")" = 0 ] && ok "exits 0" || bad "exits 0"
if grep -qx -- '--on-active=5s' "$tmp/args" && grep -qx -- '--timer-property=AccuracySec=1s' "$tmp/args" && grep -qx -- 'MemoryMax=2G' "$tmp/args" \
    && grep -qx -- '--setenv=HOME' "$tmp/args" && grep -qx -- '--setenv=XDG_CONFIG_HOME' "$tmp/args" \
    && grep -qx -- "--setenv=SCRUBSCRIPT_PROJECTS=$tmp/projects" "$tmp/args" \
    && grep -qx -- "--unit=scrubscript-$sid" "$tmp/args" \
    && [ "$(tail -4 "$tmp/args" | tr '\n' ' ')" = "$here/scrubscript.py --apply --ended $sid " ]; then
    ok "schedules a delayed, capped --apply --ended for the session"
else bad "schedules a delayed, capped --apply --ended for the session: $(tr '\n' ' ' < "$tmp/args")"; fi
grep -q "reason=prompt_input_exit session=$sid: scrub scheduled in 5 s" "$tmp/log" && ok "logs the end" || bad "logs the end"
# The log names sessions and paths, so only its owner reads it. The unit appends to the
# file systemd-run is given, and creates it under its own umask if it is not there yet.
mode() { ls -l "$1" | cut -c1-10; }
[ "$(mode "$tmp/log")" = "-rw-------" ] && [ "$(cat "$tmp/mode-at-run")" = "-rw-------" ] \
    && ok "the log is created owner-only, before the unit that appends to it" \
    || bad "the log is created owner-only, before the unit that appends to it: $(mode "$tmp/log"), $(cat "$tmp/mode-at-run") at systemd-run"
chmod 644 "$tmp/log"
run "$p" > /dev/null
[ "$(mode "$tmp/log")" = "-rw-------" ] && ok "a log readable by others is made owner-only" \
    || bad "a log readable by others is made owner-only: $(mode "$tmp/log")"

for input in '{"session_id":"../../etc"}' '{}' '[]' 'not json' '' "{\"session_id\":\"$sid\",\"transcript_path\":\"$tmp/none.jsonl\"}"; do
    [ "$(run "$input")" = 0 ] && [ ! -e "$tmp/args" ] && ok "nothing scheduled for: ${input:-empty input}" \
        || bad "nothing scheduled for: ${input:-empty input}"
done

p=$(payload clear)
[ "$(FAKE_EXIT=1 run "$p")" = 0 ] \
    && grep -q "reason=clear session=$sid: not scheduled" "$tmp/log" && ok "systemd-run failure logged, exit 0" \
    || bad "systemd-run failure logged, exit 0"

p=$(payload other)
[ "$(SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" run "$p")" = 0 ] \
    && [ ! -e "$tmp/args" ] && grep -q "reason=other session=$sid: not scheduled (gitleaks is not installed)" "$tmp/log" \
    && ok "no gitleaks: nothing scheduled, logged, exit 0" || bad "no gitleaks: nothing scheduled, logged, exit 0"
# Stands for a gitleaks older than 8.19, which has no dir command, and counts its runs:
# the hook has about a second and a half, so it asks the question once.
printf '#!/bin/sh\necho run >> "%s"\necho "Error: unknown command \\"$1\\" for \\"gitleaks\\"" >&2\nexit 1\n' "$tmp/old-runs" > "$tmp/old-gitleaks"
chmod +x "$tmp/old-gitleaks"
[ "$(SCRUBSCRIPT_GITLEAKS="$tmp/old-gitleaks" run "$p")" = 0 ] \
    && [ ! -e "$tmp/args" ] && grep -q "reason=other session=$sid: not scheduled (gitleaks is older than 8.19.1)" "$tmp/log" \
    && [ "$(wc -l < "$tmp/old-runs")" -eq 1 ] \
    && ok "a gitleaks older than 8.19.1: nothing scheduled, logged, asked once" \
    || bad "a gitleaks older than 8.19.1: nothing scheduled, logged, asked once: $(cat "$tmp/old-runs" 2> /dev/null | wc -l) run(s)"

# No user manager: the scrub runs from a detached process. The token is joined from
# two pieces so this file holds no credential-shaped literal.
token="gh""p_R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"
printf '{"m":"token %s"}\n' "$token" > "$tp"
export FAKE_PROBE_EXIT=1 SCRUBSCRIPT_DELAY_SECONDS=3
: > "$tmp/log"
p=$(payload logout)
first=$(run "$p")
second=$(run "$p")
if [ "$first$second" = 00 ] && [ ! -e "$tmp/args" ] && [ -s "$tmp/state/pending/$sid" ] \
    && [ "$(grep -c 'scrub scheduled in 3 s (detached process)' "$tmp/log")" = 1 ] \
    && grep -q 'not scheduled (one is already pending)' "$tmp/log"; then
    ok "no user manager: one detached scrub per session"
else bad "no user manager: one detached scrub per session: $(cat "$tmp/log")"; fi
if grep -qF "$token" "$tp"; then ok "the scrub waits out the delay"; else bad "the scrub waits out the delay"; fi
for _ in $(seq 40); do grep -qF "$token" "$tp" || break; sleep 0.5; done
if grep -qF '"token [redacted]"' "$tp" && [ ! -e "$tmp/state/pending/$sid" ]; then
    ok "the detached scrub redacts the session and clears its lock"
else bad "the detached scrub redacts the session and clears its lock: $(cat "$tmp/log")"; fi

[ $fail = 0 ] && echo "all passed" || exit 1
