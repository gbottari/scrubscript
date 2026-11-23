#!/usr/bin/env bash
# Tests `scrubscript --session-start`, the SessionStart hook, and the `--sweep` it
# starts. The hook notes the session as started, prints nothing, always exits 0, and
# starts at most one sweep per interval however many sessions start together. A sweep
# scrubs a session that ended with no hook run: at once when the process the hook saw
# running it is gone, and otherwise once it is no longer too recent to tell from a live
# one. It leaves at once when another sweep is running.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/projects/-x"
# The probe for a user manager is the --scope call; every other call starts a unit.
cat > "$tmp/bin/systemd-run" <<EOF
#!/bin/sh
case " \$* " in *" --scope "*) exit \${FAKE_PROBE_EXIT:-0} ;; esac
printf '%s\n' "\$@" > "$tmp/args"
exit \${FAKE_EXIT:-0}
EOF
chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" SCRUBSCRIPT_HOOK_LOG="$tmp/log" SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json"
export SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config" SCRUBSCRIPT_PROJECTS="$tmp/projects"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_QUIET_MINUTES SCRUBSCRIPT_SWEEP_MINUTES CLAUDECODE
# As a user who set up backups: without a backup key no scrub rewrites a file.
mkdir -p "$tmp/config/scrubscript"
age-keygen 2> /dev/null | age-keygen -y > "$tmp/config/scrubscript/backup-recipients.txt"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# The token is joined from two pieces so this file holds no credential-shaped literal.
token="gh""p_R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"
sid() { printf '%s-2222-4333-8444-555555555555' "$1"; }
file() { printf '%s/projects/-x/%s.jsonl' "$tmp" "$(sid "$1")"; }
# A session's transcript holding the token, last written that many minutes ago.
session() { printf '{"m":"token %s"}\n' "$token" > "$(file "$1")"; aged "$2" "$(file "$1")"; }
aged() { python3 -c 'import os, sys, time
t = time.time() - 60 * float(sys.argv[1])
for path in sys.argv[2:]: os.utime(path, (t, t))' "$@"; }
leaks() { grep -qF "$token" "$(file "$1")"; }
payload() { printf '{"session_id":"%s","source":"%s","transcript_path":"%s"}' "$(sid "$1")" "$2" "$(file "$1")"; }
# Runs the hook on a payload; prints what the hook printed, then its exit status.
hook() { rm -f "$tmp/args"; printf '%s' "$1" | "$here/scrubscript.py" --session-start; echo "exit=$?"; }

p=$(payload aaaaaaaa startup)
[ "$(hook "$p")" = "exit=0" ] && ok "prints nothing, exits 0" || bad "prints nothing, exits 0"
[ -e "$tmp/state/started/$(sid aaaaaaaa)" ] && ok "notes the session as started" || bad "notes the session as started"
if grep -qx -- '--unit=scrubscript-sweep' "$tmp/args" && grep -qx -- 'MemoryMax=2G' "$tmp/args" \
    && grep -qx -- "--setenv=SCRUBSCRIPT_PROJECTS=$tmp/projects" "$tmp/args" \
    && ! grep -q -- '--on-active' "$tmp/args" \
    && [ "$(tail -2 "$tmp/args" | tr '\n' ' ')" = "$here/scrubscript.py --sweep " ]; then
    ok "starts a capped sweep, with no delay"
else bad "starts a capped sweep, with no delay: $(tr '\n' ' ' < "$tmp/args")"; fi
grep -q "SessionStart source=startup session=$(sid aaaaaaaa): sweep started" "$tmp/log" && ok "logs the sweep" || bad "logs the sweep"

# Under CLAUDE_CONFIG_DIR the registry is in that folder, and the sweep is told so.
(unset SCRUBSCRIPT_REGISTRY; export CLAUDE_CONFIG_DIR="$tmp/cfg" SCRUBSCRIPT_SWEEP_MINUTES=0; hook "$p" > /dev/null)
grep -qx -- "--setenv=SCRUBSCRIPT_REGISTRY=$tmp/cfg/sessions" "$tmp/args" && ok "the registry follows CLAUDE_CONFIG_DIR" \
    || bad "the registry follows CLAUDE_CONFIG_DIR: $(tr '\n' ' ' < "$tmp/args")"
rm -f "$tmp/args"

p=$(payload bbbbbbbb resume)
: > "$tmp/log"
[ "$(hook "$p")" = "exit=0" ] && [ ! -e "$tmp/args" ] && [ ! -s "$tmp/log" ] && [ -e "$tmp/state/started/$(sid bbbbbbbb)" ] \
    && ok "a start inside the interval starts no sweep, and is still noted" \
    || bad "a start inside the interval starts no sweep, and is still noted"

export SCRUBSCRIPT_SWEEP_MINUTES=0
for input in '{"session_id":"../../etc"}' '{}' '[]' 'not json' ''; do
    [ "$(hook "$input")" = "exit=0" ] && [ ! -e "$tmp/state/started/etc" ] && ok "quiet and exit 0 for: ${input:-empty input}" \
        || bad "quiet and exit 0 for: ${input:-empty input}"
done

p=$(payload cccccccc startup)
[ "$(FAKE_EXIT=1 hook "$p")" = "exit=0" ] && grep -q "session=$(sid cccccccc): no sweep (systemd-run failed" "$tmp/log" \
    && ok "systemd-run failure logged, exit 0" || bad "systemd-run failure logged, exit 0"
: > "$tmp/log"
said=$(SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" hook "$p")
[ "${said##*$'\n'}" = "exit=0" ] && [ ! -e "$tmp/args" ] && grep -q "not redacting (gitleaks is not installed)" "$tmp/log" \
    && ok "no gitleaks: no sweep, the reason logged, exit 0" || bad "no gitleaks: no sweep, the reason logged, exit 0: $said $(cat "$tmp/log")"
# Stands for a gitleaks older than 8.19, which has neither the dir nor the stdin command.
printf '#!/bin/sh\necho "Error: unknown command \\"$1\\" for \\"gitleaks\\"" >&2\nexit 1\n' > "$tmp/old-gitleaks"
chmod +x "$tmp/old-gitleaks"
: > "$tmp/log"; rm -f "$tmp/state/waiting-since"
said=$(SCRUBSCRIPT_GITLEAKS="$tmp/old-gitleaks" hook "$p")
[ "${said##*$'\n'}" = "exit=0" ] && [ ! -e "$tmp/args" ] && grep -q "$tmp/old-gitleaks is older than 8.19.1" <<< "$said" \
    && grep -q "not redacting (gitleaks is older than 8.19.1)" "$tmp/log" && [ -e "$tmp/state/waiting-since" ] \
    && ok "a gitleaks older than 8.19.1: named at session start, no sweep, the wait marked" \
    || bad "a gitleaks older than 8.19.1: named at session start, no sweep, the wait marked: $said $(cat "$tmp/log")"

# Stands in for a Claude Code process: it lists itself in the registry as running the
# session, runs the hook, and exits.
cat > "$tmp/claude-stub" <<'STUB'
#!/usr/bin/env bash
printf '{"pid":%s,"sessionId":"%s"}' "$$" "$1" > "$SCRUBSCRIPT_REGISTRY/$$.json"
printf '%s' "$2" | "$3" --session-start
STUB
chmod +x "$tmp/claude-stub"; mkdir -p "$tmp/registry"

# Session 1 ended two hours ago with no hook run. Session 2 was written a minute ago by
# a process that is still there: this script, listed in the registry. Session 3 is as
# old as session 1 and was resumed just now. Session 4 ended before the day the first
# sweep looks back over. Session 6 was written a minute ago, and its process is gone.
session 11111111 120; session 22222222 1; session 33333333 120; session 44444444 4320; session 66666666 1
mkdir -p "$tmp/state/started" && : > "$tmp/state/started/$(sid 33333333)"
printf '{"pid":%s,"sessionId":"%s"}' "$$" "$(sid 22222222)" > "$tmp/registry/$$.json"
p=$(payload 22222222 startup); hook "$p" > /dev/null
p=$(payload 66666666 startup); "$tmp/claude-stub" "$(sid 66666666)" "$p" "$here/scrubscript.py"
[ "$(cat "$tmp/state/started/$(sid 22222222)")" = "$$" ] && [ -s "$tmp/state/started/$(sid 66666666)" ] \
    && ok "records the Claude Code process that runs the session" \
    || bad "records the Claude Code process that runs the session: $(cat "$tmp/state/started/$(sid 22222222)")"

# Eight more sessions start at the same moment, with no user manager: one sweep, run
# by a detached process.
export FAKE_PROBE_EXIT=1 SCRUBSCRIPT_SWEEP_MINUTES=10
rm -f "$tmp/state/sweep-started"
: > "$tmp/log"
for n in 1 2 3 4 5 6 7 8; do
    p=$(payload "0000000$n" startup)
    printf '%s' "$p" | "$here/scrubscript.py" --session-start > "$tmp/out.$n" 2>&1 &
done
wait
for _ in $(seq 60); do ls "$tmp"/state/sweep-*.json > /dev/null 2>&1 && break; sleep 0.5; done
[ "$(grep -c 'sweep started (detached process)' "$tmp/log")" = 1 ] && ! grep -q 'no sweep' "$tmp/log" \
    && ! cat "$tmp"/out.* | grep -q . \
    && [ "$(find "$tmp/state/started" -name '0000000*' | wc -l | tr -d ' ')" = 8 ] \
    && ok "eight sessions starting together start one sweep, and all are noted" \
    || bad "eight sessions starting together start one sweep, and all are noted: $(cat "$tmp/log" "$tmp"/out.*)"
if ! leaks 11111111 && grep -qF '"token [redacted]"' "$(file 11111111)"; then ok "the sweep scrubs a session that ended with no hook run"
else bad "the sweep scrubs a session that ended with no hook run: $(cat "$tmp/log")"; fi
leaks 22222222 && ok "a session written a minute ago is left alone" || bad "a session written a minute ago is left alone"
! leaks 66666666 && ok "a session whose process is gone is scrubbed at once, however recent" \
    || bad "a session whose process is gone is scrubbed at once, however recent: $(cat "$tmp/log")"
leaks 33333333 && ok "an old session resumed a moment ago is left alone" || bad "an old session resumed a moment ago is left alone"
leaks 44444444 && ok "the first sweep looks back a day, not further" || bad "the first sweep looks back a day, not further"

# Outside a sweep too, a session counts as written when it starts; --ended overrides.
"$here/scrubscript.py" --apply "$(sid 33333333)" > "$tmp/started.out" 2>&1
grep -q "SKIP session $(sid 33333333): written or started in the last 60 min" "$tmp/started.out" && leaks 33333333 \
    && ok "a scrub by hand skips a session that just started" || bad "a scrub by hand skips a session that just started: $(cat "$tmp/started.out")"

# An hour later both sessions are quiet and the registry no longer lists session 2, and
# the next sweep comes back to them.
rm -f "$tmp/registry/$$.json"
aged 120 "$(file 22222222)" "$tmp/state/started/$(sid 22222222)" "$tmp/state/started/$(sid 33333333)"
"$here/scrubscript.py" --sweep > "$tmp/sweep2.out" 2>&1; rc=$?
if [ $rc = 0 ] && ! leaks 22222222 && ! leaks 33333333 && [ ! -e "$tmp/state/started/$(sid 33333333)" ] \
    && grep -q 'sweep: 2 session(s) scanned, 0 failed, 0 to look at again' "$tmp/sweep2.out"; then
    ok "the next sweep comes back to the sessions it left, and drops old start notes"
else bad "the next sweep comes back to the sessions it left, and drops old start notes: $(cat "$tmp/sweep2.out")"; fi

# A sweep that finds another one running leaves without touching anything.
session 55555555 0
python3 -c 'import fcntl, sys, time
f = open(sys.argv[1], "a"); fcntl.flock(f, fcntl.LOCK_EX); open(sys.argv[2], "w").close(); time.sleep(4)' \
    "$tmp/state/sweep.lock" "$tmp/held" &
holder=$!
for _ in $(seq 20); do [ -e "$tmp/held" ] && break; sleep 0.2; done
SCRUBSCRIPT_QUIET_MINUTES=0 "$here/scrubscript.py" --sweep > "$tmp/sweep3.out" 2>&1; rc=$?
[ $rc = 0 ] && [ ! -s "$tmp/sweep3.out" ] && leaks 55555555 && ok "a second sweep leaves at once" \
    || bad "a second sweep leaves at once: $(cat "$tmp/sweep3.out")"
wait "$holder"
SCRUBSCRIPT_QUIET_MINUTES=0 "$here/scrubscript.py" --sweep > "$tmp/sweep4.out" 2>&1
! leaks 55555555 && ok "and the sweep after it does the work" || bad "and the sweep after it does the work: $(cat "$tmp/sweep4.out")"

[ $fail = 0 ] && echo "all passed" || exit 1
