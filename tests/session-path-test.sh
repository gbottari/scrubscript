#!/usr/bin/env bash
# Tests which session a path belongs to. Claude Code names a project's folder after its
# working directory, so that folder can hold the id of another session, as a scratch
# folder does. A process naming that other session must not make this one count as in
# use: a restore, a scrub of the path and the sweep all go on. A process naming this
# session itself still stops them.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); holder=
trap '[ -n "$holder" ] && kill "$holder" 2> /dev/null; rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/registry" "$tmp/config/scrubscript"
printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/systemd-run" && chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" CLAUDE_CONFIG_DIR="$tmp/claude" SCRUBSCRIPT_HOOK_LOG="$tmp/log"
export SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json" SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS SCRUBSCRIPT_QUIET_MINUTES CLAUDECODE
age-keygen -o "$tmp/backup.key" 2> /dev/null
age-keygen -y "$tmp/backup.key" > "$tmp/config/scrubscript/backup-recipients.txt"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# Made at run time, so this file holds no credential-shaped literal.
fresh() { python3 -c 'import hashlib, os; print("gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36])'; }
# Ends in this run's process id, so a suite running beside this one names neither.
other=$(printf 'aaaaaaaa-2222-4333-8444-%012d' "$$")
sid=$(printf 'bbbbbbbb-2222-4333-8444-%012d' "$$")
project="$tmp/claude/projects/-home-someone--cache-$other-scratchpad-work"
transcript="$project/$sid.jsonl"
mkdir -p "$project"
hold() { python3 -c 'import time; time.sleep(120)' --resume "$1" & holder=$!; sleep 0.3; }
unhold() { kill "$holder" 2> /dev/null; wait "$holder" 2> /dev/null; holder=; }

token=$(fresh)
printf '{"m":"GITHUB_TOKEN=%s"}\n' "$token" > "$transcript"
"$here/scrubscript.py" --apply --ended "$sid" > "$tmp/scrub.out" 2>&1
grep -qF "$token" "$transcript" && bad "the scrub redacts the transcript: $(cat "$tmp/scrub.out")"

hold "$other"
rc=0; "$here/scrubscript.py" --restore --identity "$tmp/backup.key" "$transcript" < /dev/null > "$tmp/restore.out" 2>&1 || rc=$?
[ $rc = 0 ] && grep -qF "$token" "$transcript" && ok "a process naming the session in the folder's name does not stop a restore" \
    || bad "a process naming the session in the folder's name does not stop a restore: exit $rc $(cat "$tmp/restore.out")"

# The sweep's queue waits for a session started a moment ago: this one, not the other.
mkdir -p "$tmp/state/started" && : > "$tmp/state/started/$other"
"$here/scrubscript.py" --sweep > "$tmp/sweep.out" 2>&1
! grep -qF "$token" "$transcript" && ok "a session just started under the folder's id does not hold up the sweep" \
    || bad "a session just started under the folder's id does not hold up the sweep: $(cat "$tmp/sweep.out")"
rm -f "$tmp/state/started/$other"

token=$(fresh)
printf '{"m":"GITHUB_TOKEN=%s"}\n' "$token" > "$transcript"
"$here/scrubscript.py" --apply "$transcript" > "$tmp/path.out" 2>&1
! grep -qF "$token" "$transcript" && ok "nor a scrub of the path" || bad "nor a scrub of the path: $(cat "$tmp/path.out")"
unhold

hold "$sid"
rc=0; "$here/scrubscript.py" --restore --identity "$tmp/backup.key" "$transcript" < /dev/null > "$tmp/own.out" 2>&1 || rc=$?
[ $rc = 1 ] && grep -q 'a process still names its session' "$tmp/own.out" && ok "a process naming this session still stops a restore" \
    || bad "a process naming this session still stops a restore: exit $rc $(cat "$tmp/own.out")"
"$here/scrubscript.py" --apply "$transcript" > "$tmp/ownpath.out" 2>&1
grep -q 'a process still names it' "$tmp/ownpath.out" && ok "and a scrub of the path" || bad "and a scrub of the path: $(cat "$tmp/ownpath.out")"
unhold

[ $fail = 0 ] && echo "all passed" || exit 1
