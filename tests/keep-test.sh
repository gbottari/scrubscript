#!/usr/bin/env bash
# Tests keeping a restored value. A restore lists the restored values by rule and first
# four characters and keeps only those picked. The next sweep redacts a restored value
# that was not kept, with a new backup, and leaves a kept one; --filter passes a kept
# value too. The kept list holds no value, and removing an entry has the value
# redacted again.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/claude/projects/-x" "$tmp/registry"
# No user manager, so each scrub runs in the foreground with no memory cap.
printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/systemd-run" && chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" CLAUDE_CONFIG_DIR="$tmp/claude" SCRUBSCRIPT_HOOK_LOG="$tmp/log"
export SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json" SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS SCRUBSCRIPT_QUIET_MINUTES CLAUDECODE
kept="$tmp/config/scrubscript/kept.jsonl"
choice="$tmp/config/scrubscript"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
at_terminal() { python3 "$here/tests/at-terminal.py" "$@"; }
code=$(at_terminal --answer 'Press Enter' '' -- "$here/scrubscript.py" --setup 2>&1 | grep -o 'AGE-SECRET-KEY-1[0-9A-Z]*' | head -1)
[ -n "$code" ] || bad "setup shows a recovery code"

# A transcript holding a token and a build hash that the generic rule reads as a key.
# Both are made at run time, so this file holds no credential-shaped literal.
# Ends in this run's process id: a suite running beside this one must not hold a
# session of the same name, or each sees the other's as in use.
sid=$(printf '11111111-2222-4333-8444-%012d' "$$")
transcript="$tmp/claude/projects/-x/$sid.jsonl"
token=$(python3 -c 'import hashlib, os; print("gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36])')
# A random hex value, redrawn until it and its first 32 characters clear the entropy
# gitleaks' generic rule asks for (3.5 bits a character), so every run finds them.
hex40() { python3 -c 'import collections, hashlib, math, os
def bits(s): return -sum(n / len(s) * math.log2(n / len(s)) for n in collections.Counter(s).values())
while True:
    h = hashlib.sha1(os.urandom(8)).hexdigest()
    if min(bits(h), bits(h[:32])) > 3.7: break
print(h)'; }
hash=$(hex40)
printf '{"m":"token %s"}\n{"m":"build_hash_key = %s"}\n' "$token" "$hash" > "$transcript"
"$here/scrubscript.py" --apply --ended "$sid" > "$tmp/scrub.out" 2>&1
! grep -qF -e "$token" -e "$hash" "$transcript" && ok "the scrub redacts the token and the hash" \
    || bad "the scrub redacts the token and the hash: $(cat "$tmp/scrub.out")"

# The restore lists both values, the hash first by its rule's name, and the user keeps
# it. While the prompt waits, a sweep runs, as one started by a session start could,
# and so does a scrub of the session by its id, the way a sweep reaches a session that
# just ended: neither may redact the restored values before the choice is made.
at_terminal --answer 'Recovery code: ' "$code" --run 'Keep which?' "$here/scrubscript.py --sweep" \
    --run 'Keep which?' "$here/scrubscript.py --apply --ended $sid > $tmp/during.out 2>&1" --answer 'Keep which?' '1' \
    -- "$here/scrubscript.py" --restore "$transcript" > "$tmp/restore.out" 2>&1
if grep -qE "1  generic-api-key +${hash:0:4}\.\.\." "$tmp/restore.out" && grep -qE "2  github-pat +ghp_\.\.\." "$tmp/restore.out" \
    && grep -qF "$token" "$transcript" && grep -qF "$hash" "$transcript"; then ok "a restore lists each value by rule and first four characters"
else bad "a restore lists each value by rule and first four characters: $(cat "$tmp/restore.out")"; fi
grep -q "SKIP .*a restore of it is in progress" "$tmp/during.out" && ok "a scrub during the keep prompt leaves the file alone" \
    || bad "a scrub during the keep prompt leaves the file alone: $(cat "$tmp/during.out")"
if python3 - "$kept" "$hash" <<'EOF'
import hashlib, json, sys
entries = [json.loads(l) for l in open(sys.argv[1]) if not l.startswith("#")]
value = sys.argv[2]
assert entries == [{"rule": "generic-api-key", "starts": value[:4], "sha256": hashlib.sha256(value.encode()).hexdigest()}], entries
EOF
then ok "the kept list holds the rule, four characters and a digest"; else bad "the kept list holds the rule, four characters and a digest: $(cat "$kept")"; fi
grep -qF "$hash" "$kept" && bad "the kept list holds no value" || ok "the kept list holds no value"
grep -qF "$token" "$tmp/restore.out" && bad "the restore prints no value" || ok "the restore prints no value"
[ "$(python3 -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$kept")" = 0o600 ] \
    && ok "only the user can read the kept list" || bad "only the user can read the kept list"

# A sweep whose scrub of the restored file fails keeps it queued for the next one.
SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" "$here/scrubscript.py" --sweep > "$tmp/failed-sweep.out" 2>&1
grep -qF "$token" "$transcript" && [ -n "$(ls "$tmp/state/restored" 2> /dev/null)" ] \
    && ok "a failed scrub of a restored file keeps it queued" || bad "a failed scrub of a restored file keeps it queued: $(cat "$tmp/failed-sweep.out")"

# The next sweep, with the session not resumed, redacts the token again with a new
# backup and leaves the hash.
"$here/scrubscript.py" --sweep > "$tmp/sweep.out" 2>&1
if ! grep -qF "$token" "$transcript" && grep -qF "$hash" "$transcript" && [ -n "$(ls "$tmp/state/backups/"*.age 2> /dev/null)" ] \
    && [ -z "$(ls "$tmp/state/restored" 2> /dev/null)" ]; then
    ok "the next sweep redacts a restored token that was not kept, and leaves the kept hash"
else bad "the next sweep redacts a restored token that was not kept, and leaves the kept hash: $(cat "$tmp/sweep.out")"; fi

# Live redaction passes the kept value, and redacts it once its entry is removed.
out=$(printf 'build_hash_key = %s' "$hash" | "$here/scrubscript.py" --filter)
[ "$out" = "build_hash_key = $hash" ] && ok "--filter passes a kept value" || bad "--filter passes a kept value: $out"
python3 -c 'import sys; lines = open(sys.argv[1]).readlines(); open(sys.argv[1], "w").writelines(l for l in lines if l.startswith("#"))' "$kept"
out=$(printf 'build_hash_key = %s' "$hash" | "$here/scrubscript.py" --filter)
[ "$out" = "build_hash_key = [redacted]" ] && ok "--filter redacts it once its entry is removed" || bad "--filter redacts it once its entry is removed: $out"
"$here/scrubscript.py" --apply --ended "$sid" > /dev/null 2>&1
! grep -qF "$hash" "$transcript" && ok "and so does the next scan of a file holding it" || bad "and so does the next scan of a file holding it"

# Without a terminal nothing is asked, and nothing is kept.
at_terminal --answer 'Recovery code: ' "$code" --answer 'Keep which?' '' -- "$here/scrubscript.py" --restore "$transcript" > /dev/null 2>&1
printf '{"m":"later"}\n' >> "$transcript"
age-keygen -o "$tmp/own.key" 2> /dev/null
printf 'build_hash_key = %s\n' "$hash" > "$tmp/own.txt"
cp "$choice/backup-recipients.txt" "$tmp/setup-recipients.txt"
age-keygen -y "$tmp/own.key" > "$choice/backup-recipients.txt"
"$here/scrubscript.py" --apply "$tmp/own.txt" > /dev/null 2>&1
"$here/scrubscript.py" --restore --identity "$tmp/own.key" "$tmp/own.txt" < /dev/null > "$tmp/plain.out" 2>&1
cp "$tmp/setup-recipients.txt" "$choice/backup-recipients.txt"
if grep -q 'redacted again at the next sweep' "$tmp/plain.out" && ! grep -v '^#' "$kept" | grep -q .; then
    ok "a restore without a terminal keeps nothing, and says the values go at the next sweep"
else bad "a restore without a terminal keeps nothing, and says the values go at the next sweep: $(cat "$tmp/plain.out")"; fi

# A kept value is not cut into by another finding: here gitleaks also reports its first
# 32 characters, found in another field, which is redacted there and only there.
long=$(hex40)
python3 -c 'import hashlib, json, sys
open(sys.argv[1], "a").write(json.dumps({"rule": "generic-api-key", "starts": sys.argv[2][:4],
                                         "sha256": hashlib.sha256(sys.argv[2].encode()).hexdigest()}) + "\n")' "$kept" "$long"
line=$(printf '{"m":"build_hash_key = %s", "n":"api_key=%s"}' "$long" "${long:0:32}")
want=$(printf '{"m":"build_hash_key = %s", "n":"api_key=[redacted]"}' "$long")
out=$(printf '%s' "$line" | "$here/scrubscript.py" --filter)
[ "$out" = "$want" ] && ok "--filter leaves a kept value whole when a shorter finding lies inside it" \
    || bad "--filter leaves a kept value whole when a shorter finding lies inside it: $out"
printf '%s\n' "$line" > "$tmp/inside.jsonl"
"$here/scrubscript.py" --apply "$tmp/inside.jsonl" > "$tmp/inside.out" 2>&1
[ "$(cat "$tmp/inside.jsonl")" = "$want" ] && ok "and so does a scrub of a file" \
    || bad "and so does a scrub of a file: $(cat "$tmp/inside.jsonl" "$tmp/inside.out")"

# The same holds for a bare copy of the kept value, which gitleaks does not report.
out=$(printf 'commit %s built\napi_key=%s' "$long" "${long:0:32}" | "$here/scrubscript.py" --filter)
[ "$out" = "$(printf 'commit %s built\napi_key=[redacted]' "$long")" ] \
    && ok "a bare copy of a kept value is left whole too" || bad "a bare copy of a kept value is left whole too: $out"

# And one in double quotes inside a JSON string, where gitleaks reads it only once the
# escapes are undone.
line=$(printf '{"m":"build_hash_key = \\"%s\\""}' "$long")
out=$(printf '%s' "$line" | "$here/scrubscript.py" --filter)
printf '%s\n' "$line" > "$tmp/quoted.jsonl"
"$here/scrubscript.py" --apply "$tmp/quoted.jsonl" > "$tmp/quoted.out" 2>&1
[ "$out" = "$line" ] && [ "$(cat "$tmp/quoted.jsonl")" = "$line" ] && ok "a kept value in escaped quotes is left whole" \
    || bad "a kept value in escaped quotes is left whole: $out $(cat "$tmp/quoted.out")"

# A restore stopped at the keep prompt leaves no mark that would keep scrubs away, and
# still queues the file for the next sweep.
rm -rf "$tmp/state/restored"
printf '{"m":"token %s"}\n' "$token" > "$tmp/stopped.jsonl"
"$here/scrubscript.py" --apply "$tmp/stopped.jsonl" > /dev/null 2>&1
at_terminal --answer 'Recovery code: ' "$code" --answer 'Keep which?' $'\x03' -- "$here/scrubscript.py" --restore "$tmp/stopped.jsonl" > /dev/null 2>&1
if grep -qF "$token" "$tmp/stopped.jsonl" && [ -z "$(ls "$tmp/state/restoring" 2> /dev/null)" ] \
    && [ -n "$(ls "$tmp/state/restored" 2> /dev/null)" ]; then ok "a restore stopped at the keep prompt clears its mark and queues the file"
else bad "a restore stopped at the keep prompt clears its mark and queues the file: $(ls "$tmp/state")"; fi

[ $fail = 0 ] && echo "all passed" || exit 1
