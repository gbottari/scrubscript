#!/usr/bin/env bash
# Tests the backups live redaction keeps, through `--filter --live <transcript>`, the
# way hooks/live.ts runs it. What it replaces is kept encrypted, filed with the
# transcript, and holds nothing readable. A restore finds each piece by its marker, in the
# transcript as a message and as a tool's record, and in an over-long output file
# beside it, puts the token back in all three, and offers to keep it; a kept value is
# never replaced again. Without a backup key, without age, with a key age cannot use or
# with no transcript, live redaction replaces nothing and says why. Plain --filter
# keeps no backup.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/claude/projects/-x" "$tmp/registry"
printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/systemd-run" && chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" CLAUDE_CONFIG_DIR="$tmp/claude" SCRUBSCRIPT_HOOK_LOG="$tmp/log"
export SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json" SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS SCRUBSCRIPT_QUIET_MINUTES CLAUDECODE
choice="$tmp/config/scrubscript"
backups="$tmp/state/backups"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
at_terminal() { python3 "$here/tests/at-terminal.py" "$@"; }
# Made at run time, so this file holds no credential-shaped literal.
fresh() { python3 -c 'import hashlib, os; print("gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36])'; }
sid=11111111-2222-4333-8444-555555555555
transcript="$tmp/claude/projects/-x/$sid.jsonl"
long="$tmp/claude/projects/-x/$sid/tool-results/long.txt"
mkdir -p "$(dirname "$long")"
live() { "$here/scrubscript.py" --filter --live "$transcript"; }

# Not set up: the text is not printed, so live.ts passes it on unchanged, and the
# reason names --setup.
token=$(fresh)
rc=0; out=$(printf 'token %s\n' "$token" | live 2> "$tmp/nosetup.err") || rc=$?
[ $rc = 4 ] && [ -z "$out" ] && grep -q -- '--setup' "$tmp/nosetup.err" && [ ! -e "$backups" ] \
    && ok "not set up: nothing is replaced, and the reason names --setup" || bad "not set up: nothing is replaced: exit $rc $out $(cat "$tmp/nosetup.err")"
out=$(printf 'token %s\n' "$token" | "$here/scrubscript.py" --filter)
[ "$out" = "token [redacted]" ] && [ ! -e "$backups" ] && ok "plain --filter still redacts, and keeps no backup" \
    || bad "plain --filter still redacts, and keeps no backup: $out"

code=$(at_terminal --answer 'Press Enter' '' -- "$here/scrubscript.py" --setup 2>&1 | grep -o 'AGE-SECRET-KEY-1[0-9A-Z]*' | head -1)
[ -n "$code" ] || bad "setup shows a recovery code"

# No age, a key age cannot use, no transcript: nothing is replaced.
rc=0; out=$(printf 'token %s\n' "$token" | SCRUBSCRIPT_AGE="$tmp/no-age" live 2> /dev/null) || rc=$?
[ $rc = 4 ] && [ -z "$out" ] && ok "no age: nothing is replaced" || bad "no age: nothing is replaced: exit $rc $out"
cp "$choice/backup-recipients.txt" "$tmp/good"; printf 'age1notakey\n' > "$choice/backup-recipients.txt"
rc=0; out=$(printf 'token %s\n' "$token" | live 2> "$tmp/badkey.err") || rc=$?
[ $rc = 4 ] && [ -z "$out" ] && [ -z "$(ls "$backups" 2> /dev/null)" ] && ok "a key age cannot use: nothing is replaced, and no backup is left" \
    || bad "a key age cannot use: nothing is replaced: exit $rc $out $(cat "$tmp/badkey.err")"
cp "$tmp/good" "$choice/backup-recipients.txt"
rc=0; out=$(printf 'token %s\n' "$token" | "$here/scrubscript.py" --filter --live '' 2> /dev/null) || rc=$?
[ $rc = 4 ] && [ -z "$out" ] && ok "no transcript: nothing is replaced" || bad "no transcript: nothing is replaced: exit $rc $out"

# Set up: three pieces filtered the way live.ts filters them. A message's text, which
# Claude Code then writes JSON-escaped; a tool's record, which is JSON text already;
# and an over-long output, written to its own file.
t1=$(fresh); t2=$(fresh); t3=$(fresh)
# Kept in files, not variables, so the text is stored byte for byte as it came out.
printf 'line one\n"quoted" GITHUB_TOKEN=%s and more\n' "$t1" | live > "$tmp/said"
# Compact, as JSON.stringify writes it.
python3 -c 'import json, sys; sys.stdout.write(json.dumps({"stdout": "export GITHUB_TOKEN=" + sys.argv[1] + "\n", "stderr": ""}, separators=(",", ":")))' "$t2" \
    | "$here/scrubscript.py" --filter --live "$transcript" --json > "$tmp/record"
for _ in 1 2 3; do printf 'filler GITHUB_TOKEN=%s filler\n' "$t3"; done | live > "$long"
python3 - "$transcript" "$tmp/said" "$tmp/record" <<'EOF'
import json, sys
path, said, record = sys.argv[1], open(sys.argv[2]).read(), open(sys.argv[3]).read()
with open(path, "w") as f:
    f.write(json.dumps({"type": "user", "message": {"content": [{"type": "text", "text": said}]}}, ensure_ascii=False, separators=(",", ":")) + "\n")
    f.write(json.dumps({"type": "user", "toolUseResult": json.loads(record)}, separators=(",", ":")) + "\n")
EOF
if ! grep -qF -e "$t1" -e "$t2" -e "$t3" "$transcript" "$long" && [ "$(grep -cE '\[redacted:[0-9a-f]{12}\]' "$long")" = 3 ] \
    && [ "$(ls "$backups"/*.live.*.age | wc -l)" -eq 3 ]; then ok "each piece is redacted, with one live backup each"
else bad "each piece is redacted, with one live backup each: $(ls "$backups")"; fi
readable=0
for f in "$backups"/*; do grep -qF -e "$t1" -e "$t2" -e "$t3" -e 'GITHUB_TOKEN' -e 'filler' "$f" && readable=1; done
[ $readable = 0 ] && ok "no live backup holds anything readable" || bad "no live backup holds anything readable"
grep -qx "$transcript" "$backups"/*.path && ok "the live backups are filed with the transcript" || bad "the live backups are filed with the transcript"

# The restore puts each token back where it stands and offers to keep it.
at_terminal --answer 'Recovery code: ' "$code" --answer 'Keep which?' '1' \
    -- "$here/scrubscript.py" --restore "$transcript" > "$tmp/restore.out" 2>&1
if grep -qF "$t1" "$transcript" && grep -qF "$t2" "$transcript" && [ "$(grep -cF "$t3" "$long")" = 3 ] \
    && python3 -c 'import json, sys
for line in open(sys.argv[1]): json.loads(line)' "$transcript"; then ok "a restore puts every token back, and every line still parses"
else bad "a restore puts every token back, and every line still parses: $(cat "$tmp/restore.out")"; fi
grep -qE '1  github-pat +ghp_\.\.\.' "$tmp/restore.out" && ! grep -qF -e "$t1" -e "$t2" -e "$t3" "$tmp/restore.out" \
    && ok "the restore lists the values by rule and first four characters, and prints none" || bad "the restore lists the values: $(cat "$tmp/restore.out")"
[ -z "$(ls "$backups"/*.live.*.age 2> /dev/null)" ] && ok "the live backups put back are removed" || bad "the live backups put back are removed: $(ls "$backups")"

# The value kept is passed by live redaction from now on; the others are still replaced.
kept=$(python3 - "$choice/kept.jsonl" "$t1" "$t2" "$t3" <<'EOF'
import hashlib, json, sys
digests = {json.loads(l)["sha256"] for l in open(sys.argv[1]) if not l.startswith("#")}
print(next(t for t in sys.argv[2:] if hashlib.sha256(t.encode()).hexdigest() in digests))
EOF
)
out=$(printf 'token %s\n' "$kept" | live)
[ "$out" = "token $kept" ] && ok "a kept value is not replaced by live redaction again" || bad "a kept value is not replaced by live redaction again"
other=$(fresh)
out=$(printf 'token %s\n' "$other" | live)
case "$out" in "token [redacted:"????????????"]") ok "another value still is" ;; *) bad "another value still is: $out" ;; esac

# Two different tokens in identical text each come back in their own place.
same=22222222-2222-4333-8444-555555555555
twin="$tmp/claude/projects/-x/$same.jsonl"
a=$(fresh); b=$(fresh); c=$(fresh)
for value in "$a" "$b"; do
    printf 'GITHUB_TOKEN=%s' "$value" | "$here/scrubscript.py" --filter --live "$twin" > "$tmp/piece"
    python3 -c 'import json, sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$tmp/piece" >> "$twin"
done
printf 'a line of its own GITHUB_TOKEN=%s and its tail' "$c" | "$here/scrubscript.py" --filter --live "$twin" > "$tmp/piece"
python3 -c 'import json, sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$tmp/piece" >> "$twin"
at_terminal --answer 'Recovery code: ' "$code" --answer 'Keep which?' '' \
    -- "$here/scrubscript.py" --restore "$twin" > "$tmp/twin.out" 2>&1
if [ "$(sed -n 1p "$twin" | grep -cF "$a")" = 1 ] && [ "$(sed -n 2p "$twin" | grep -cF "$b")" = 1 ] \
    && ! sed -n 1p "$twin" | grep -qF "$b" && ! sed -n 2p "$twin" | grep -qF "$a"; then
    ok "two tokens in identical text each come back in their own place"
else bad "two tokens in identical text each come back in their own place: $(cat "$tmp/twin.out")"; fi
grep -qF "$c" "$twin" && ok "a piece with text of its own is put back too" || bad "a piece with text of its own is put back too: $(cat "$tmp/twin.out")"
[ -z "$(ls "$backups"/*.unplaced 2> /dev/null)" ] && ok "no backup is left unplaced" || bad "no backup is left unplaced: $(ls "$backups")"
[ "$(grep -cE '^ +[0-9]+  github-pat' "$tmp/twin.out")" = 3 ] && ok "and each value is offered to keep" || bad "and each value is offered to keep: $(cat "$tmp/twin.out")"
rm -f "$twin"

# A tool's record holding a double-quoted value only generic-api-key finds, whose quotes
# the record stores as \": it becomes a marker with a backup, and a restore puts the
# record back as it was.
quoted="$tmp/claude/projects/-x/33333333-2222-4333-8444-555555555555.jsonl"
# Letters and digits by turns, so it holds none of generic-api-key's stopwords.
generic=$(python3 -c 'import os, random, string; r = random.Random(os.urandom(8)); print("".join(r.choice(string.ascii_letters) + r.choice(string.digits) for _ in range(20)))')
python3 -c 'import json, sys; sys.stdout.write(json.dumps({"stdout": "DEPLOY_API_KEY = \"" + sys.argv[1] + "\"\n", "stderr": ""}, separators=(",", ":")))' "$generic" > "$tmp/quoted.in"
"$here/scrubscript.py" --filter --live "$quoted" --json < "$tmp/quoted.in" > "$tmp/quoted.out" 2> /dev/null
python3 -c 'import json, sys; print(json.dumps({"type": "user", "toolUseResult": json.loads(open(sys.argv[1]).read())}, separators=(",", ":")))' "$tmp/quoted.out" > "$quoted"
if ! grep -qF "$generic" "$quoted" && grep -qE 'DEPLOY_API_KEY = \\"\[redacted:[0-9a-f]{12}\]\\"' "$quoted" \
    && grep -qx "$quoted" "$backups"/*.path; then ok "a double-quoted generic value in a tool's record is replaced, with a live backup"
else bad "a double-quoted generic value in a tool's record is replaced, with a live backup: $(cat "$tmp/quoted.out")"; fi
at_terminal --answer 'Recovery code: ' "$code" --answer 'Keep which?' '' \
    -- "$here/scrubscript.py" --restore "$quoted" > "$tmp/quoted-restore.out" 2>&1
python3 -c 'import json, sys; print(json.dumps({"type": "user", "toolUseResult": json.loads(open(sys.argv[1]).read())}, separators=(",", ":")))' "$tmp/quoted.in" > "$tmp/quoted.want"
cmp -s "$quoted" "$tmp/quoted.want" && ok "and a restore puts the record back byte for byte" \
    || bad "and a restore puts the record back byte for byte: $(cat "$tmp/quoted-restore.out")"
rm -f "$quoted"

# The sweep removes the live backups once the transcript is gone.
rm -rf "$transcript" "$tmp/claude/projects/-x/$sid"
# Past the hour a live backup waits for a transcript that has not appeared yet.
python3 -c 'import glob, os, sys, time
t = time.time() - 7200
for path in glob.glob(sys.argv[1] + "/*.age"): os.utime(path, (t, t))' "$backups"
"$here/scrubscript.py" --sweep > /dev/null 2>&1
[ -z "$(ls "$backups" 2> /dev/null)" ] && ok "the sweep removes the live backups of a transcript that is gone" \
    || bad "the sweep removes the live backups of a transcript that is gone: $(ls "$backups")"

[ $fail = 0 ] && echo "all passed" || exit 1
