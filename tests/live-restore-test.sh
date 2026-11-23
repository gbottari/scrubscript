#!/usr/bin/env bash
# Tests how a restore of live redaction's backups fails and what it leaves behind. A
# restore that stops partway keeps every file it already put back in the queue the next
# sweep redacts from, and keeps the backup for another try. A value that needs JSON
# escaping comes back in the encoding of what holds it: a transcript line still parses
# and reads as the original text, and a later scrub can redact it. A sweep keeps a live
# backup filed before its transcript exists, until the transcript has had time to appear.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/claude/projects/-x" "$tmp/registry" "$tmp/config/scrubscript"
printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/systemd-run" && chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" CLAUDE_CONFIG_DIR="$tmp/claude" SCRUBSCRIPT_HOOK_LOG="$tmp/log"
export SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json" SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
export PYTHONDONTWRITEBYTECODE=1
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS SCRUBSCRIPT_QUIET_MINUTES CLAUDECODE
backups="$tmp/state/backups"
age-keygen -o "$tmp/backup.key" 2> /dev/null
age-keygen -y "$tmp/backup.key" > "$tmp/config/scrubscript/backup-recipients.txt"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# Made at run time, so this file holds no credential-shaped literal.
fresh() { python3 -c 'import hashlib, os; print("gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36])'; }
sid=$(printf '33333333-2222-4333-8444-%012d' "$$")
transcript="$tmp/claude/projects/-x/$sid.jsonl"
long="$tmp/claude/projects/-x/$sid/tool-results/long.txt"
mkdir -p "$(dirname "$long")"
live() { "$here/scrubscript.py" --filter --live "$transcript" "$@"; }
# Stores a filtered piece as a message's text, the way Claude Code writes it.
store() { python3 -c 'import json, sys
print(json.dumps({"type": "user", "message": {"content": [{"type": "text", "text": open(sys.argv[1]).read()}]}},
                 ensure_ascii=False, separators=(",", ":")))' "$1" >> "$transcript"; }
# Runs a restore whose chmod of the temporary copy of the named file fails.
restore_failing_on() { python3 - "$here" "$1" "$tmp/backup.key" "$transcript" <<'EOF'
import errno, os, sys
here, name, key, transcript = sys.argv[1:]
sys.path.insert(0, here)
import scrubscript
real = os.chmod
def chmod(path, mode, **kwargs):
    if os.path.basename(str(path)).startswith(f".{name}."):
        raise OSError(errno.EIO, "injected failure")
    return real(path, mode, **kwargs)
os.chmod = chmod
sys.argv = ["scrubscript", "--restore", "--identity", key, transcript]
scrubscript.main()
EOF
}

# One piece stored in the transcript and in the session's over-long output file. The
# restore puts the transcript back, then fails on the second file.
token=$(fresh)
printf 'export GITHUB_TOKEN=%s and the rest of the line\n' "$token" | live > "$tmp/piece"
store "$tmp/piece"
cp "$tmp/piece" "$long"
rc=0; restore_failing_on long.txt > "$tmp/stopped.out" 2>&1 || rc=$?
if [ $rc = 1 ] && grep -qF "$token" "$transcript" && ! grep -qF "$token" "$long" && ! grep -q Traceback "$tmp/stopped.out"; then
    ok "a restore that fails on its second file reports it, with the first put back"
else bad "a restore that fails on its second file reports it, with the first put back: exit $rc $(cat "$tmp/stopped.out")"; fi
grep -rqxF "$transcript" "$tmp/state/restored" 2> /dev/null && ok "the file already put back is queued for the next sweep" \
    || bad "the file already put back is queued for the next sweep"
grep -q 'restored value(s)' "$tmp/stopped.out" && ok "and its value is offered to keep" || bad "and its value is offered to keep: $(cat "$tmp/stopped.out")"
[ -n "$(ls "$backups"/*.live.*.age 2> /dev/null)" ] && ok "the backup stays for another try" || bad "the backup stays for another try: $(ls "$backups")"
[ -z "$(find "$tmp/claude" -name '.long.txt.*')" ] && ok "a failed write leaves no temporary copy of the file" \
    || bad "a failed write leaves no temporary copy of the file: $(find "$tmp/claude" -name '.long.txt.*')"
"$here/scrubscript.py" --sweep > "$tmp/sweep.out" 2>&1
! grep -qF "$token" "$transcript" && ok "the next sweep redacts the file put back" || bad "the next sweep redacts the file put back: $(cat "$tmp/sweep.out")"

# A fresh session of its own for each value below, with its backups apart.
fresh_session() {
    sid=$(printf '%08d-2222-4333-8444-%012d' "$1" "$$")
    transcript="$tmp/claude/projects/-x/$sid.jsonl"
}
parses() { python3 -c 'import json, sys
for line in open(sys.argv[1]): json.loads(line)' "$transcript" 2> /dev/null; }
# The text of the transcript's first message.
message() { python3 -c 'import json, sys
sys.stdout.write(json.loads(open(sys.argv[1]).readline())["message"]["content"][0]["text"])' "$transcript"; }
restore() { "$here/scrubscript.py" --restore --identity "$tmp/backup.key" "$transcript" < /dev/null > "$tmp/json.out" 2>&1; }

# A private key printed over several lines, with plain text on each side of it.
fresh_session 41
python3 -c 'import base64, os
body = "\n".join(base64.b64encode(os.urandom(48)).decode() for _ in range(6))
print("PRIVATE_KEY=-----BEGIN " + "RSA PRIVATE KEY-----\n" + body + "\n-----END " + "RSA PRIVATE KEY----- done", end="")' > "$tmp/key.orig"
live < "$tmp/key.orig" > "$tmp/piece"
store "$tmp/piece"
body=$(sed -n 2p "$tmp/key.orig")
grep -qF "$body" "$transcript" && bad "the multi-line key is redacted before the restore"
restore
if parses && [ "$(message)" = "$(cat "$tmp/key.orig")" ]; then ok "a multi-line key comes back with every line parsing"
else bad "a multi-line key comes back with every line parsing: $(cat "$tmp/json.out")"; fi
"$here/scrubscript.py" --apply --ended "$sid" > "$tmp/rescrub.out" 2>&1
if ! grep -qF "${body:0:40}" "$transcript" && parses; then ok "and a later scrub redacts it again"
else bad "and a later scrub redacts it again: $(cat "$tmp/rescrub.out")"; fi

# A value holding a literal backslash and n: raw in a JSON string it would read as a line break.
cat > "$tmp/config/scrubscript/rules.toml" <<'EOF'
[[rules]]
id = "fake-escaped"
regex = '''FAKEVALUE=(\S{24,})'''
secretGroup = 1
EOF
fresh_session 42
python3 -c 'import hashlib, os
h = hashlib.sha256(os.urandom(16)).hexdigest()
print("plain words FAKEVALUE=" + h[:16] + chr(92) + "n" + h[16:40] + " and more words", end="")' > "$tmp/slash.orig"
live < "$tmp/slash.orig" > "$tmp/piece"
store "$tmp/piece"
restore
if parses && [ "$(message)" = "$(cat "$tmp/slash.orig")" ]; then ok "a value with a literal backslash reads as it did"
else bad "a value with a literal backslash reads as it did: $(cat "$tmp/json.out")"; fi

# A tool's record is JSON text already, and the transcript stores it as JSON: its escapes stay single.
fresh_session 43
python3 -c 'import hashlib, json, os
h = hashlib.sha256(os.urandom(16)).hexdigest()
print(json.dumps({"stdout": "line one", "note": "FAKEVALUE=" + h[:16] + chr(92) + "n" + h[16:40] + " end"}, separators=(",", ":")), end="")' > "$tmp/record.orig"
live --json < "$tmp/record.orig" > "$tmp/piece"
python3 -c 'import json, sys
print(json.dumps({"type": "user", "toolUseResult": json.load(open(sys.argv[1]))}, separators=(",", ":")))' "$tmp/piece" > "$transcript"
restore
if parses && python3 -c 'import json, sys
assert json.loads(open(sys.argv[1]).readline())["toolUseResult"] == json.load(open(sys.argv[2]))' "$transcript" "$tmp/record.orig" 2> /dev/null
then ok "a tool's record comes back with its escapes as they were"
else bad "a tool's record comes back with its escapes as they were: $(cat "$tmp/json.out")"; fi
rm -f "$tmp/config/scrubscript/rules.toml"

# Live redaction files a backup before Claude Code has written the transcript.
fresh_session 44
early=$(fresh)
printf 'export GITHUB_TOKEN=%s and the rest of the line\n' "$early" | live > "$tmp/piece"
"$here/scrubscript.py" --sweep > "$tmp/early.out" 2>&1
name=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$transcript")
[ -n "$(ls "$backups/$name".live.*.age 2> /dev/null)" ] && [ -e "$backups/$name.path" ] \
    && ok "a sweep keeps a live backup whose transcript is not written yet" \
    || bad "a sweep keeps a live backup whose transcript is not written yet: $(ls "$backups")"
store "$tmp/piece"
restore
grep -qF "$early" "$transcript" && ok "and the restore finds it once the transcript exists" || bad "and the restore finds it once the transcript exists: $(cat "$tmp/json.out")"

# A transcript that never appears: its backup goes once it is older than the grace period.
fresh_session 45
printf 'export GITHUB_TOKEN=%s and the rest of the line\n' "$(fresh)" | live > /dev/null
name=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$transcript")
python3 -c 'import os, sys, time
t = time.time() - 3700
for path in sys.argv[1:]: os.utime(path, (t, t))' "$backups/$name".live.*.age
"$here/scrubscript.py" --sweep > "$tmp/late.out" 2>&1
[ -z "$(ls "$backups/$name".* 2> /dev/null)" ] && ok "a live backup whose transcript never appeared is removed after the grace period" \
    || bad "a live backup whose transcript never appeared is removed after the grace period: $(ls "$backups")"

# A live backup in the record form of an earlier development version opens, and is not
# read. The restore says that, and does not send the user looking for another key.
fresh_session 46
printf '{"m":"GITHUB_TOKEN=[redacted] end"}\n' > "$transcript"
name=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$transcript")
python3 -c 'import json, sys
print(json.dumps({"path": sys.argv[1], "format": 2, "kind": "live"}))
print(json.dumps({"before": "GITHUB_TOKEN=", "now": "[redacted]", "after": " end", "was": "old-form-value", "secrets": []}))' "$transcript" \
    | age -R "$tmp/config/scrubscript/backup-recipients.txt" > "$backups/$name.live.1.age"
printf '%s\n' "$transcript" > "$backups/$name.path"
rc=0; restore || rc=$?
if [ $rc = 1 ] && grep -q 'earlier development version' "$tmp/json.out" && ! grep -q 'cannot be opened' "$tmp/json.out" \
    && ! grep -q old-form-value "$transcript" && [ -e "$backups/$name.live.1.age" ]; then
    ok "a backup in an older form is named as such, and left alone"
else bad "a backup in an older form is named as such, and left alone: exit $rc $(cat "$tmp/json.out")"; fi
age-keygen -o "$tmp/wrong.key" 2> /dev/null
rc=0; "$here/scrubscript.py" --restore --identity "$tmp/wrong.key" "$transcript" < /dev/null > "$tmp/wrong.out" 2>&1 || rc=$?
[ $rc = 1 ] && grep -q 'cannot be opened' "$tmp/wrong.out" && ! grep -q 'earlier development version' "$tmp/wrong.out" \
    && ok "a key that does not open it is still reported as that" || bad "a key that does not open it is still reported as that: exit $rc $(cat "$tmp/wrong.out")"

# A restore that puts back only part of what its backups hold exits 1, for a live backup
# and for a scrub's, so a caller can tell it from a complete one.
fresh_session 47
one=$(fresh); two=$(fresh)
printf 'first GITHUB_TOKEN=%s then GITHUB_TOKEN=%s end' "$one" "$two" | live > "$tmp/piece"
store "$tmp/piece"
python3 -c 'import re, sys
path = sys.argv[1]; text = open(path).read()
marks = re.findall(r"\[redacted:[0-9a-f]{12}\]", text)
open(path, "w").write(text.replace(marks[1], "edited out"))' "$transcript"
rc=0; restore || rc=$?
name=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$transcript")
if [ $rc = 1 ] && grep -qF "$one" "$transcript" && grep -q '1 not in any file' "$tmp/json.out" && [ -n "$(ls "$backups/$name".live.*.age 2> /dev/null)" ]; then
    ok "a live backup with one marker gone: the rest comes back, exit 1, and the backup stays"
else bad "a live backup with one marker gone: the rest comes back, exit 1, and the backup stays: exit $rc $(cat "$tmp/json.out")"; fi

fresh_session 48
one=$(fresh); two=$(fresh)
printf 'first GITHUB_TOKEN=%s end' "$one" | live > "$tmp/piece"; store "$tmp/piece"
printf 'second GITHUB_TOKEN=%s end' "$two" | live > "$tmp/piece"; store "$tmp/piece"
sed -i.bak '2d' "$transcript" && rm -f "$transcript.bak"
rc=0; restore || rc=$?
[ $rc = 1 ] && grep -qF "$one" "$transcript" && ok "one backup's markers all gone while another's come back: exit 1" \
    || bad "one backup's markers all gone while another's come back: exit 1: exit $rc $(cat "$tmp/json.out")"

fresh_session 49
printf '{"m":"GITHUB_TOKEN=%s"}\n{"m":"GITHUB_TOKEN=%s"}\n' "$(fresh)" "$(fresh)" > "$transcript"
"$here/scrubscript.py" --apply --ended "$sid" > /dev/null 2>&1
printf '{"m":"edited"}\n' > "$tmp/line"; sed -i.bak '2d' "$transcript" && rm -f "$transcript.bak"; cat "$tmp/line" >> "$transcript"
rc=0; restore || rc=$?
[ $rc = 1 ] && grep -q '1 no longer there' "$tmp/json.out" && ok "a scrub's backup with one line gone: exit 1" \
    || bad "a scrub's backup with one line gone: exit 1: exit $rc $(cat "$tmp/json.out")"

# A session file that cannot be read may hold a marker, so the backup stays for another try.
for shape in file folder; do
    [ $shape = file ] && fresh_session 50 || fresh_session 51
    held="${transcript%.jsonl}/tool-results/held.txt"
    mkdir -p "$(dirname "$held")"
    value=$(fresh)
    printf 'export GITHUB_TOKEN=%s and the rest\n' "$value" | live > "$tmp/piece"
    store "$tmp/piece"
    cp "$tmp/piece" "$held"
    name=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$transcript")
    [ $shape = file ] && locked="$held" || locked="$(dirname "$held")"
    chmod 000 "$locked"
    rc=0; restore || rc=$?
    chmod 700 "$locked"; [ $shape = file ] && chmod 600 "$held"
    if [ $rc = 1 ] && grep -qF "$value" "$transcript" && ! grep -qF "$value" "$held" && [ -n "$(ls "$backups/$name".live.*.age 2> /dev/null)" ]; then
        ok "an unreadable $shape: the transcript comes back, exit 1, and the backup stays"
    else bad "an unreadable $shape: the transcript comes back, exit 1, and the backup stays: exit $rc $(cat "$tmp/json.out")"; fi
    rc=0; restore || rc=$?
    if [ $rc = 0 ] && grep -qF "$value" "$held" && [ -z "$(ls "$backups/$name".live.*.age 2> /dev/null)" ]; then
        ok "and once the $shape is readable a second restore finishes"
    else bad "and once the $shape is readable a second restore finishes: exit $rc $(cat "$tmp/json.out")"; fi
done

[ $fail = 0 ] && echo "all passed" || exit 1
