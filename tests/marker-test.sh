#!/usr/bin/env bash
# Tests the marker live redaction leaves, [redacted:<id>]. A marker already in text is
# not a secret: filtering or scrubbing that text again leaves it byte for byte, even
# when a rule's match runs through it, across a line break, or lands on its id, and
# what stands around it in such a match is still redacted. Live redaction writes one
# random marker per replaced span, and a restore replaces only a record's own marker:
# never text that merely looks like its place, and never another value's marker.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/claude/projects/-x" "$tmp/registry" "$tmp/config/scrubscript"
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
hex() { python3 -c 'import os, sys; print(os.urandom(int(sys.argv[1])).hex())' "$1"; }
marker="[redacted:$(hex 6)]"
filtered() { "$here/scrubscript.py" --filter; }

# Beside a real token: the token goes, and the marker stays.
token=$(fresh)
out=$(printf 'old %s new %s\n' "$marker" "$token" | filtered)
[ "$out" = "old $marker new [redacted]" ] && ok "a marker beside a new secret stays" || bad "a marker beside a new secret stays: $out"
out=$(printf 'GITHUB_TOKEN=%s\n' "$marker" | filtered)
[ "$out" = "GITHUB_TOKEN=$marker" ] && ok "a marker alone as a key's value stays" || bad "a marker alone as a key's value stays: $out"

# Rules of the user's that match through a marker, or only its id.
cat > "$tmp/config/scrubscript/rules.toml" <<'EOF'
[[rules]]
id = "fake-through"
regex = '''FAKEVALUE=(\S{20,})'''
secretGroup = 1

[[rules]]
id = "fake-id"
regex = '''redacted:([0-9a-f]{12})'''
secretGroup = 1
EOF
head=$(hex 8); tail=$(hex 8)
out=$(printf 'FAKEVALUE=%s%s%s end\n' "$head" "$marker" "$tail" | filtered)
[ "$out" = "FAKEVALUE=[redacted]${marker}[redacted] end" ] && ok "a match through a marker redacts each side and keeps it" \
    || bad "a match through a marker redacts each side and keeps it: $out"
out=$(printf 'only %s here\n' "$marker" | filtered)
[ "$out" = "only $marker here" ] && ok "a rule that matches a marker's id leaves it" || bad "a rule that matches a marker's id leaves it: $out"
rm -f "$tmp/config/scrubscript/rules.toml"

# A private key whose middle line is a marker: the key's lines go, on both sides of it.
python3 - "$marker" > "$tmp/key.txt" <<'EOF'
import base64, os, sys
line = lambda: base64.b64encode(os.urandom(48)).decode()
print("-----BEGIN " + "RSA PRIVATE KEY-----", line(), line(), sys.argv[1], line(), line(), "-----END " + "RSA PRIVATE KEY-----", sep="\n")
EOF
filtered < "$tmp/key.txt" > "$tmp/key.out"; rc=$?
left=$(sed -n '2p;3p;5p;6p' "$tmp/key.txt" | grep -cFf - "$tmp/key.out")
[ $rc = 0 ] && [ "$left" = 0 ] && grep -qxF "$marker" "$tmp/key.out" && ok "a key spread over a marker's line is redacted, and the marker stays" \
    || bad "a key spread over a marker's line is redacted, and the marker stays: exit $rc, $left lines left"

# The scrub at a session's end leaves a marker in a transcript too.
sid=$(printf '55555555-2222-4333-8444-%012d' "$$")
transcript="$tmp/claude/projects/-x/$sid.jsonl"
token=$(fresh)
python3 -c 'import json, sys
print(json.dumps({"type": "user", "message": {"content": "GITHUB_TOKEN=" + sys.argv[1] + " then " + sys.argv[2]}}))' "$marker" "$token" > "$transcript"
"$here/scrubscript.py" --apply --ended "$sid" > "$tmp/scrub.out" 2>&1
grep -qF "$marker" "$transcript" && ! grep -qF "$token" "$transcript" && ok "a scrub redacts the token and leaves the marker" \
    || bad "a scrub redacts the token and leaves the marker: $(cat "$tmp/scrub.out")"

# From here on, a session per case, with its own backups.
backups="$tmp/state/backups"
key="$tmp/backup.key"
new_session() {
    sid=$(printf '%08d-2222-4333-8444-%012d' "$1" "$$")
    transcript="$tmp/claude/projects/-x/$sid.jsonl"
    : > "$transcript"
}
# Filters the text in $1 as live redaction does, and stores it as a message's text.
piece() {
    printf '%s' "$1" | "$here/scrubscript.py" --filter --live "$transcript" > "$tmp/piece"
    python3 -c 'import json, sys
print(json.dumps({"type": "user", "message": {"content": [{"type": "text", "text": open(sys.argv[1]).read()}]}},
                 ensure_ascii=False, separators=(",", ":")))' "$tmp/piece" >> "$transcript"
}
# A line of the transcript as literal text, as a model's reply would hold it.
said() { python3 -c 'import json, sys
print(json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": sys.argv[1]}]}}, separators=(",", ":")))' "$1" >> "$transcript"; }
restored() { rc=0; "$here/scrubscript.py" --restore --identity "${1:-$key}" "$transcript" < /dev/null > "$tmp/restore.out" 2>&1 || rc=$?; }
line_has() { sed -n "$1p" "$transcript" | grep -qF -- "$2"; }
no_unplaced() { [ -z "$(ls "$backups"/*.unplaced 2> /dev/null)" ]; }
markers_in() { grep -oE '\[redacted:[0-9a-f]{12}\]' "$1" | wc -l | tr -d ' '; }

# One random marker per span: the same value twice in a piece gets two, and neither
# holds anything of the value.
new_session 60
v=$(fresh)
printf 'a %s b %s c\n' "$v" "$v" | "$here/scrubscript.py" --filter --live "$transcript" > "$tmp/twice"
ids=$(grep -oE '\[redacted:[0-9a-f]{12}\]' "$tmp/twice" | sort -u | wc -l | tr -d ' ')
[ "$ids" = 2 ] && ! grep -qF "$v" "$tmp/twice" && ok "each replaced span gets a marker of its own" || bad "each replaced span gets a marker of its own: $ids"

# Two different values in identical text: each comes back in its own place.
new_session 61
a=$(fresh); b=$(fresh)
piece "GITHUB_TOKEN=$a"; piece "GITHUB_TOKEN=$b"
restored
if [ $rc = 0 ] && line_has 1 "$a" && line_has 2 "$b" && ! line_has 1 "$b" && ! line_has 2 "$a" && no_unplaced; then
    ok "two values in identical text each come back in their own place"
else bad "two values in identical text each come back in their own place: exit $rc $(cat "$tmp/restore.out")"; fi

# A value live-redacted twice: both places come back, and the restore exits 0.
new_session 62
v=$(fresh)
piece "export GITHUB_TOKEN=$v and more"; piece "export GITHUB_TOKEN=$v and more"
restored
if [ $rc = 0 ] && line_has 1 "$v" && line_has 2 "$v" && no_unplaced && ! grep -q SKIP "$tmp/restore.out" \
    && [ -z "$(find "$backups" -name "$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$transcript").live.*")" ]; then
    ok "a value redacted twice comes back twice, exits 0 and leaves no backup"
else bad "a value redacted twice comes back twice, exits 0 and leaves no backup: exit $rc $(cat "$tmp/restore.out")"; fi

# Text that only looks like the redacted place is left alone, in the transcript and beside it.
new_session 63
v=$(fresh)
piece "export GITHUB_TOKEN=$v"
said 'I ran export GITHUB_TOKEN=[redacted] for you'
mkdir -p "${transcript%.jsonl}/tool-results"
printf 'export GITHUB_TOKEN=[redacted]\n' > "${transcript%.jsonl}/tool-results/other.txt"
restored
if [ $rc = 0 ] && line_has 1 "$v" && ! line_has 2 "$v" && line_has 2 'GITHUB_TOKEN=[redacted]' \
    && ! grep -qF "$v" "${transcript%.jsonl}/tool-results/other.txt"; then
    ok "text that only looks like the place is left alone"
else bad "text that only looks like the place is left alone: exit $rc $(cat "$tmp/restore.out")"; fi

# A later piece holds a literal [redacted] beside a new secret, in the same words.
new_session 64
a=$(fresh); b=$(fresh); c=$(fresh)
piece "GITHUB_TOKEN_A=$a GITHUB_TOKEN_B=$b"
piece "GITHUB_TOKEN_A=[redacted] GITHUB_TOKEN_B=$c"
restored
if [ $rc = 0 ] && line_has 1 "$a" && line_has 1 "$b" && line_has 2 'GITHUB_TOKEN_A=[redacted]' && line_has 2 "$c" \
    && ! line_has 1 "$c" && ! line_has 2 "$a" && ! line_has 2 "$b" && no_unplaced; then
    ok "a literal [redacted] in the same words keeps every value in its place"
else bad "a literal [redacted] in the same words keeps every value in its place: exit $rc $(cat "$tmp/restore.out")"; fi

# After a second --setup: the newer key puts back only its own, and the older key the rest.
new_session 65
old_recipient=$(cat "$tmp/config/scrubscript/backup-recipients.txt")
a=$(fresh); b=$(fresh)
piece "GITHUB_TOKEN=$a"
age-keygen -o "$tmp/newer.key" 2> /dev/null
age-keygen -y "$tmp/newer.key" > "$tmp/config/scrubscript/backup-recipients.txt"
piece "GITHUB_TOKEN=$b"
printf '%s\n' "$old_recipient" > "$tmp/config/scrubscript/backup-recipients.txt"
restored "$tmp/newer.key"
if [ $rc = 1 ] && ! line_has 1 "$a" && ! line_has 1 "$b" && line_has 2 "$b" && [ "$(markers_in "$transcript")" = 1 ]; then
    ok "a key that opens one backup leaves the other's marker"
else bad "a key that opens one backup leaves the other's marker: exit $rc $(cat "$tmp/restore.out")"; fi
restored
if [ $rc = 0 ] && line_has 1 "$a" && line_has 2 "$b" && [ "$(markers_in "$transcript")" = 0 ] && no_unplaced; then
    ok "and the older key then puts back the rest"
else bad "and the older key then puts back the rest: exit $rc $(cat "$tmp/restore.out")"; fi

# Two records that share an id with different values: neither is written.
new_session 66
shared=$(hex 6); other=$(hex 6)
printf '{"m":"one [redacted:%s] two [redacted:%s]"}\n' "$shared" "$other" > "$transcript"
python3 - "$here" "$transcript" "$shared" "$other" <<'EOF'
import base64, os, sys
from pathlib import Path
here, transcript, shared, other = sys.argv[1:]
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import scrubscript as s
def record(mark, was):
    return {"id": mark, "was": was, "secrets": [{"rule": "fake", "value": base64.b64encode(was.encode()).decode()}]}
s.seal(Path(transcript), [record(shared, "first-value-" + os.urandom(4).hex())], s.LIVE)
s.seal(Path(transcript), [record(shared, "second-value-" + os.urandom(4).hex()), record(other, "third-value-" + os.urandom(4).hex())], s.LIVE)
EOF
restored
if [ $rc = 1 ] && grep -qF "[redacted:$shared]" "$transcript" && ! grep -q 'first-value\|second-value' "$transcript" \
    && grep -q 'third-value' "$transcript" && grep -q 'share an id' "$tmp/restore.out"; then
    ok "two records with one id and different values are refused, and the others placed"
else bad "two records with one id and different values are refused, and the others placed: exit $rc $(cat "$tmp/restore.out")"; fi

# A secret gitleaks finds only inside base64: the whole blob becomes one marker and comes back.
new_session 67
v=$(fresh)
blob=$(python3 -c 'import base64, sys; print(base64.b64encode(("some words GITHUB_TOKEN=" + sys.argv[1] + " more words here").encode()).decode())' "$v")
piece "before $blob after"
if ! grep -qF "$blob" "$transcript" && [ "$(markers_in "$transcript")" = 1 ]; then ok "a blob holding a secret becomes one marker"
else bad "a blob holding a secret becomes one marker: $(markers_in "$transcript")"; fi
restored
[ $rc = 0 ] && line_has 1 "before $blob after" && ok "and comes back whole" || bad "and comes back whole: exit $rc $(cat "$tmp/restore.out")"

# The live filter names each marker it issued and the rule behind that marker alone, a
# line each, for the hook's note to the model, and never the value.
new_session 68
v=$(fresh)
aws="AK""IA$(python3 -c 'import random; print("".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)))')"
printf 'GITHUB_TOKEN=%s AWS_ACCESS_KEY_ID=%s\n' "$v" "$aws" | "$here/scrubscript.py" --filter --live "$transcript" > "$tmp/issued.out" 2> "$tmp/issued.err"
ids=$(grep -oE '\[redacted:[0-9a-f]{12}\]' "$tmp/issued.out" | sed -E 's/.*:([0-9a-f]+)\]/\1/' | tr '\n' ' ')
id=${ids%% *}
if python3 -c 'import json, sys
issued = {}
for line in open(sys.argv[1]):
    issued.update(json.loads(line)["issued"])
first, second = sys.argv[2].split()
sys.exit(0 if issued == {first: ["github-pat"], second: ["aws-access-token"]} else 1)' "$tmp/issued.err" "$ids" \
    && [ "$(wc -l < "$tmp/issued.err" | tr -d ' ')" = 2 ] && ! grep -qF -e "$v" -e "$aws" "$tmp/issued.err"; then
    ok "the live filter names each marker it issued with its own rule"
else bad "the live filter names each marker it issued with its own rule: $(cat "$tmp/issued.err")"; fi
printf 'nothing to replace in this text\n' | "$here/scrubscript.py" --filter --live "$transcript" > /dev/null 2> "$tmp/none.err"
[ ! -s "$tmp/none.err" ] && ok "and says nothing when it issued none" || bad "and says nothing when it issued none: $(cat "$tmp/none.err")"

# A base64 run holding one secret, beside a literal secret of another rule on its line:
# each marker still names its own rule.
v2=$(fresh)
aws2="AK""IA$(python3 -c 'import random; print("".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)))')"
blob2=$(python3 -c 'import base64, sys; print(base64.b64encode(("some words AWS_ACCESS_KEY_ID=" + sys.argv[1] + " more words here").encode()).decode())' "$aws2")
printf 'GITHUB_TOKEN=%s then %s\n' "$v2" "$blob2" | "$here/scrubscript.py" --filter --live "$transcript" > "$tmp/b64.out" 2> "$tmp/b64.err"
if python3 -c 'import json, sys
rules = sorted(tuple(r) for line in open(sys.argv[1]) for r in json.loads(line)["issued"].values())
sys.exit(0 if rules == [("aws-access-token",), ("github-pat",)] else 1)' "$tmp/b64.err"; then
    ok "a base64 run beside a literal secret names its own rule"
else bad "a base64 run beside a literal secret names its own rule: $(cat "$tmp/b64.err")"; fi

# A tool call that carries a marker the session issued is logged, with no marker in the line.
: > "$tmp/log"
"$here/scrubscript.py" --marker-sent Bash --live "$transcript" "$id" > "$tmp/sent.out" 2>&1
if grep -qF "MarkerSent Bash session=$sid: 1 issued marker ($id)" "$tmp/log" && ! grep -qF '[redacted:' "$tmp/log"; then
    ok "a marker sent out in a tool call is logged"
else bad "a marker sent out in a tool call is logged: $(cat "$tmp/log" "$tmp/sent.out")"; fi

[ $fail = 0 ] && echo "all passed" || exit 1
