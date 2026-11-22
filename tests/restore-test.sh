#!/usr/bin/env bash
# Tests that every change a scrub makes to a file can be undone. For each kind of file
# scrubscript rewrites and each shape of secret it redacts, a scrub followed by a
# restore gives back the original bytes, around lines added since and across two
# scrubs of one file. A backup holds only the redacted stretches, encrypted; it lasts
# as long as its file; it opens with the recovery code of the setup it was made under
# and no other; and a restore asks for the code only at a terminal, outside Claude Code.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/claude/projects" "$tmp/registry"
# No user manager, so each scrub runs in the foreground with no memory cap.
printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/systemd-run" && chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" CLAUDE_CONFIG_DIR="$tmp/claude" SCRUBSCRIPT_HOOK_LOG="$tmp/log"
export SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json" SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS SCRUBSCRIPT_QUIET_MINUTES CLAUDECODE
backups="$tmp/state/backups"
choice="$tmp/config/scrubscript"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
at_terminal() { python3 "$here/tests/at-terminal.py" "$@"; }
# Runs --setup at a terminal and prints the recovery code it showed.
setup() { at_terminal --answer 'Press Enter' '' -- "$here/scrubscript.py" --setup 2>&1 | grep -o 'AGE-SECRET-KEY-1[0-9A-Z]*' | head -1; }
# Restores the given files with the given recovery code, at a terminal.
# Keeps none of the restored values.
restore_with() { local code=$1; shift; at_terminal --answer 'Recovery code: ' "$code" --answer 'Keep which?' '' -- "$here/scrubscript.py" --restore "$@"; }
# A fresh credential of a real shape, made at run time so this file holds none.
fresh() { python3 -c 'import hashlib, os; print("gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36])'; }

code1=$(setup)
[ -n "$code1" ] && ok "setup shows a recovery code" || bad "setup shows a recovery code"

# One session's files of every kind scrubscript rewrites, each holding secrets of every
# shape it redacts. The planted values are listed apart, to check none is left.
# Ends in this run's process id: a suite running beside this one must not hold a
# session of the same name, or each sees the other's as in use.
sid=$(printf '11111111-2222-4333-8444-%012d' "$$")
python3 - "$tmp/claude" "$sid" "$tmp/planted.json" <<'EOF'
import base64, hashlib, json, os, sys
from pathlib import Path
root, sid, planted = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
def token(): return "gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36]
def b64url(obj): return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()
aws = "AK" "IA" + "".join("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[b % 32] for b in os.urandom(16))
jwt = ".".join([b64url({"alg": "HS256", "typ": "JWT"}), b64url({"sub": "user-3f9a2c", "iat": 1700000000}),
                base64.urlsafe_b64encode(b"CurbedSignatureTestOnly123456").rstrip(b"=").decode()])
body = [base64.b64encode(bytes(range(i, i + 48))).decode() for i in (7, 60, 120)]
dashes = "-" * 5
begin, end = dashes + "BEGIN RSA PRIVATE " + "KEY" + dashes, dashes + "END RSA PRIVATE " + "KEY" + dashes
pem = "\n".join([begin, *body, end])
blob = base64.b64encode(("export AWS_ACCESS_KEY_ID=" + aws + "\nexport REGION=us-west-2\n").encode()).decode()
t = [token() for _ in range(10)]
ticket = "ACME-" + "".join("ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[b % 32] for b in os.urandom(12))
paste = hashlib.sha256(os.urandom(8)).hexdigest()[:16]
project = root / "projects/-x"
(project / sid / "tool-results").mkdir(parents=True)
(project / sid / "subagents").mkdir()
records = [
    {"m": "token " + t[0]},
    {"m": "token [redacted]"},                                          # already reads as a redaction
    {"m": "token " + t[1]},                                             # redacts to the line above
    {"m": "curl -H \"Authorization: Bearer " + jwt + "\" https://x"},   # ends on an escaped quote
    {"m": json.dumps({"stdout": pem})},                                 # a key escaped twice
    {"a": begin, "b": body[0] + end},                                   # a match across two strings
    {"m": "base64 of deploy.env: " + blob + " end"},                    # found only by decoding
    {"m": "first " + t[2] + " " + "filler " * 400 + "second " + t[3]},  # two secrets far apart
    *({"m": part} for part in [begin, *body, end]),                     # a key over many records
    {"m": "token " + t[9] + " and ticket " + ticket},                   # a second scrub's rule finds more
    {"m": "after"},
]
(project / f"{sid}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
(project / sid / "tool-results/out.txt").write_text(f"$ cat deploy.key\n{pem}\n$ env\nGITHUB_TOKEN={t[4]}\n")
(project / sid / "subagents/agent-1.jsonl").write_text(json.dumps({"m": "token " + t[5]}) + "\n")
(root / "history.jsonl").write_text(
    json.dumps({"display": "my token " + t[6], "pastedContents": {"1": {"contentHash": paste}}, "sessionId": sid}) + "\n"
    + json.dumps({"display": "someone else's prompt", "pastedContents": {}, "sessionId": "other"}) + "\n")
(root / "paste-cache").mkdir()
(root / "paste-cache" / f"{paste}.txt").write_text(f"AWS_ACCESS_KEY_ID={aws}\n")
(root / "debug").mkdir()
(root / "debug" / f"{sid}.txt").write_text(f"[DEBUG] header Authorization: token {t[7]}\n")
(root / "telemetry").mkdir()
(root / "telemetry" / f"1p_failed_events.{sid}.x.json").write_text(json.dumps({"event": "GITHUB_TOKEN=" + t[8]}) + "\n")
(root / "file-history" / sid).mkdir(parents=True)
(root / "file-history" / sid / "0a1b2c3d@v1").write_text(f"# .env\nGITHUB_TOKEN={t[0]}\n")
json.dump(t + [aws, jwt[:24], body[1]], open(planted, "w"))
EOF
leftover() { python3 - "$tmp/claude" "$tmp/planted.json" <<'EOF'
import json, sys
from pathlib import Path
planted = json.load(open(sys.argv[2]))
for f in Path(sys.argv[1]).rglob("*"):
    if f.is_file() and any(p.encode() in f.read_bytes() for p in planted):
        print(f)
EOF
}
cp -a "$tmp/claude" "$tmp/orig"
"$here/scrubscript.py" --apply --ended "$sid" > "$tmp/scrub.out" 2>&1
[ -z "$(leftover)" ] && [ "$(grep -c '^redacted' "$tmp/scrub.out")" -ge 8 ] && ok "a scrub redacts every planted secret, in every kind of file" \
    || bad "a scrub redacts every planted secret, in every kind of file: $(leftover; cat "$tmp/scrub.out")"

# The session is resumed: a turn is added, and a scrub of the second end, with a rule
# added meanwhile, redacts the token in it and a ticket beside a token redacted before,
# so the transcript has two backups and both changed one line.
cat > "$tmp/acme.toml" <<'EOF'
[[rules]]
id = "acme-ticket"
regex = '''ACME-[A-Z0-9]{12}'''
EOF
transcript="$tmp/claude/projects/-x/$sid.jsonl"
added=$(fresh)
for tree in claude orig; do
    printf '{"m":"an added turn"}\n{"m":"token %s"}\n' "$added" >> "$tmp/$tree/projects/-x/$sid.jsonl"
done
"$here/scrubscript.py" --apply --ended --rules "$tmp/acme.toml" "$sid" > "$tmp/scrub2.out" 2>&1
[ "$(ls "$backups/$(basename "$(grep -l "$transcript" "$backups"/*.path)" .path)".*.age | wc -l)" -eq 2 ] && ! grep -qF "$added" "$transcript" \
    && ! grep -q 'ACME-' "$transcript" \
    && ok "a second scrub of a grown file makes a second backup" || bad "a second scrub of a grown file makes a second backup: $(cat "$tmp/scrub2.out")"
# And it grows again after its last scrub, with a line that must stay.
for tree in claude orig; do printf '{"m":"typed after the last scrub"}\n' >> "$tmp/$tree/projects/-x/$sid.jsonl"; done

# A backup holds stretches, not lines: the line with two distant secrets keeps its
# filler out. Nothing in the backup folder holds a secret or any of its text.
readable=0
for f in "$backups"/*; do
    if grep -qF -e '[redacted]' -e 'filler' "$f"; then readable=1; fi
    if [[ $f == *.age ]] && [ "$(head -c 21 "$f")" != "age-encryption.org/v1" ]; then readable=1; fi
    if [[ $f == *.path ]] && ! [ -e "$(cat "$f")" ]; then readable=1; fi
done
for p in $(python3 -c 'import json, sys; print(" ".join(json.load(open(sys.argv[1]))))' "$tmp/planted.json"); do
    grep -rqF -- "$p" "$backups" && readable=1
done
[ $readable = 0 ] && ok "nothing in the backup folder can be read" || bad "nothing in the backup folder can be read: $(ls -l "$backups")"

# A restore asks for the code only at a terminal, outside Claude Code.
# Read line by line: bash 3.2, the bash macOS ships, has no mapfile.
changed=(); while IFS= read -r line; do changed+=("$line"); done < <(cat "$backups"/*.path)
rc=0; "$here/scrubscript.py" --restore "${changed[@]}" < /dev/null > "$tmp/refused.out" 2>&1 || rc=$?
[ $rc != 0 ] && grep -q 'in a terminal and outside Claude Code' "$tmp/refused.out" && [ -z "$(leftover)" ] \
    && ok "a restore without a terminal refuses to ask for the code" || bad "a restore without a terminal refuses to ask for the code: $(cat "$tmp/refused.out")"
rc=0; CLAUDECODE=1 restore_with "$code1" "${changed[@]}" > "$tmp/refused.out" 2>&1 || rc=$?
[ $rc != 0 ] && grep -q 'outside Claude Code' "$tmp/refused.out" && [ -z "$(leftover)" ] \
    && ok "a restore inside Claude Code refuses to ask for the code" || bad "a restore inside Claude Code refuses to ask for the code: $(cat "$tmp/refused.out")"
grep -qF "$here/scrubscript.py --restore ${changed[0]}" "$tmp/refused.out" \
    && ok "a refused restore prints the command to run in a terminal" || bad "a refused restore prints the command to run in a terminal: $(cat "$tmp/refused.out")"

# A code from another setup restores nothing, and keeps the backups.
wrong=$(age-keygen 2> /dev/null | grep '^AGE-SECRET-KEY')
count=$(ls "$backups" | wc -l)
rc=0; restore_with "$wrong" "${changed[@]}" > "$tmp/wrong.out" 2>&1 || rc=$?
[ $rc != 0 ] && grep -q 'the recovery code does not open' "$tmp/wrong.out" && [ -z "$(leftover)" ] && [ "$(ls "$backups" | wc -l)" = "$count" ] \
    && ok "a wrong code restores nothing and keeps the backups" || bad "a wrong code restores nothing and keeps the backups: $(cat "$tmp/wrong.out")"

# The right code gives back every original byte, around the lines added since.
rc=0; restore_with "$code1" "${changed[@]}" > "$tmp/restore.out" 2>&1 || rc=$?
if [ $rc = 0 ] && diff -r "$tmp/orig" "$tmp/claude" > "$tmp/diff.out" && [ -z "$(ls "$backups")" ]; then
    ok "a restore gives back the original bytes of every file, around lines added since"
else bad "a restore gives back the original bytes of every file, around lines added since: exit $rc $(cat "$tmp/restore.out" "$tmp/diff.out")"; fi
grep -qF "$code1" "$tmp/restore.out" && bad "the restore does not echo the code" || ok "the restore does not echo the code"
# What the sweep then does with the restored files is the keep suite's to test.
rm -rf "$tmp/state/restored"

# A one-megabyte line with one token gives a backup of a few kilobytes.
mkdir -p "$tmp/files"
python3 -c 'import sys; open(sys.argv[1], "w").write("x" * 500000 + " GITHUB_TOKEN=" + sys.argv[2] + " " + "y" * 500000 + "\n")' "$tmp/files/long.txt" "$(fresh)"
"$here/scrubscript.py" --apply "$tmp/files/long.txt" > /dev/null 2>&1
size=$(cat "$backups"/*.age | wc -c)
[ "$size" -lt 4096 ] && ok "a backup of a one-megabyte line holds only its secret ($size bytes)" \
    || bad "a backup of a one-megabyte line holds only its secret: $size bytes"

# A file's backups last as long as the file: the sweep removes those of a deleted file,
# and keeps a month-old one of a file that is still there.
printf 'GITHUB_TOKEN=%s\n' "$(fresh)" > "$tmp/files/kept.txt" && cp "$tmp/files/kept.txt" "$tmp/files/kept.orig"
"$here/scrubscript.py" --apply "$tmp/files/kept.txt" > /dev/null 2>&1
python3 -c 'import os, sys, time
t = time.time() - 30 * 86400
for path in sys.argv[1:]: os.utime(path, (t, t))' "$backups"/*.age
rm "$tmp/files/long.txt"
"$here/scrubscript.py" --sweep > /dev/null 2>&1
if [ "$(ls "$backups"/*.age | wc -l)" -eq 1 ] && [ "$(cat "$backups"/*.path)" = "$tmp/files/kept.txt" ]; then
    ok "the sweep removes a deleted file's backups and keeps a month-old one of a file still there"
else bad "the sweep removes a deleted file's backups and keeps a month-old one of a file still there: $(ls -l "$backups")"; fi

# A restore that cannot place every stretch, because a redacted line changed since,
# puts back what it can and keeps the rest of the backup for as long as the file exists.
printf 'GITHUB_TOKEN=%s\nGITHUB_TOKEN=%s\n' "$(fresh)" "$(fresh)" > "$tmp/files/edited.txt"
first=$(head -1 "$tmp/files/edited.txt")
"$here/scrubscript.py" --apply "$tmp/files/edited.txt" > /dev/null 2>&1
printf 'GITHUB_TOKEN=[redacted]\nGITHUB_TOKEN=[redacted] edited\n' > "$tmp/files/edited.new" && mv "$tmp/files/edited.new" "$tmp/files/edited.txt"
restore_with "$code1" "$tmp/files/edited.txt" > "$tmp/partial.out" 2>&1
key=$(basename "$(grep -lx "$tmp/files/edited.txt" "$backups"/*.path)" .path)
if [ "$(head -1 "$tmp/files/edited.txt")" = "$first" ] && grep -q '1 no longer there' "$tmp/partial.out" \
    && [ -n "$(ls "$backups/$key".*.unplaced 2> /dev/null)" ]; then ok "a partial restore keeps what it could not place"
else bad "a partial restore keeps what it could not place: $(cat "$tmp/partial.out"; ls "$backups")"; fi
rm "$tmp/files/edited.txt"; rm -rf "$tmp/state/restored"
"$here/scrubscript.py" --sweep > /dev/null 2>&1
[ -z "$(ls "$backups/$key".* 2> /dev/null)" ] && ok "and the sweep removes it with the file" || bad "and the sweep removes it with the file: $(ls "$backups")"

# A backup in the older format names no file and is not read: it goes once it is as
# old as that format kept one, and a newer one stays.
: > "$backups/00000000000000aa.1.age" && : > "$backups/00000000000000bb.2.age"
python3 -c 'import os, sys, time; t = time.time() - 15 * 86400; os.utime(sys.argv[1], (t, t))' "$backups/00000000000000aa.1.age"
"$here/scrubscript.py" --sweep > /dev/null 2>&1
[ ! -e "$backups/00000000000000aa.1.age" ] && [ -e "$backups/00000000000000bb.2.age" ] \
    && ok "an old-format backup goes after 14 days" || bad "an old-format backup goes after 14 days: $(ls "$backups")"
rm -f "$backups/00000000000000bb.2.age"

# A second setup starts a new code: it opens the backups made after it, and only the
# first code opens those made before.
printf 'GITHUB_TOKEN=%s\n' "$(fresh)" > "$tmp/files/later.txt" && cp "$tmp/files/later.txt" "$tmp/files/later.orig"
code2=$(setup)
"$here/scrubscript.py" --apply "$tmp/files/later.txt" > /dev/null 2>&1
restore_with "$code2" "$tmp/files/kept.txt" "$tmp/files/later.txt" > "$tmp/second.out" 2>&1
if [ "$code2" != "$code1" ] && grep -q "FAILED $tmp/files/kept.txt: the recovery code does not open" "$tmp/second.out" \
    && cmp -s "$tmp/files/later.txt" "$tmp/files/later.orig" && grep -qF '[redacted]' "$tmp/files/kept.txt"; then
    ok "a second setup's code opens the later backups only"
else bad "a second setup's code opens the later backups only: $(cat "$tmp/second.out")"; fi
restore_with "$code1" "$tmp/files/kept.txt" > "$tmp/first.out" 2>&1
cmp -s "$tmp/files/kept.txt" "$tmp/files/kept.orig" && ok "and the first code still opens the earlier ones" \
    || bad "and the first code still opens the earlier ones: $(cat "$tmp/first.out")"

# A deleted transcript's backups go at the next sweep, and the prompt history's stay.
code3=$(setup)
cp -a "$tmp/orig/." "$tmp/claude/"
"$here/scrubscript.py" --apply --ended "$sid" > /dev/null 2>&1
rm "$transcript"
"$here/scrubscript.py" --sweep > /dev/null 2>&1
if ! grep -qx "$transcript" "$backups"/*.path && grep -qx "$tmp/claude/history.jsonl" "$backups"/*.path; then
    ok "a deleted transcript's backups go, and the prompt history's stay"
else bad "a deleted transcript's backups go, and the prompt history's stay: $(cat "$backups"/*.path)"; fi
[ -n "$code3" ] || bad "a third setup shows a code"

# A key of the user's own, put in the recipients file by hand, backs up and restores with --identity.
age-keygen -o "$tmp/own.key" 2> /dev/null
printf 'GITHUB_TOKEN=%s\n' "$(fresh)" > "$tmp/files/own.txt" && cp "$tmp/files/own.txt" "$tmp/files/own.orig"
age-keygen -y "$tmp/own.key" > "$choice/backup-recipients.txt"
"$here/scrubscript.py" --apply "$tmp/files/own.txt" > /dev/null 2>&1
grep -qF '[redacted]' "$tmp/files/own.txt" && "$here/scrubscript.py" --restore --identity "$tmp/own.key" "$tmp/files/own.txt" < /dev/null > "$tmp/own.out" 2>&1 \
    && cmp -s "$tmp/files/own.txt" "$tmp/files/own.orig" && ok "a key of the user's own backs up, and restores with --identity" \
    || bad "a key of the user's own backs up, and restores with --identity: $(cat "$tmp/own.out")"

# Opted out: a scrub writes no backup, and a restore says there is nothing to put back.
at_terminal "$here/scrubscript.py" --no-backups > /dev/null 2>&1
rm -rf "$backups"
printf 'GITHUB_TOKEN=%s\n' "$(fresh)" > "$tmp/files/out.txt"
"$here/scrubscript.py" --apply "$tmp/files/out.txt" > /dev/null 2>&1
rc=0; "$here/scrubscript.py" --restore "$tmp/files/out.txt" < /dev/null > "$tmp/nothing.out" 2>&1 || rc=$?
if grep -qF '[redacted]' "$tmp/files/out.txt" && [ ! -e "$backups" ] && [ $rc != 0 ] && grep -q 'nothing to put back' "$tmp/nothing.out"; then
    ok "opted out: a scrub writes no backup, and a restore finds nothing"
else bad "opted out: a scrub writes no backup, and a restore finds nothing: $(cat "$tmp/nothing.out")"; fi

[ $fail = 0 ] && echo "all passed" || exit 1
