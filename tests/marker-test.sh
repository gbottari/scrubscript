#!/usr/bin/env bash
# Tests the marker live redaction leaves, [redacted:<id>]. A marker already in text is
# not a secret: filtering or scrubbing that text again leaves it byte for byte, even
# when a rule's match runs through it, across a line break, or lands on its id, and
# what stands around it in such a match is still redacted.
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

[ $fail = 0 ] && echo "all passed" || exit 1
