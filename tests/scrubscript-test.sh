#!/bin/bash
# Tests scrubscript on a fake projects tree with fake credentials: a dry run changes
# nothing, --apply redacts each credential across the transcript and tool-results while
# JSONL stays valid and mtime is kept, the text around a credential and near-misses
# stay, and no credential is printed. A session some process names (an open file, its
# command line, the session registry) or one written in the quiet period is skipped,
# --ended shortens that period, and --all --apply records the scrub so the next --all
# skips untouched sessions but rescans one written or skipped since.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
# Resolved, because macOS reaches its temp folder through a symlink.
tmp="$(cd "$(mktemp -d)" && pwd -P)"
holder=
trap '[[ -n "$holder" ]] && kill "$holder" 2>/dev/null; rm -rf "$tmp"' EXIT
export SCRUBSCRIPT_PROJECTS="$tmp/projects"
export SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json"
export SCRUBSCRIPT_REGISTRY="$tmp/registry"
# Away from the rules file of whoever runs the test.
export XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES
mkdir -p "$tmp/registry"

sid=11111111-2222-4333-8444-555555555555
proj="$tmp/projects/-home-someone"
mkdir -p "$proj/$sid/tool-results"

# Fake credentials of real shapes (two GitHub tokens, a GitLab token, an AWS key id).
# Each is joined from two pieces so this file holds no credential-shaped literal: a
# secret scanner run over the repo finds nothing, and the files written below still
# carry whole ones.
key1="gh""p_R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"
key2="gl""pat-x7Kq2mVb9TzL4pNc8RyH"
key3="gh""p_k9WmT2xVb7QpL4zNc8RyH3sJd6FgA1uEoX5i"
aws="AK""IAZ7Q2M4N6P5R3TXV2"
python3 - "$proj/$sid.jsonl" "$key1" "$key2" "$aws" <<'EOF'
import json, sys
path, k1, k2, aws = sys.argv[1:]
lines = [
    {"type": "user", "message": {"content": "line\nGITHUB_TOKEN=" + k1 + "\n  'name': 'ci'"}},
    {"type": "assistant", "message": {"content": "curl -H 'PRIVATE-TOKEN: " + k2 + "' https://x"}},
    {"type": "assistant", "message": {"content": "export AWS_ACCESS_KEY_ID=" + aws}},
    {"type": "user", "message": {"content": "KeyError: 'abcdefghijkl' Error:SomethingWentWrong Time:1234567890123"}},
    # Joined for the same reason: a stock scan reads the flag after "oauth-…" as a key.
    {"type": "assistant", "message": {"betas": ["oauth-2025-04-20", "interleaved-" + "thinking-2025-05-14"]}},
]
with open(path, "w") as f:
    f.writelines(json.dumps(l) + "\n" for l in lines)
EOF
printf 'header\n"token %s",\n' "$key3" > "$proj/$sid/tool-results/out.txt"
# GNU and BSD disagree on how touch and stat take and print a time, so times go
# through Python.
aged() { python3 -c 'import os, sys, time
t = time.time() - 60 * float(sys.argv[1])
for path in sys.argv[2:]: os.utime(path, (t, t))' "$@"; }
mtime() { python3 -c 'import os, sys; print(os.stat(sys.argv[1]).st_mtime_ns)' "$1"; }
find "$tmp/projects" -exec touch -t 202601020304.05 {} +
before_mtime=$(mtime "$proj/$sid.jsonl")
cp -a "$tmp/projects" "$tmp/orig"

fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }
leaks() { grep -qF -e "$key1" -e "$key2" -e "$key3" -e "$aws" "$1"; }

"$here/scrubscript.py" "$sid" > "$tmp/dry.out"
if diff -r "$tmp/orig" "$tmp/projects" > /dev/null; then pass "dry run changes nothing"; else fail "dry run changes nothing"; fi
if grep -q 'would redact 3 secret' "$tmp/dry.out" && grep -q 'would redact 1 secret.*out.txt' "$tmp/dry.out"; then
    pass "dry run reports both files"
else fail "dry run reports both files: $(cat "$tmp/dry.out")"; fi

"$here/scrubscript.py" --apply "$sid" > "$tmp/apply.out"
if leaks "$proj/$sid.jsonl" || leaks "$proj/$sid/tool-results/out.txt"; then fail "every key redacted"; else pass "every key redacted"; fi
if grep -qF 'GITHUB_TOKEN=[redacted]' "$proj/$sid.jsonl" && grep -qF '"token [redacted]"' "$proj/$sid/tool-results/out.txt"; then
    pass "text beside a credential kept"
else fail "text beside a credential kept"; fi
if grep -qF "KeyError: 'abcdefghijkl' Error:SomethingWentWrong Time:1234567890123" "$proj/$sid.jsonl" \
    && grep -qF 'interleaved-thinking-2025-05-14' "$proj/$sid.jsonl"; then
    pass "near-misses left alone"
else fail "near-misses left alone"; fi
if jq -c . "$proj/$sid.jsonl" > /dev/null 2>&1; then pass "JSONL still parses"; else fail "JSONL still parses"; fi
if [[ $(mtime "$proj/$sid.jsonl") == "$before_mtime" ]]; then pass "mtime kept"; else fail "mtime kept"; fi
if leaks "$tmp/dry.out" || leaks "$tmp/apply.out"; then fail "no key value printed"; else pass "no key value printed"; fi

restore() { rm -rf "$tmp/projects" && cp -a "$tmp/orig" "$tmp/projects"; }

# Each signal alone marks the session in use; it must come out untouched.
skipped_while() { # name; the holder is already running as $holder, or a registry entry exists
    "$here/scrubscript.py" --apply "$sid" > "$tmp/live.out" 2>&1
    if grep -q 'a process still names it' "$tmp/live.out" && diff -r "$tmp/orig" "$tmp/projects" > /dev/null; then
        pass "in use by $1: skipped"
    else fail "in use by $1: skipped: $(cat "$tmp/live.out")"; fi
}
# Processes are read from /proc where there is one and from ps and lsof elsewhere; a
# /proc that does not exist puts the second way under test on Linux too.
for procfs in /proc "$tmp/no-proc"; do
    export SCRUBSCRIPT_PROC="$procfs"
    [[ -d $procfs ]] && via="/proc" || via="ps and lsof"
    restore
    # shellcheck disable=SC2217  # the redirect is the point: sleep holds the file open
    sleep 300 < "$proj/$sid/tool-results/out.txt" & holder=$!
    skipped_while "an open file, read from $via"
    kill "$holder"; holder=
    restore
    python3 -c 'import time; time.sleep(300)' --resume "$sid" & holder=$!
    skipped_while "a command line, read from $via"
    kill "$holder"; holder=
done
unset SCRUBSCRIPT_PROC
restore
printf '{"pid": %s, "sessionId": "%s"}\n' "$$" "$sid" > "$tmp/registry/$$.json"
skipped_while "the session registry"
rm "$tmp/registry/$$.json"

restore
aged 30 "$proj/$sid.jsonl"
"$here/scrubscript.py" --apply "$sid" > "$tmp/ended1.out"
"$here/scrubscript.py" --apply --ended "$sid" > "$tmp/ended2.out"
if grep -q 'SKIP session' "$tmp/ended1.out" && ! leaks "$proj/$sid.jsonl"; then
    pass "--ended scrubs a session the full quiet period would skip"
else fail "--ended scrubs a session the full quiet period would skip: $(cat "$tmp/ended1.out" "$tmp/ended2.out")"; fi

restore
touch "$proj/$sid/tool-results/out.txt"
"$here/scrubscript.py" --apply "$sid" > "$tmp/quiet.out"
if grep -q "SKIP session $sid" "$tmp/quiet.out" && leaks "$proj/$sid.jsonl"; then
    pass "recently written session skipped"
else fail "recently written session skipped: $(cat "$tmp/quiet.out")"; fi

status=0
"$here/scrubscript.py" --status > "$tmp/status1.out" || status=$?
if [[ $status == 3 ]] && grep -q 'no full scrub' "$tmp/status1.out"; then pass "--status with no record exits 3"
else fail "--status with no record exits 3: exit $status"; fi

# Quiet period 0, so a write right after the scrub counts as newer than it.
export SCRUBSCRIPT_QUIET_MINUTES=0
restore
"$here/scrubscript.py" --all --apply > "$tmp/all1.out"
"$here/scrubscript.py" --all > "$tmp/all2.out"
if [[ -f "$SCRUBSCRIPT_STATE" ]] && grep -q '1 unchanged since the last full scrub' "$tmp/all2.out" \
    && ! grep -q 'would redact' "$tmp/all2.out"; then
    pass "full scrub recorded, untouched session skipped next time"
else fail "full scrub recorded, untouched session skipped next time: $(cat "$tmp/all2.out")"; fi
if "$here/scrubscript.py" --status | grep -q '0 session(s) to scan'; then pass "--status after a full scrub"
else fail "--status after a full scrub"; fi
printf '{"c":"token %s"}\n' "$key1" >> "$proj/$sid.jsonl"
"$here/scrubscript.py" --all > "$tmp/all3.out"
if grep -q 'would redact 1 secret' "$tmp/all3.out"; then
    pass "session written since the scrub is rescanned"
else fail "session written since the scrub is rescanned: $(cat "$tmp/all3.out")"; fi
# A session skipped for its quiet period must not count as scrubbed afterwards.
restore && rm -f "$SCRUBSCRIPT_STATE"
aged 30 "$proj/$sid.jsonl"
SCRUBSCRIPT_QUIET_MINUTES=60 "$here/scrubscript.py" --all --apply > "$tmp/all4.out"
"$here/scrubscript.py" --all > "$tmp/all5.out"
if grep -q "SKIP session" "$tmp/all4.out" && grep -q 'would redact 3 secret' "$tmp/all5.out"; then
    pass "session skipped as recent is rescanned"
else fail "session skipped as recent is rescanned: $(cat "$tmp/all4.out" "$tmp/all5.out")"; fi
if leaks "$tmp/all1.out" || leaks "$tmp/all2.out" || leaks "$tmp/all3.out"; then fail "--all prints no key value"; else pass "--all prints no key value"; fi

# A session in use during a full scrub is pinned, however old its files are.
restore && rm -f "$SCRUBSCRIPT_STATE"
python3 -c 'import time; time.sleep(300)' --resume "$sid" & holder=$!
"$here/scrubscript.py" --all --apply > "$tmp/pin1.out"
kill "$holder"; holder=
"$here/scrubscript.py" --all > "$tmp/pin2.out"
if grep -q 'a process still names it' "$tmp/pin1.out" && grep -q 'would redact 3 secret' "$tmp/pin2.out"; then
    pass "session in use during a full scrub is rescanned"
else fail "session in use during a full scrub is rescanned: $(cat "$tmp/pin1.out" "$tmp/pin2.out")"; fi

# Without a systemd user manager (a systemd-run that fails its probe) --all still runs
# each session, with no memory cap, and says so.
mkdir -p "$tmp/nosystemd"
printf '#!/bin/sh\nexit 1\n' > "$tmp/nosystemd/systemd-run" && chmod +x "$tmp/nosystemd/systemd-run"
restore && rm -f "$SCRUBSCRIPT_STATE"
PATH="$tmp/nosystemd:$PATH" "$here/scrubscript.py" --all --apply > "$tmp/nosd.out" 2> "$tmp/nosd.err"
if ! leaks "$proj/$sid.jsonl" && grep -q 'without a memory cap' "$tmp/nosd.err"; then
    pass "--all runs without a systemd user manager"
else fail "--all runs without a systemd user manager: $(cat "$tmp/nosd.out" "$tmp/nosd.err")"; fi

# Secrets whose byte-level replace would break the JSON, and one inside base64: each
# is redacted, every line still parses, and a token beside them is not left behind.
# The JWT and the private key are built here, for the reason the tokens above are.
mkdir -p "$tmp/shapes"
python3 - "$tmp/shapes/t.jsonl" "$tmp/shapes/planted.json" "$aws" "$key1" <<'EOF'
import json, base64, sys
out, planted, aws, token = sys.argv[1:]

def b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()

signature = base64.urlsafe_b64encode(b"CurbedSignatureTestOnly123456").rstrip(b"=").decode()
jwt = ".".join([b64url({"alg": "HS256", "typ": "JWT"}), b64url({"sub": "user-3f9a2c", "iat": 1700000000}), signature])
body = base64.b64encode(bytes(range(7, 70))).decode()
dashes = "-" * 5
begin = dashes + "BEGIN RSA PRIVATE " + "KEY" + dashes
end = dashes + "END RSA PRIVATE " + "KEY" + dashes
pem = begin + "\n" + body + "\n" + end
blob = base64.b64encode(("# deploy env\nexport AWS_ACCESS_KEY_ID=" + aws + "\nexport REGION=us-west-2\n").encode()).decode()
lines = [
    {"m": "curl -H \"Authorization: Bearer " + jwt + "\" https://x"},  # jwt swallows the \ of \"
    {"m": json.dumps({"stdout": pem})},                                 # key escaped twice
    {"a": begin, "b": body + end},                                      # match spans two strings
    {"m": "base64 of deploy.env: " + blob + " end"},                    # found only by decoding
    {"m": "token " + token},
]
open(out, "w").writelines(json.dumps(l) + "\n" for l in lines)
json.dump([jwt[:20], body[:20], aws, token], open(planted, "w"))
EOF
"$here/scrubscript.py" --apply "$tmp/shapes/t.jsonl" > "$tmp/shapes.out" 2>&1
if python3 - "$tmp/shapes/t.jsonl" "$tmp/shapes/planted.json" <<'EOF'
import json, base64, re, sys
raw = open(sys.argv[1]).read()
docs = [json.loads(l) for l in raw.splitlines()]
for leak in json.load(open(sys.argv[2])):
    assert leak not in raw, leak
assert docs[0]["m"] == 'curl -H "Authorization: Bearer [redacted]" https://x', docs[0]
assert set(docs[2]) == {"a", "b"}, docs[2]
blob = re.search(r"[A-Za-z0-9+/=]{24,}", docs[3]["m"]).group(0)
assert b"AWS_ACCESS_KEY_ID=[redacted]\nexport REGION" in base64.b64decode(blob), "base64 not re-encoded"
assert docs[4]["m"] == "token [redacted]"
EOF
then pass "escape-splitting, straddling and base64 secrets redacted, JSON intact"
else fail "escape-splitting, straddling and base64 secrets redacted, JSON intact: $(cat "$tmp/shapes.out")"; fi

# Nothing above asked for a backup, so none was made. --backup keeps each original,
# secrets and all, where only its owner can read it, and a later pass keeps that copy.
if [[ ! -e "$tmp/backup" ]]; then pass "no copy is kept without --backup"; else fail "no copy is kept without --backup"; fi
restore
"$here/scrubscript.py" --apply --backup "$tmp/backup" "$sid" > "$tmp/backup1.out"
"$here/scrubscript.py" --apply --backup "$tmp/backup" "$sid" > "$tmp/backup2.out"
if python3 - "$tmp/backup" "$tmp/orig" "$sid" <<'EOF'
import os, stat, sys
from pathlib import Path
backup, orig, sid = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
copies = sorted(p for p in backup.rglob("*") if p.is_file())
originals = {p.name: p.read_bytes() for p in orig.rglob("*") if p.is_file()}
assert len(copies) == 2, copies
for copy in copies:
    name = copy.name.rsplit(".", 1)[0]
    assert copy.read_bytes() == originals[name], f"{copy} is not the original"
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600, oct(copy.stat().st_mode)
assert stat.S_IMODE(backup.stat().st_mode) == 0o700, oct(backup.stat().st_mode)
EOF
then pass "--backup keeps each original once, owner-only"
else fail "--backup keeps each original once, owner-only: $(cat "$tmp/backup1.out")"; fi
if grep -q "original kept in $tmp/backup" "$tmp/backup1.out" && ! leaks "$proj/$sid.jsonl" && ! leaks "$tmp/backup1.out"; then
    pass "--backup still redacts and says where the original is"
else fail "--backup still redacts and says where the original is: $(cat "$tmp/backup1.out")"; fi

# A rules file adds a shape no stock rule knows: named by --rules or found at the
# default path it is redacted, without one it is left, and it voids the recorded scrub.
mkdir -p "$tmp/rules"
ticket="ACME-7Q2M4N6P5R3T"
cat > "$tmp/rules/extra.toml" <<'EOF'
[[rules]]
id = "acme-ticket"
description = "An internal ticket id"
regex = '''ACME-[A-Z0-9]{12}'''
EOF
plant() { printf '{"m":"see %s for details"}\n' "$ticket" > "$tmp/rules/t.jsonl"; }
plant
"$here/scrubscript.py" --apply "$tmp/rules/t.jsonl" > "$tmp/rules0.out"
"$here/scrubscript.py" --apply --rules "$tmp/rules/extra.toml" "$tmp/rules/t.jsonl" > "$tmp/rules1.out"
if grep -q 'no secrets found' "$tmp/rules0.out" && grep -qF '"see [redacted] for details"' "$tmp/rules/t.jsonl"; then
    pass "--rules redacts a shape the stock rules leave"
else fail "--rules redacts a shape the stock rules leave: $(cat "$tmp/rules0.out" "$tmp/rules1.out")"; fi
plant
mkdir -p "$XDG_CONFIG_HOME/scrubscript" && cp "$tmp/rules/extra.toml" "$XDG_CONFIG_HOME/scrubscript/rules.toml"
"$here/scrubscript.py" --apply "$tmp/rules/t.jsonl" > "$tmp/rules2.out"
if grep -qF '"see [redacted] for details"' "$tmp/rules/t.jsonl"; then pass "rules file at the default path is read"
else fail "rules file at the default path is read: $(cat "$tmp/rules2.out")"; fi
rm -r "$XDG_CONFIG_HOME/scrubscript"
restore && rm -f "$SCRUBSCRIPT_STATE"
"$here/scrubscript.py" --all --apply > /dev/null
status=0
"$here/scrubscript.py" --status > /dev/null || status=$?
changed=0
"$here/scrubscript.py" --rules "$tmp/rules/extra.toml" --status > /dev/null || changed=$?
if [[ $status == 0 && $changed == 3 ]]; then pass "a rules change voids the recorded scrub"
else fail "a rules change voids the recorded scrub: exit $status then $changed"; fi
missing=0
"$here/scrubscript.py" --rules "$tmp/rules/none.toml" "$tmp/rules/t.jsonl" > "$tmp/rules3.out" 2>&1 || missing=$?
if [[ $missing != 0 ]] && grep -q 'no such file' "$tmp/rules3.out"; then pass "a named rules file that is missing stops the run"
else fail "a named rules file that is missing stops the run: exit $missing"; fi

# Without a scanner there is no detection, so a run stops and says what to install.
nosc=0
SCRUBSCRIPT_SCANNER="$tmp/no-scanner" "$here/scrubscript.py" "$tmp/rules/t.jsonl" > "$tmp/nosc.out" 2>&1 || nosc=$?
if [[ $nosc != 0 ]] && grep -q 'no secret scanner is installed' "$tmp/nosc.out"; then pass "a missing scanner stops the run"
else fail "a missing scanner stops the run: exit $nosc"; fi

# The scanner is gitleaks when both are installed, Betterleaks when it alone is, and
# whatever SCRUBSCRIPT_SCANNER names. A stand-in named betterleaks that hands its
# arguments to gitleaks shows a second scanner is driven the same way.
if python3 - "$here/scrubscript.py" <<'EOF'
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("scrubscript", sys.argv[1])
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
os.environ.pop("SCRUBSCRIPT_SCANNER", None)
installed = set()
tool.shutil.which = lambda name: f"/bin/{name}" if name in installed else None
assert tool.scanner() is None
installed.add("betterleaks")
assert tool.scanner() == "/bin/betterleaks", tool.scanner()
installed.add("gitleaks")
assert tool.scanner() == "/bin/gitleaks", tool.scanner()
os.environ["SCRUBSCRIPT_SCANNER"] = "betterleaks"
assert tool.scanner() == "/bin/betterleaks", tool.scanner()
EOF
then pass "scanner choice: gitleaks, else Betterleaks, else the one named"
else fail "scanner choice: gitleaks, else Betterleaks, else the one named"; fi
mkdir -p "$tmp/standin"
printf '#!/bin/sh\nexec "%s" "$@"\n' "$(command -v gitleaks)" > "$tmp/standin/betterleaks" && chmod +x "$tmp/standin/betterleaks"
plant
SCRUBSCRIPT_SCANNER="$tmp/standin/betterleaks" "$here/scrubscript.py" --apply --rules "$tmp/rules/extra.toml" "$tmp/rules/t.jsonl" > "$tmp/standin.out"
if grep -qF '"see [redacted] for details"' "$tmp/rules/t.jsonl"; then pass "a named scanner does the detection"
else fail "a named scanner does the detection: $(cat "$tmp/standin.out")"; fi

# The plugin manifest carries the version a second time; the two must agree.
manifest=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$here/.claude-plugin/plugin.json")
if [[ $("$here/scrubscript.py" --version) == "scrubscript $manifest" ]]; then pass "--version matches the plugin manifest"
else fail "--version matches the plugin manifest: $("$here/scrubscript.py" --version) against $manifest"; fi

[[ $fails == 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }
