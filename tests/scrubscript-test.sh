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
unset SCRUBSCRIPT_RULES CLAUDECODE
# As a user who set up backups: without a backup key no scrub rewrites a file. The key
# pair is made here; its secret half stands in for the recovery code.
mkdir -p "$tmp/config/scrubscript"
age-keygen -o "$tmp/default.key" 2> /dev/null && age-keygen -y "$tmp/default.key" > "$tmp/config/scrubscript/backup-recipients.txt"
mkdir -p "$tmp/registry"

# Ends in this run's process id: a suite running beside this one must not hold a
# session of the same name, or each sees the other's as in use.
sid=$(printf '11111111-2222-4333-8444-%012d' "$$")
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
# Airtable's object ids are names, not keys, and its legacy API key has the same shape.
body="Q7rTz2KpW9mXaB"
printf '{"key": "%s"}\nAIRTABLE_BASE=%s\nairtable key: %s\n' "fld$body" "app$body" "key$body" \
    | "$here/scrubscript.py" --filter > "$tmp/airtable.out"
if grep -qF "\"key\": \"fld$body\"" "$tmp/airtable.out" && grep -qF "AIRTABLE_BASE=app$body" "$tmp/airtable.out" \
    && grep -qF 'airtable key: [redacted]' "$tmp/airtable.out"; then
    pass "Airtable ids left alone, its key still redacted"
else fail "Airtable ids left alone, its key still redacted: $(cat "$tmp/airtable.out")"; fi
# A PostHog personal key as an MCP server's config holds it: behind "Bearer ", and alone
# inside a transcript's JSON. Each in a text of its own, since a value found once is
# replaced everywhere. A project key of the same shape is public and stays.
# PostHog issues a personal key with 48 or 49 characters after the prefix; a shorter one must match too.
b62() { python3 -c 'import secrets, string, sys; a = string.ascii_letters + string.digits; print("".join(secrets.choice(a) for _ in range(int(sys.argv[1]))))' "$1"; }
bearer="ph""x_$(b62 48)"; alone="ph""x_$(b62 49)"; older="ph""x_$(b62 43)"; project="ph""c_$(b62 44)"
printf '[mcp_servers.posthog.env]\nPOSTHOG_AUTH_HEADER = "Bearer %s"\nPOSTHOG_OLD_HEADER = "Bearer %s"\nPOSTHOG_PROJECT_KEY = "%s"\n' "$bearer" "$older" "$project" \
    | "$here/scrubscript.py" --filter > "$tmp/posthog.out"
python3 -c 'import json, sys; print(json.dumps({"content": "[env]\nPOSTHOG_PERSONAL_KEY = \"%s\"\n" % sys.argv[1]}))' "$alone" \
    | "$here/scrubscript.py" --filter > "$tmp/posthog-json.out"
if grep -qF 'POSTHOG_AUTH_HEADER = "Bearer [redacted]"' "$tmp/posthog.out" && ! grep -qF "$alone" "$tmp/posthog-json.out" \
    && grep -qF 'POSTHOG_OLD_HEADER = "Bearer [redacted]"' "$tmp/posthog.out" \
    && grep -qF "POSTHOG_PROJECT_KEY = \"$project\"" "$tmp/posthog.out"; then
    pass "a PostHog personal key redacted behind Bearer and in JSON, a project key left alone"
else fail "a PostHog personal key redacted behind Bearer and in JSON, a project key left alone:\
 behind Bearer $(grep -c "$bearer" "$tmp/posthog.out"), older $(grep -c "$older" "$tmp/posthog.out"), in JSON $(grep -c "$alone" "$tmp/posthog-json.out"), project key kept $(grep -c "$project" "$tmp/posthog.out")"; fi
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
"$here/scrubscript.py" "$sid" > "$tmp/live-dry.out" 2>&1
if grep -q 'would redact 3 secret' "$tmp/live-dry.out"; then pass "a dry run reads a session in use"
else fail "a dry run reads a session in use: $(cat "$tmp/live-dry.out")"; fi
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
if grep -q "SKIP session $sid: written or started in the last 60 min; add --ended" "$tmp/quiet.out" && leaks "$proj/$sid.jsonl"; then
    pass "recently written session skipped, with the way past the quiet period"
else fail "recently written session skipped, with the way past the quiet period: $(cat "$tmp/quiet.out")"; fi
"$here/scrubscript.py" "$sid" > "$tmp/quiet-dry.out"
if grep -q 'would redact 3 secret' "$tmp/quiet-dry.out"; then pass "a dry run reads a recently written session"
else fail "a dry run reads a recently written session: $(cat "$tmp/quiet-dry.out")"; fi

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
if tail -1 "$tmp/all1.out" | grep -qx 'redacted 4 secrets in 1 session: 2 github-pat, 1 aws-access-token, 1 gitlab-pat'; then
    pass "--all --apply ends with the count of what it redacted"
else fail "--all --apply ends with the count of what it redacted: $(tail -1 "$tmp/all1.out")"; fi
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

# The closing count of a dry run over every session: distinct secrets, the sessions
# holding one and a count per rule. A second session repeats key1, which counts once.
restore && rm -f "$SCRUBSCRIPT_STATE"
sid2=22222222-3333-4444-8555-666666666666
printf '{"c":"again %s"}\n' "$key1" > "$proj/$sid2.jsonl"
"$here/scrubscript.py" --all > "$tmp/count.out"
rm "$proj/$sid2.jsonl"
if tail -1 "$tmp/count.out" | grep -qx 'found 4 secrets in 2 sessions: 2 github-pat, 1 aws-access-token, 1 gitlab-pat' \
    && ! leaks "$tmp/count.out" && diff -r "$tmp/orig" "$tmp/projects" > /dev/null; then
    pass "a dry run over every session ends with the count, and changes nothing"
else fail "a dry run over every session ends with the count, and changes nothing: $(cat "$tmp/count.out")"; fi
"$here/scrubscript.py" --all --apply > /dev/null
"$here/scrubscript.py" --all > "$tmp/count2.out"
if tail -1 "$tmp/count2.out" | grep -qx 'no secrets found in 0 sessions; the 1 unchanged since the last full scrub were not read, --full reads them'; then
    pass "the count says which sessions it did not read"
else fail "the count says which sessions it did not read: $(cat "$tmp/count2.out")"; fi
# Each file outside a session that holds a secret counts once: two pastes no prompt
# names are two other files, though one run reads the whole paste cache.
restore && mkdir -p "$tmp/paste-cache"
printf 'token %s\n' "$key1" > "$tmp/paste-cache/aaaaaaaaaaaaaaaa.txt"
printf 'token %s\n' "$key3" > "$tmp/paste-cache/bbbbbbbbbbbbbbbb.txt"
"$here/scrubscript.py" --all --full > "$tmp/others.out"
rm -rf "$tmp/paste-cache"
if tail -1 "$tmp/others.out" | grep -qx 'found 4 secrets in 1 session and 2 other files (prompt history, pastes, debug logs): 2 github-pat, 1 aws-access-token, 1 gitlab-pat'; then
    pass "the count takes each file outside a session as one"
else fail "the count takes each file outside a session as one: $(tail -1 "$tmp/others.out")"; fi
# A run killed while it lists its secrets leaves a cut-off last line. The count is made
# from the whole lines, so the full scrub is still recorded after it.
mkdir -p "$tmp/tally"
printf '{"rule": "github-pat", "sha256": "aa"}\n{"rule": "gitl' > "$tmp/tally/0.jsonl"
if PYTHONPATH="$here" python3 -c 'import scrubscript, sys; print(scrubscript.closing_count(sys.argv[1], 1, True, 0, 0))' "$tmp/tally" > "$tmp/cut.out" 2>&1 \
    && grep -qx 'redacted 1 secret in 1 session: 1 github-pat' "$tmp/cut.out"; then
    pass "a cut-off line in a run's list of secrets does not stop the count"
else fail "a cut-off line in a run's list of secrets does not stop the count: $(tail -1 "$tmp/cut.out")"; fi

# A session in use during a full scrub is pinned, however old its files are.
restore && rm -f "$SCRUBSCRIPT_STATE"
python3 -c 'import time; time.sleep(300)' --resume "$sid" & holder=$!
"$here/scrubscript.py" --all --apply > "$tmp/pin1.out"
kill "$holder"; holder=
"$here/scrubscript.py" --all > "$tmp/pin2.out"
if grep -q 'a process still names it' "$tmp/pin1.out" && grep -q 'would redact 3 secret' "$tmp/pin2.out"; then
    pass "session in use during a full scrub is rescanned"
else fail "session in use during a full scrub is rescanned: $(cat "$tmp/pin1.out" "$tmp/pin2.out")"; fi
# The closing count must not read as an all-clear for a session that was never read.
if tail -1 "$tmp/pin1.out" | grep -qx 'no secrets found in 0 sessions; 1 session skipped or failed'; then
    pass "the count leaves out a session skipped as in use, and says so"
else fail "the count leaves out a session skipped as in use, and says so: $(tail -1 "$tmp/pin1.out")"; fi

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

# A private key printed the way it is written runs over line breaks, so no one line
# holds the match. In a plain file the match is replaced as one piece; in JSONL each
# record's part is cut where it lies, and every record still parses.
python3 - "$tmp/shapes/key.txt" "$tmp/shapes/records.jsonl" "$tmp/shapes/planted-lines.json" <<'EOF'
import base64, json, sys
plain, records, planted = sys.argv[1:]
body = [base64.b64encode(bytes(range(i, i + 48))).decode() for i in (7, 60, 120)]
dashes = "-" * 5
begin = dashes + "BEGIN RSA PRIVATE " + "KEY" + dashes
end = dashes + "END RSA PRIVATE " + "KEY" + dashes
open(plain, "w").write("$ cat deploy.key\n" + "\n".join([begin, *body, end]) + "\n$ echo done\n")
open(records, "w").writelines(json.dumps({"m": part}) + "\n" for part in ["before", begin, *body, end, "after"])
json.dump(body, open(planted, "w"))
EOF
cp "$tmp/shapes/key.txt" "$tmp/shapes/key.orig" && cp "$tmp/shapes/records.jsonl" "$tmp/shapes/records.orig"
"$here/scrubscript.py" --apply "$tmp/shapes/key.txt" "$tmp/shapes/records.jsonl" > "$tmp/lines.out" 2>&1
"$here/scrubscript.py" "$tmp/shapes/key.txt" "$tmp/shapes/records.jsonl" > "$tmp/lines2.out" 2>&1
if grep -q 'no secrets found' "$tmp/lines2.out" && python3 - "$tmp/shapes/key.txt" "$tmp/shapes/records.jsonl" "$tmp/shapes/planted-lines.json" <<'EOF'
import json, sys
plain, records = open(sys.argv[1]).read(), open(sys.argv[2]).read()
for part in json.load(open(sys.argv[3])):
    assert part not in plain and part not in records, "a line of the key is left"
assert plain == "$ cat deploy.key\n[redacted]\n$ echo done\n", plain
docs = [json.loads(l) for l in records.splitlines()]
assert docs[0] == {"m": "before"} and docs[-1] == {"m": "after"} and len(docs) == 7, docs
EOF
then pass "a key that runs over line breaks is redacted, in a plain file and across JSONL records"
else fail "a key that runs over line breaks is redacted, in a plain file and across JSONL records: $(cat "$tmp/lines.out" "$tmp/lines2.out")"; fi
# A JSON file can be one document over many lines, as Gemini CLI writes its chats, so
# no line parses alone. Its secrets are redacted, one in a string value and a key whose
# lines are entries of an array, and the document still parses.
python3 - "$tmp/shapes/chat.json" "$key1" <<'EOF'
import base64, json, sys
path, token = sys.argv[1:]
body = [base64.b64encode(bytes(range(i, i + 48))).decode() for i in (7, 60, 120)]
dashes = "-" * 5
lines = [dashes + "BEGIN RSA PRIVATE " + "KEY" + dashes, *body, dashes + "END RSA PRIVATE " + "KEY" + dashes]
doc = {"sessionId": "x", "messages": [{"type": "user", "content": "export GITHUB_TOKEN=" + token},
                                      {"type": "gemini", "content": "ok", "lines": lines}]}
json.dump(doc, open(path, "w"), indent=2)
EOF
"$here/scrubscript.py" --apply "$tmp/shapes/chat.json" > "$tmp/document.out" 2>&1
if ! leaks "$tmp/shapes/chat.json" && python3 - "$tmp/shapes/chat.json" <<'EOF'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["messages"][0]["content"] == "export GITHUB_TOKEN=[redacted]", doc
assert doc["messages"][1]["content"] == "ok" and len(doc["messages"][1]["lines"]) == 5, doc
assert not any("BEGIN RSA" in line or len(line) > 40 for line in doc["messages"][1]["lines"][1:-1]), doc
EOF
then pass "a JSON document over many lines is redacted and still parses"
else fail "a JSON document over many lines is redacted and still parses: $(cat "$tmp/document.out")"; fi
# The lines are cut by the line number gitleaks gave, so they must still hold the match.
if python3 - "$here" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import scrubscript
pieces = [b"BEGIN", b"body", b"END"]
assert scrubscript.redact_spanning([b"x BEGIN\n", b"body\n", b"END y\n"], pieces, False) == [b"x [redacted] y\n"]
assert scrubscript.redact_spanning([b"x BEGIN\n", b"other\n", b"END y\n"], pieces, False) is None
EOF
then pass "lines that no longer hold a reported match are left alone"
else fail "lines that no longer hold a reported match are left alone"; fi

# A double-quoted value that only generic-api-key finds: in a transcript its quotes are
# stored as \", once for text a tool printed and twice for a transcript quoted inside
# another, as a subagent's is. Each is redacted, by a scrub of a .jsonl and of a .json
# file and by --filter with and without --json, and nothing else on its line changes.
python3 - "$tmp/quoted" <<'EOF'
import json, os, random, string, sys
folder = sys.argv[1]
os.makedirs(folder)
pick = random.Random(os.urandom(8))
values = []
# Letters and digits by turns: generic-api-key passes over a value holding a stopword
# such as "info", which one random value in a hundred does.
def value():
    values.append("".join(pick.choice(string.ascii_letters) + pick.choice(string.digits) for _ in range(20)))
    return values[-1]
def record(text):
    return {"type": "user", "message": {"content": [{"type": "tool_result", "content": text}]}}
forms = [lambda v: 'DEPLOY_API_KEY = "%s"' % v, lambda v: 'export DEPLOY_API_KEY="%s"' % v,
         lambda v: 'deploy_api_key: "%s"' % v, lambda v: json.dumps({"deploy_api_key": v})]
lines = [record("$ cat deploy.conf\n" + form(value()) + "\nok\n") for form in forms]
lines += [record(json.dumps(record(form(value())))) for form in forms[:2]]
with open(os.path.join(folder, "t.jsonl"), "w") as f:
    f.writelines(json.dumps(line) + "\n" for line in lines)
with open(os.path.join(folder, "doc.json"), "w") as f:
    json.dump({"messages": [record(forms[0](value())), record(json.dumps(record(forms[2](value()))))]}, f, indent=2)
for n, form in enumerate(forms):
    with open(os.path.join(folder, "filter%d.in" % n), "w") as f:
        f.write(json.dumps(record(form(value()))) + "\n")
json.dump(values, open(os.path.join(folder, "values.json"), "w"))
EOF
for f in t.jsonl doc.json; do cp "$tmp/quoted/$f" "$tmp/quoted/$f.orig"; done
"$here/scrubscript.py" "$tmp/quoted/t.jsonl" "$tmp/quoted/doc.json" > "$tmp/quoted/dry.out" 2>&1
"$here/scrubscript.py" --apply "$tmp/quoted/t.jsonl" "$tmp/quoted/doc.json" > "$tmp/quoted/apply.out" 2>&1
for n in 0 1 2 3; do
    "$here/scrubscript.py" --filter < "$tmp/quoted/filter$n.in" > "$tmp/quoted/filter$n.out" 2>&1
    "$here/scrubscript.py" --filter --json < "$tmp/quoted/filter$n.in" > "$tmp/quoted/json$n.out" 2>&1
done
if python3 - "$tmp/quoted" <<'EOF'
import json, os, sys
folder = sys.argv[1]
read = lambda name: open(os.path.join(folder, name)).read()
values = json.load(open(os.path.join(folder, "values.json")))
def expected(text):
    for v in values:
        text = text.replace(v, "[redacted]")
    return text
wrong = []
if not ("would redact 6 secret(s)" in read("dry.out") and "would redact 2 secret(s)" in read("dry.out")):
    wrong.append("dry run: " + read("dry.out"))
for name in ("t.jsonl", "doc.json"):
    now, was = read(name), read(name + ".orig")
    if now == was or now != expected(was):
        wrong.append(name + " not redacted to the byte")
    elif name.endswith(".jsonl"):
        [json.loads(line) for line in now.splitlines()]
    else:
        json.loads(now)
for n in range(4):
    for out in ("filter%d.out" % n, "json%d.out" % n):
        was = read("filter%d.in" % n)
        if read(out) == was or read(out) != expected(was):
            wrong.append(out + ": " + read(out))
assert not wrong, "\n".join(wrong)
EOF
then pass "a double-quoted generic secret inside JSON strings, escaped once or twice, is redacted"
else fail "a double-quoted generic secret inside JSON strings, escaped once or twice, is redacted: $(cat "$tmp/quoted/dry.out")"; fi
# generic-api-key matches over a line break, between a name at the end of one line and a
# quoted value at the start of the next. Decoded strings are scanned as the plain text
# they stand for, so a value is found inside JSON exactly where a plain scan of each
# string finds it: not between lines another line stands between, nor across two strings,
# and still from a name on a line of its own with no quote.
if python3 - "$here/scrubscript.py" <<'EOF'
import json, os, random, string, subprocess, sys
pick = random.Random(os.urandom(8))
w = "".join(pick.choice(string.ascii_letters) + pick.choice(string.digits) for _ in range(10))
def found(text):
    out = subprocess.run([sys.executable, sys.argv[1], "--filter"], input=text.encode(), capture_output=True, check=True).stdout
    return w not in out.decode()
def record(*texts):
    return json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": t} for t in texts]}}) + "\n"
asks = 'the "admin" console asks for the password:'
cases = [  # (the strings, whether a plain scan of them finds w)
    (['see "docs" for the api_key:\nthis line has no quote and stands between the two\n"%s" is the widget\n' % w], False),
    # The middle line is too far from a quote to be scanned decoded.
    (['"a" opens it\nthe api_key:\nno quote stands here\n%s is next\n"b" closes it\n' % w], False),
    ([asks, '"%s" was created in the registry\n' % w], False),
    ([asks, 'the registry answered\n"%s" was created\n' % w], False),
    ([asks + '\n"%s" was created in the registry\n' % w], True),
    (['api_key:\n "%s"\n' % w], True),
]
wrong = []
for texts, plain in cases:
    if any(found(t) for t in texts if w in t) != plain:
        wrong.append("plain scan changed: %r" % texts)
    if found(record(*texts)) != plain:
        wrong.append("inside JSON %s: %r" % ("missed" if plain else "found", texts))
assert not wrong, "\n".join(wrong).replace(w, "<w>")
EOF
then pass "inside JSON a value is found across lines only where a plain scan finds it"
else fail "inside JSON a value is found across lines only where a plain scan finds it"; fi
# gitleaks 8.19.1, the oldest that scans a folder, has no --max-decode-depth.
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = --max-decode-depth ] && { echo "Error: unknown flag: --max-decode-depth" >&2; exit 1; }; done\nexec "%s" "$@"\n' \
    "$(command -v gitleaks)" > "$tmp/gitleaks-8.19.1" && chmod +x "$tmp/gitleaks-8.19.1"
SCRUBSCRIPT_GITLEAKS="$tmp/gitleaks-8.19.1" "$here/scrubscript.py" --filter < "$tmp/quoted/filter0.in" > "$tmp/quoted/old.out" 2>&1 || true
if cmp -s "$tmp/quoted/old.out" "$tmp/quoted/filter0.out"; then pass "and by a gitleaks with no --max-decode-depth"
else fail "and by a gitleaks with no --max-decode-depth: $(cat "$tmp/quoted/old.out")"; fi

# --filter redacts text on its way into a transcript: standard input comes out with each
# secret replaced and every other byte as it was, a line that is JSON stays JSON, a key
# over several lines goes as one piece, and text with no secret comes out untouched.
printf 'export GITHUB_TOKEN=%s\nnext line' "$key1" > "$tmp/filter1.in"
printf '{"stdout":"token %s\\n","stderr":""}\n' "$key3" > "$tmp/filter2.in"
printf 'nothing to see\r\n\n  here\n' > "$tmp/filter3.in"
for n in 1 2 3; do "$here/scrubscript.py" --filter < "$tmp/filter$n.in" > "$tmp/filter$n.out"; done
"$here/scrubscript.py" --filter < "$tmp/shapes/key.orig" > "$tmp/filter4.out"
if [[ $(cat "$tmp/filter1.out") == $'export GITHUB_TOKEN=[redacted]\nnext line' && $(wc -l < "$tmp/filter1.out") -eq 1 ]] \
    && [[ $(cat "$tmp/filter2.out") == '{"stdout":"token [redacted]\n","stderr":""}' ]] \
    && cmp -s "$tmp/filter3.in" "$tmp/filter3.out" && [[ $(cat "$tmp/filter4.out") == $'$ cat deploy.key\n[redacted]\n$ echo done' ]]; then
    pass "--filter redacts standard input and changes nothing else"
else fail "--filter redacts standard input and changes nothing else: $(cat "$tmp"/filter?.out)"; fi
nofilter=0
printf 'token %s' "$key1" | SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" "$here/scrubscript.py" --filter > "$tmp/filter5.out" 2> /dev/null || nofilter=$?
if [[ $nofilter != 0 && ! -s "$tmp/filter5.out" ]]; then pass "--filter prints nothing when it cannot scan"
else fail "--filter prints nothing when it cannot scan: exit $nofilter"; fi

# The only backup is the encrypted one: what the scrubs above kept holds no readable
# secret, and a flag that asks for a readable copy is refused before any file is touched.
# The checks below start from no backups.
readable=0
for f in "$tmp/state/backups"/*; do [[ -e $f ]] && leaks "$f" && readable=1; done
if [[ $readable == 0 && -n $(ls "$tmp/state/backups" 2> /dev/null) ]]; then pass "every scrub above kept a backup, and none is readable"
else fail "every scrub above kept a backup, and none is readable"; fi
rm -rf "$tmp/state/backups"
restore
refused=0
"$here/scrubscript.py" --apply --backup "$tmp/backup" "$sid" > "$tmp/backup1.out" 2>&1 || refused=$?
if [[ $refused == 2 && ! -e "$tmp/backup" ]] && diff -r "$tmp/orig" "$tmp/projects" > /dev/null; then
    pass "a readable copy cannot be asked for"
else fail "a readable copy cannot be asked for: exit $refused $(cat "$tmp/backup1.out")"; fi

# The flag that named a key is not an argument, and no key is taken from it.
refused=0
"$here/scrubscript.py" --apply --backup-to "age1notakey" "$sid" > "$tmp/backupto.out" 2>&1 || refused=$?
if [[ $refused == 2 ]] && grep -q 'unrecognized arguments: --backup-to' "$tmp/backupto.out" && diff -r "$tmp/orig" "$tmp/projects" > /dev/null; then
    pass "--backup-to is refused as an unknown argument"
else fail "--backup-to is refused as an unknown argument: exit $refused $(cat "$tmp/backupto.out")"; fi

# A recipients file keeps a backup this machine cannot read: only the lines a scrub changes,
# encrypted by age to a public key. Nothing readable is left beside the redacted file,
# the secret key puts every line back, another key does not, and a file whose backup
# cannot be made is not redacted. The key pair is made here. Each check that needs a key
# of its own sets it for its own run only, and the suite's own key comes back after.
choice="$tmp/config/scrubscript"
backups_on() { printf '%s\n' "$1" > "$choice/backup-recipients.txt"; }
backups_off() { age-keygen -y "$tmp/default.key" > "$choice/backup-recipients.txt"; }
enc="$tmp/state/backups"
age-keygen -o "$tmp/backup.key" 2> /dev/null && to=$(age-keygen -y "$tmp/backup.key")
age-keygen -o "$tmp/other.key" 2> /dev/null
restore
cp "$tmp/shapes/key.orig" "$tmp/shapes/key.txt" && cp "$tmp/shapes/records.orig" "$tmp/shapes/records.jsonl"
backups_on "$to"
"$here/scrubscript.py" --apply "$sid" "$tmp/shapes/key.txt" "$tmp/shapes/records.jsonl" > "$tmp/enc.out"
backups_off
readable=0
# Beside each file's backups is a sidecar that names the file, and holds nothing else.
for f in "$enc"/*; do
    if leaks "$f" || grep -q 'redacted' "$f"; then readable=1; fi
    if [[ $f == *.path ]] && ! [[ $(wc -l < "$f") -eq 1 && -e $(cat "$f") ]]; then readable=1; fi
    if [[ $f != *.age && $f != *.path ]]; then readable=1; fi
done
if ! leaks "$proj/$sid.jsonl" && [[ $(ls "$enc"/*.age | wc -l) -ge 4 && $readable == 0 ]] \
    && [[ $(python3 -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$(ls -d "$enc"/*.age | head -1)") == 0o600 ]]; then
    pass "a backup to a recipient holds nothing readable"
else fail "a backup to a recipient holds nothing readable: $(cat "$tmp/enc.out"; ls -l "$enc")"; fi
files=("$proj/$sid.jsonl" "$proj/$sid/tool-results/out.txt" "$tmp/shapes/key.txt" "$tmp/shapes/records.jsonl")
wrong=0
"$here/scrubscript.py" --restore --identity "$tmp/other.key" "${files[@]}" > "$tmp/enc-wrong.out" 2>&1 || wrong=$?
if [[ $wrong != 0 ]] && ! leaks "$proj/$sid.jsonl" && [[ $(ls "$enc" | wc -l) -ge 4 ]]; then pass "another key restores nothing and keeps the backups"
else fail "another key restores nothing and keeps the backups: exit $wrong $(cat "$tmp/enc-wrong.out")"; fi
"$here/scrubscript.py" --restore --identity "$tmp/backup.key" "${files[@]}" > "$tmp/enc-restore.out" 2>&1
if diff -r "$tmp/orig" "$tmp/projects" > /dev/null && cmp -s "$tmp/shapes/key.txt" "$tmp/shapes/key.orig" \
    && cmp -s "$tmp/shapes/records.jsonl" "$tmp/shapes/records.orig" && [[ -z $(ls "$enc") ]]; then
    pass "the secret key puts every line back, and the backups are used up"
else fail "the secret key puts every line back, and the backups are used up: $(cat "$tmp/enc-restore.out")"; fi
if leaks "$tmp/enc.out" || leaks "$tmp/enc-restore.out"; then fail "no key value printed by a backup or a restore"; else pass "no key value printed by a backup or a restore"; fi

rm -rf "$enc"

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
rm "$XDG_CONFIG_HOME/scrubscript/rules.toml"
restore && rm -f "$SCRUBSCRIPT_STATE"
"$here/scrubscript.py" --all --apply > /dev/null
status=0
"$here/scrubscript.py" --status > /dev/null || status=$?
changed=0
"$here/scrubscript.py" --rules "$tmp/rules/extra.toml" --status > /dev/null || changed=$?
if [[ $status == 0 && $changed == 3 ]]; then pass "a rules change voids the recorded scrub"
else fail "a rules change voids the recorded scrub: exit $status then $changed"; fi
# A scan that finds what an earlier one missed must reach the sessions the earlier one
# recorded as done, so a record made under another SCAN_VERSION is void.
if python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
import scrubscript
recorded = scrubscript.last_full_scrub()[0]
scrubscript.SCAN_VERSION += 1
assert recorded is not None and scrubscript.last_full_scrub()[0] is None, recorded' "$here" 2> "$tmp/scan-version.err"; then
    pass "a change to what the scan finds voids the recorded scrub"
else fail "a change to what the scan finds voids the recorded scrub: $(tail -1 "$tmp/scan-version.err")"; fi
missing=0
"$here/scrubscript.py" --rules "$tmp/rules/none.toml" "$tmp/rules/t.jsonl" > "$tmp/rules3.out" 2>&1 || missing=$?
if [[ $missing != 0 ]] && grep -q 'no such file' "$tmp/rules3.out"; then pass "a named rules file that is missing stops the run"
else fail "a named rules file that is missing stops the run: exit $missing"; fi

# Claude Code keeps what was typed and pasted a second time, beside the projects folder:
# a line per prompt in history.jsonl and a file per large paste in paste-cache. A
# session's scrub redacts its own lines there and the pastes they name. Live sessions
# append to the history, so its redacted copy is put in place only under Claude Code's
# own lock on it, and a prompt appended during the scan, or while the copy was being
# made, is kept. --all reaches what no session's
# scrub does, on a later run too: a prompt whose transcript is gone and a paste no
# prompt names.
hist="$tmp/history.jsonl"
named_paste="$tmp/paste-cache/0123456789abcdef.txt"
stray_paste="$tmp/paste-cache/fedcba9876543210.txt"
gone=99999999-2222-4333-8444-555555555555
key4="gh""p_Zt6YhN3mKq8WvB2xLc5RdF7gJs4PaU9eTo1i"
plant_history() {
    restore && rm -rf "$tmp/paste-cache" "$hist.lock" "$SCRUBSCRIPT_STATE" && mkdir -p "$tmp/paste-cache"
    printf 'pasted\ntoken %s\n' "$key3" > "$named_paste"
    printf 'stray\ntoken %s\n' "$key2" > "$stray_paste"
    python3 - "$hist" "$sid" "$gone" "$key1" "$aws" "$key4" <<'EOF'
import json, sys
path, sid, gone, k1, aws, k4 = sys.argv[1:]
def prompt(n, display, session, pasted=None):
    return {"display": display, "pastedContents": {"1": dict(pasted, id=1, type="text")} if pasted else {},
            "timestamp": n, "project": "/home/someone", "sessionId": session}
lines = [
    prompt(1, "deploy with GITHUB_TOKEN=" + k1, sid),
    prompt(2, "[Pasted text #1 +1 lines]", sid, {"contentHash": "0123456789abcdef"}),
    prompt(3, "[Pasted text #1]", sid, {"content": "export AWS_ACCESS_KEY_ID=" + aws}),
    prompt(4, "GITHUB_TOKEN=" + k4, gone),
]
with open(path, "w") as f:
    f.writelines(json.dumps(l) + "\n" for l in lines)
EOF
}
every_line_parses() { python3 -c 'import json, sys
for line in open(sys.argv[1]): json.loads(line)' "$1" 2> /dev/null; }

plant_history
cp "$hist" "$tmp/hist.orig"
"$here/scrubscript.py" "$sid" > "$tmp/hist-dry.out"
if cmp -s "$hist" "$tmp/hist.orig" && grep -qF "$key3" "$named_paste" \
    && grep -q 'would redact 2 secret.*history.jsonl' "$tmp/hist-dry.out" && grep -q 'would redact 1 secret.*0123456789abcdef' "$tmp/hist-dry.out"; then
    pass "dry run reports the session's prompts and paste, and changes neither"
else fail "dry run reports the session's prompts and paste, and changes neither: $(cat "$tmp/hist-dry.out")"; fi

"$here/scrubscript.py" --apply "$sid" > "$tmp/hist-apply.out"
if ! leaks "$hist" && ! leaks "$named_paste" && grep -qF 'GITHUB_TOKEN=[redacted]' "$hist"; then pass "a session's prompts and the paste they name are redacted"
else fail "a session's prompts and the paste they name are redacted: $(cat "$tmp/hist-apply.out")"; fi
if every_line_parses "$hist" && [[ $(wc -l < "$hist") -eq 4 ]] && [[ ! -e "$hist.lock" ]]; then pass "the history keeps its lines, each still JSON, and its lock is released"
else fail "the history keeps its lines, each still JSON, and its lock is released"; fi

plant_history
mkdir "$hist.lock"
# Dated ahead, so it stays a held lock however long the run takes: a lock is taken over by age.
aged -5 "$hist.lock"
"$here/scrubscript.py" --apply "$sid" > "$tmp/hist-held.out"
if grep -q 'SKIP .*history.jsonl' "$tmp/hist-held.out" && cmp -s "$hist" "$tmp/hist.orig" && [[ -d "$hist.lock" ]]; then pass "a history locked by Claude Code is left alone, with its lock"
else fail "a history locked by Claude Code is left alone, with its lock: $(cat "$tmp/hist-held.out")"; fi
aged 1 "$hist.lock"
"$here/scrubscript.py" --apply "$sid" > "$tmp/hist-stale.out"
if ! leaks "$hist" && [[ ! -e "$hist.lock" ]]; then pass "an abandoned lock is taken over"
else fail "an abandoned lock is taken over: $(cat "$tmp/hist-stale.out")"; fi

# A gitleaks that appends a prompt to the history each time it is run, the way a live
# session would during the scan.
plant_history
cat > "$tmp/typing-gitleaks" <<EOF
#!/bin/bash
echo run >> "$tmp/typing.calls"
echo '{"display":"typed meanwhile","pastedContents":{},"timestamp":9,"project":"/home/someone","sessionId":"$gone"}' >> "$hist"
exec gitleaks "\$@"
EOF
chmod +x "$tmp/typing-gitleaks"
SCRUBSCRIPT_GITLEAKS="$tmp/typing-gitleaks" "$here/scrubscript.py" --apply "$sid" > "$tmp/hist-typing.out"
if ! leaks "$hist" && every_line_parses "$hist" \
    && [[ $(grep -c 'typed meanwhile' "$hist") -eq $(wc -l < "$tmp/typing.calls") ]]; then pass "a prompt appended during the scan is kept, and the history still redacted"
else fail "a prompt appended during the scan is kept, and the history still redacted: $(cat "$tmp/hist-typing.out")"; fi

# A prompt that lands while the redacted copy is being made, here just before the lock
# is taken, is not in the copy: the history is left as it is, for a later scrub.
plant_history
python3 - "$here" "$hist" "$sid" "$gone" > "$tmp/hist-late.out" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import scrubscript
history, sid, gone = sys.argv[2:]
take_lock = scrubscript.take_lock
def typed_late(path):
    with open(history, "a") as f:
        f.write('{"display":"typed late","pastedContents":{},"timestamp":9,"project":"/home/someone","sessionId":"%s"}\n' % gone)
    return take_lock(path)
scrubscript.take_lock = typed_late
sys.argv = ["scrubscript", "--apply", sid]
scrubscript.main()
EOF
if grep -q 'SKIP .*history.jsonl: changed while redacting' "$tmp/hist-late.out" && grep -q 'typed late' "$hist" \
    && grep -qF "$key1" "$hist" && [[ ! -e "$hist.lock" ]]; then pass "a history appended to while its copy was made is left alone, with the new prompt"
else fail "a history appended to while its copy was made is left alone, with the new prompt: $(cat "$tmp/hist-late.out")"; fi

plant_history
"$here/scrubscript.py" --apply "$sid" > /dev/null
if grep -qF "$key4" "$hist" && leaks "$stray_paste"; then
    "$here/scrubscript.py" --all --apply > "$tmp/hist-all.out"
    if ! grep -qF "$key4" "$hist" && ! leaks "$stray_paste" && every_line_parses "$hist"; then pass "--all redacts a prompt with no transcript and a paste no prompt names"
    else fail "--all redacts a prompt with no transcript and a paste no prompt names: $(cat "$tmp/hist-all.out")"; fi
    printf '{"display":"GITHUB_TOKEN=%s","pastedContents":{},"timestamp":5,"project":"/home/someone","sessionId":"%s"}\n' "$key4" "$gone" >> "$hist"
    "$here/scrubscript.py" --all --apply > "$tmp/hist-all2.out"
    if grep -q '1 unchanged since the last full scrub' "$tmp/hist-all2.out" && ! grep -qF "$key4" "$hist"; then pass "a later --all reads the history again"
    else fail "a later --all reads the history again: $(cat "$tmp/hist-all2.out")"; fi
else fail "a session's scrub reads another session's prompt or a paste it does not name"; fi
if leaks "$tmp/hist-dry.out" || leaks "$tmp/hist-apply.out" || leaks "$tmp/hist-all.out" || grep -qF "$key4" "$tmp/hist-all.out"; then fail "no key value printed for the history"
else pass "no key value printed for the history"; fi
rm -rf "$hist" "$tmp/paste-cache" "$SCRUBSCRIPT_STATE"

# Three more folders beside the projects folder are kept under a session's id: its debug
# log, telemetry it could not send, and copies of the files it edited. A session's scrub
# redacts its own. --all reaches those whose session has no transcript, and reads one
# again only once it is written. debug/latest links to the newest log, which is scrubbed
# under its own name: the link is not followed.
restore
mkdir -p "$tmp/debug" "$tmp/telemetry" "$tmp/file-history/$sid" "$tmp/file-history/$gone"
copy="$tmp/file-history/$sid/0123456789abcdef@v1"
stray_copy="$tmp/file-history/$gone/fedcba9876543210@v2"
printf 'API_URL=https://x\nGITHUB_TOKEN=%s\n' "$key3" > "$copy"
printf 'export AWS_ACCESS_KEY_ID=%s\n' "$aws" > "$stray_copy"
debug_log="$tmp/debug/$sid.txt"
unsent="$tmp/telemetry/1p_failed_events.$sid.aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.json"
stray_log="$tmp/debug/$gone.txt"
stray_unsent="$tmp/telemetry/1p_failed_events.$gone.aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.json"
printf '2026-01-02T03:04:05Z [DEBUG] request sent\n[DEBUG] token %s\n' "$key3" > "$debug_log"
printf '{"event_type":"e","event_data":{"note":"GITHUB_TOKEN=%s"}}\n{"event_type":"e","event_data":{}}\n' "$key1" > "$unsent"
printf '[DEBUG] token %s\n' "$key4" > "$stray_log"
printf '{"event_type":"e","event_data":{"note":"export AWS_ACCESS_KEY_ID=%s"}}\n' "$aws" > "$stray_unsent"
printf '[DEBUG] token %s\n' "$key2" > "$tmp/newest-log.txt"
ln -s "$tmp/newest-log.txt" "$tmp/debug/latest"
aged 120 "$debug_log" "$unsent" "$stray_log" "$stray_unsent" "$copy" "$stray_copy"
"$here/scrubscript.py" --apply "$sid" > "$tmp/beside.out"
if ! leaks "$copy" && grep -qF 'API_URL=https://x' "$copy"; then pass "a session's copies of the files it edited are redacted"
else fail "a session's copies of the files it edited are redacted: $(cat "$tmp/beside.out")"; fi
if ! leaks "$debug_log" && ! leaks "$unsent" && every_line_parses "$unsent" && grep -qF '[DEBUG] request sent' "$debug_log"; then pass "a session's debug log and unsent telemetry are redacted"
else fail "a session's debug log and unsent telemetry are redacted: $(cat "$tmp/beside.out")"; fi
if grep -qF "$key4" "$stray_log" && leaks "$stray_unsent" && leaks "$stray_copy"; then
    "$here/scrubscript.py" --all --apply > "$tmp/beside-all.out"
    if ! leaks "$stray_copy"; then pass "--all redacts the copies a session with no transcript left"
    else fail "--all redacts the copies a session with no transcript left: $(cat "$tmp/beside-all.out")"; fi
    if ! grep -qF "$key4" "$stray_log" && ! leaks "$stray_unsent" && every_line_parses "$stray_unsent"; then pass "--all redacts a debug log and telemetry whose session has no transcript"
    else fail "--all redacts a debug log and telemetry whose session has no transcript: $(cat "$tmp/beside-all.out")"; fi
    if [[ -L "$tmp/debug/latest" ]] && grep -qF "$key2" "$tmp/newest-log.txt"; then pass "the link to the newest debug log is not followed"
    else fail "the link to the newest debug log is not followed"; fi
    # Holding a token, but dated before the recorded scrub: not written since.
    printf '[DEBUG] token %s\n' "$key4" >> "$stray_log"
    printf 'export AWS_ACCESS_KEY_ID=%s\n' "$aws" >> "$stray_copy"
    aged 120 "$stray_log" "$stray_copy"
    "$here/scrubscript.py" --all > "$tmp/beside-all2.out"
    aged 0 "$stray_log" "$stray_copy"
    "$here/scrubscript.py" --all > "$tmp/beside-all3.out"
    if ! grep -q "$gone" "$tmp/beside-all2.out" && grep -q "would redact 1 secret.*$gone.txt" "$tmp/beside-all3.out" \
        && grep -q "would redact 1 secret.*fedcba9876543210@v2" "$tmp/beside-all3.out"; then pass "a stray file or folder is read again only once it is written again"
    else fail "a stray file or folder is read again only once it is written again: $(cat "$tmp/beside-all2.out" "$tmp/beside-all3.out")"; fi
else fail "a session's scrub reads another session's debug log, telemetry or copies"; fi
if leaks "$tmp/beside.out" || leaks "$tmp/beside-all.out" || grep -qF "$key4" "$tmp/beside-all.out"; then fail "no key value printed for the debug log and telemetry"
else pass "no key value printed for the debug log and telemetry"; fi
rm -rf "$tmp/debug" "$tmp/telemetry" "$tmp/file-history" "$tmp/newest-log.txt" "$SCRUBSCRIPT_STATE"

# The prompt history gets its lines back where they are now: a prompt typed since stays.
# The backups the suite's own key made of the history above are not this key's to open.
plant_history
rm -rf "$enc"
backups_on "$to"
"$here/scrubscript.py" --apply "$sid" > /dev/null
backups_off
echo '{"display":"typed since","pastedContents":{},"timestamp":9,"project":"/home/someone","sessionId":"'"$gone"'"}' >> "$hist"
"$here/scrubscript.py" --restore --identity "$tmp/backup.key" "$hist" > "$tmp/enc-hist.out" 2>&1
if grep -qF "GITHUB_TOKEN=$key1" "$hist" && grep -q 'typed since' "$hist" && every_line_parses "$hist" \
    && [[ $(wc -l < "$hist") -eq 5 && ! -e "$hist.lock" ]]; then pass "the history is restored around a prompt typed since"
else fail "the history is restored around a prompt typed since: $(cat "$tmp/enc-hist.out")"; fi
rm -rf "$hist" "$tmp/paste-cache" "$enc"

restore
backups_on "age1notakey"
badkey=0
"$here/scrubscript.py" --apply "$sid" > "$tmp/enc-badkey.out" 2>&1 || badkey=$?
backups_off
if [[ $badkey == 4 ]] && grep -q 'not redacting: the key in' "$tmp/enc-badkey.out" \
    && diff -r "$tmp/orig" "$tmp/projects" > /dev/null && [[ -z $(ls "$enc" 2> /dev/null) ]]; then pass "a key that cannot encrypt: nothing is redacted, no backup is left, and the run says why"
else fail "a key that cannot encrypt: nothing is redacted, no backup is left, and the run says why: exit $badkey $(cat "$tmp/enc-badkey.out")"; fi
noage=0
backups_on "$to"
SCRUBSCRIPT_AGE="$tmp/no-age" "$here/scrubscript.py" --apply "$sid" > "$tmp/enc-noage.out" 2>&1 || noage=$?
backups_off
if [[ $noage == 4 ]] && grep -q 'not redacting: age, which encrypts' "$tmp/enc-noage.out" \
    && diff -r "$tmp/orig" "$tmp/projects" > /dev/null; then pass "backups on and age missing: nothing is redacted, and the run says why"
else fail "backups on and age missing: nothing is redacted, and the run says why: exit $noage $(cat "$tmp/enc-noage.out")"; fi

# Without gitleaks there is no detection, so a run stops and says what to install.
nogl=0
SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" "$here/scrubscript.py" "$tmp/rules/t.jsonl" > "$tmp/nogl.out" 2>&1 || nogl=$?
if [[ $nogl != 0 ]] && grep -q 'gitleaks is not installed' "$tmp/nogl.out"; then pass "a missing gitleaks stops the run"
else fail "a missing gitleaks stops the run: exit $nogl"; fi

# --doctor proves the detection works by scanning a token it plants, and fails
# without gitleaks.
doc=0
"$here/scrubscript.py" --doctor > "$tmp/doctor.out" 2>&1 || doc=$?
if [[ $doc == 0 ]] && grep -q '^ok .*gitleaks' "$tmp/doctor.out" && ! grep -q '^FAIL' "$tmp/doctor.out"; then pass "--doctor passes with gitleaks"
else fail "--doctor passes with gitleaks: exit $doc"; cat "$tmp/doctor.out"; fi
doc=0
SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" "$here/scrubscript.py" --doctor > "$tmp/doctor2.out" 2>&1 || doc=$?
if [[ $doc == 1 ]] && grep -q '^FAIL .*gitleaks, which finds the secrets, is not installed' "$tmp/doctor2.out"; then pass "--doctor fails without gitleaks"
else fail "--doctor fails without gitleaks: exit $doc"; cat "$tmp/doctor2.out"; fi
# A gitleaks older than 8.19 has neither the dir nor the stdin command; this stands for one.
printf '#!/bin/sh\necho "Error: unknown command \\"$1\\" for \\"gitleaks\\"" >&2\nexit 1\n' > "$tmp/old-gitleaks"
chmod +x "$tmp/old-gitleaks"
doc=0
SCRUBSCRIPT_GITLEAKS="$tmp/old-gitleaks" "$here/scrubscript.py" --doctor > "$tmp/doctor3.out" 2>&1 || doc=$?
if [[ $doc == 1 ]] && grep -q "^FAIL .*$tmp/old-gitleaks is older than 8.19.1" "$tmp/doctor3.out"; then pass "--doctor names a gitleaks older than 8.19.1"
else fail "--doctor names a gitleaks older than 8.19.1: exit $doc"; cat "$tmp/doctor3.out"; fi
# 8.19.0 has a dir command that fails on a flag of its own; this stands for it.
printf '#!/bin/sh\necho "FTL flag accessed but not defined: source" >&2\nexit 1\n' > "$tmp/gitleaks-8.19.0"
chmod +x "$tmp/gitleaks-8.19.0"
doc=0
SCRUBSCRIPT_GITLEAKS="$tmp/gitleaks-8.19.0" "$here/scrubscript.py" --doctor > "$tmp/doctor4.out" 2>&1 || doc=$?
if [[ $doc == 1 ]] && grep -q "^FAIL .*$tmp/gitleaks-8.19.0 is older than 8.19.1" "$tmp/doctor4.out"; then pass "--doctor names gitleaks 8.19.0, whose folder scan fails"
else fail "--doctor names gitleaks 8.19.0, whose folder scan fails: exit $doc"; cat "$tmp/doctor4.out"; fi
# A gitleaks that fails some other way is not called old: nobody knows that it is.
printf '#!/bin/sh\necho "FTL some other trouble" >&2\nexit 1\n' > "$tmp/gitleaks-broken"
chmod +x "$tmp/gitleaks-broken"
doc=0
SCRUBSCRIPT_GITLEAKS="$tmp/gitleaks-broken" "$here/scrubscript.py" --doctor > "$tmp/doctor5.out" 2>&1 || doc=$?
if [[ $doc == 1 ]] && grep -q "^FAIL .*gitleaks failed on" "$tmp/doctor5.out" && ! grep -q "older than" "$tmp/doctor5.out"; then pass "--doctor does not call a gitleaks old for another failure"
else fail "--doctor does not call a gitleaks old for another failure: exit $doc"; cat "$tmp/doctor5.out"; fi
oldfilter=0
printf 'token %s' "$key1" | SCRUBSCRIPT_GITLEAKS="$tmp/old-gitleaks" "$here/scrubscript.py" --filter > "$tmp/filter6.out" 2> "$tmp/filter6.err" || oldfilter=$?
if [[ $oldfilter == 4 && ! -s "$tmp/filter6.out" ]] && grep -q 'is older than 8.19.1' "$tmp/filter6.err"; then pass "--filter says a gitleaks is too old, and prints nothing"
else fail "--filter says a gitleaks is too old, and prints nothing: exit $oldfilter $(cat "$tmp/filter6.err")"; fi

# With no SCRUBSCRIPT_STATE, the records and the hook log go under XDG_STATE_HOME.
# The interpreter is resolved first: a version manager's python3 shim may keep its own
# state under XDG_STATE_HOME and refuse to run without it.
py=$(python3 -c 'import sys; print(sys.executable)')
xdg=$(env -u SCRUBSCRIPT_STATE XDG_STATE_HOME="$tmp/xdg-state" "$py" -c 'import sys
sys.path.insert(0, sys.argv[1])
import scrubscript
print(scrubscript.STATE, scrubscript.HOOK_LOG)' "$here")
if [[ $xdg == "$tmp/xdg-state/scrubscript/last-full-scrub.json $tmp/xdg-state/scrubscript/hooks.log" ]]; then pass "state follows XDG_STATE_HOME"
else fail "state follows XDG_STATE_HOME: $xdg"; fi

# The plugin manifest carries the version a second time; the two must agree.
manifest=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$here/.claude-plugin/plugin.json")
if [[ $("$here/scrubscript.py" --version) == "scrubscript $manifest" ]]; then pass "--version matches the plugin manifest"
else fail "--version matches the plugin manifest: $("$here/scrubscript.py" --version) against $manifest"; fi

# The README's status line names the version a third time.
if grep -q "^Version $manifest, " "$here/README.md"; then pass "the README names the version"
else fail "the README names the version: $(grep '^Version ' "$here/README.md" | cut -c1-14) against $manifest"; fi

[[ $fails == 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }
