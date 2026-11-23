#!/usr/bin/env bash
# Tests how a restore of live redaction's backups fails and what it leaves behind. A
# restore that stops partway keeps every file it already put back in the queue the next
# sweep redacts from, and keeps the backup for another try.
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

[ $fail = 0 ] && echo "all passed" || exit 1
