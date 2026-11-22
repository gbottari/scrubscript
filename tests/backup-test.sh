#!/usr/bin/env bash
# Tests that backups are mandatory. Until the user runs --setup, no scrub rewrites a
# file and each session start says so; a dry run and --filter still work. An install
# that chose the removed --no-backups is treated the same, and told why. --setup keeps
# only the public key and shows the recovery code once, on a terminal; it refuses to run
# without one or inside Claude Code, and scrubs what ended before it ran. A set-up
# install whose age is gone redacts nothing.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/projects/-x" "$tmp/registry"
# A fake user manager: the probe (--scope) fails, so scrubs run uncapped in the
# foreground and schedules run as detached processes; any other call is recorded.
cat > "$tmp/bin/systemd-run" <<EOF
#!/bin/sh
case " \$* " in *" --scope "*) exit 1 ;; esac
printf '%s\n' "\$@" > "$tmp/args"
EOF
chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" SCRUBSCRIPT_HOOK_LOG="$tmp/log" SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json"
export SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config" SCRUBSCRIPT_PROJECTS="$tmp/projects"
export SCRUBSCRIPT_DELAY_SECONDS=600
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_QUIET_MINUTES SCRUBSCRIPT_SWEEP_MINUTES CLAUDECODE
choice="$tmp/config/scrubscript"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# The token is joined from two pieces so this file holds no credential-shaped literal.
token="gh""p_R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"
sid() { printf '%s-2222-4333-8444-555555555555' "$1"; }
file() { printf '%s/projects/-x/%s.jsonl' "$tmp" "$(sid "$1")"; }
aged() { python3 -c 'import os, sys, time
t = time.time() - 60 * float(sys.argv[1])
for path in sys.argv[2:]: os.utime(path, (t, t))' "$@"; }
# A session's transcript holding the token, last written that many minutes ago.
session() { printf '{"m":"token %s"}\n' "$token" > "$(file "$1")"; aged "$2" "$(file "$1")"; }
leaks() { grep -qF "$token" "$(file "$1")"; }
payload() { printf '{"session_id":"%s","source":"startup","reason":"other","transcript_path":"%s"}' "$(sid "$1")" "$(file "$1")"; }
# Runs a command on a terminal of its own.
at_terminal() { python3 "$here/tests/at-terminal.py" "$@"; }

# Not set up: --apply rewrites nothing and names --setup.
session 11111111 120
cp "$(file 11111111)" "$tmp/orig.jsonl"
rc=0; "$here/scrubscript.py" --apply --ended "$(sid 11111111)" > "$tmp/apply.out" 2>&1 || rc=$?
if [ $rc = 4 ] && cmp -s "$(file 11111111)" "$tmp/orig.jsonl" && grep -q -- '--setup' "$tmp/apply.out" \
    && ! grep -q -- '--no-backups' "$tmp/apply.out"; then ok "no choice: --apply rewrites nothing and names --setup alone"
else bad "no choice: --apply rewrites nothing and names --setup alone: exit $rc $(cat "$tmp/apply.out")"; fi
rc=0; "$here/scrubscript.py" --all --apply > "$tmp/all.out" 2>&1 || rc=$?
[ $rc = 4 ] && cmp -s "$(file 11111111)" "$tmp/orig.jsonl" && ok "no choice: --all --apply rewrites nothing" \
    || bad "no choice: --all --apply rewrites nothing: exit $rc $(cat "$tmp/all.out")"
"$here/scrubscript.py" --ended "$(sid 11111111)" > "$tmp/dry.out" 2>&1
grep -q 'would redact 1 secret' "$tmp/dry.out" && ok "no choice: a dry run still reports" || bad "no choice: a dry run still reports: $(cat "$tmp/dry.out")"
filtered=$(printf 'token %s' "$token" | "$here/scrubscript.py" --filter)
[ "$filtered" = "token [redacted]" ] && ok "no choice: --filter still redacts" || bad "no choice: --filter still redacts: $filtered"

# A key in the environment is not a choice: only the recipients file says where backups go.
age-keygen -o "$tmp/env.key" 2> /dev/null
rc=0; SCRUBSCRIPT_BACKUP_TO=$(age-keygen -y "$tmp/env.key") "$here/scrubscript.py" --apply --ended "$(sid 11111111)" > "$tmp/envkey.out" 2>&1 || rc=$?
if [ $rc = 4 ] && cmp -s "$(file 11111111)" "$tmp/orig.jsonl" && [ ! -e "$tmp/state/backups" ]; then
    ok "no choice: a key in SCRUBSCRIPT_BACKUP_TO does not count as one"
else bad "no choice: a key in SCRUBSCRIPT_BACKUP_TO does not count as one: exit $rc $(cat "$tmp/envkey.out")"; fi

# No choice made: a session end schedules nothing, and a session start says why, once.
printf '%s' "$(payload 11111111)" | "$here/scrubscript.py" --session-end
[ ! -e "$tmp/args" ] && ! ls "$tmp/state/pending/"* > /dev/null 2>&1 \
    && grep -q "SessionEnd .*not scheduled (backups not set up)" "$tmp/log" \
    && ok "no choice: a session end schedules nothing" || bad "no choice: a session end schedules nothing: $(cat "$tmp/log")"
said=$(printf '%s' "$(payload 22222222)" | "$here/scrubscript.py" --session-start); rc=$?
if [ $rc = 0 ] && printf '%s' "$said" | python3 -c 'import json, sys
said = json.load(sys.stdin)
assert list(said) == ["systemMessage"], said
text = said["systemMessage"]
assert "not redacting" in text and "--setup" in text and "--no-backups" not in text, text'; then
    ok "no choice: a session start shows one notice naming --setup alone"
else bad "no choice: a session start shows one notice naming --setup alone: exit $rc $said"; fi
[ -e "$tmp/state/waiting-since" ] && ok "no choice: the first hook marks when the wait began" || bad "no choice: the first hook marks when the wait began"

# No gitleaks: a session start says so, with the command that installs it here, and
# keeps it out of the model's context like every notice.
said=$(printf '%s' "$(payload 22222222)" | SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" "$here/scrubscript.py" --session-start); rc=$?
if [ $rc = 0 ] && printf '%s' "$said" | python3 -c 'import json, re, sys
said = json.load(sys.stdin)
assert list(said) == ["systemMessage"], said
text = said["systemMessage"]
assert "not redacting" in text and "gitleaks" in text and "--setup" not in text, text
assert re.search(r"Install it \((sudo \S+ (install|-S|add) gitleaks|brew install gitleaks|see https://github.com/gitleaks)", text), text'; then
    ok "no gitleaks: a session start names it, with the install command"
else bad "no gitleaks: a session start names it, with the install command: exit $rc $said"; fi
grep -q "SessionStart .*not redacting (gitleaks is not installed)" "$tmp/log" \
    && ok "no gitleaks: the hook log says why" || bad "no gitleaks: the hook log says why: $(cat "$tmp/log")"

# apt's gitleaks is too old on current Ubuntu and Debian, so its hint names the releases too.
if [ "$(uname)" = Linux ]; then
    printf '#!/bin/sh\n' > "$tmp/bin/apt-get" && chmod +x "$tmp/bin/apt-get"
    said=$(printf '%s' "$(payload 22222222)" | SCRUBSCRIPT_GITLEAKS="$tmp/no-gitleaks" "$here/scrubscript.py" --session-start)
    rm -f "$tmp/bin/apt-get"
    printf '%s' "$said" | grep -q 'apt install gitleaks only if your release packages 8.19' \
        && printf '%s' "$said" | grep -q 'gitleaks/releases' \
        && ok "no gitleaks on apt: the hint warns of the old package" || bad "no gitleaks on apt: the hint warns of the old package: $said"
fi

# No choice made: a sweep run by hand scrubs nothing and keeps its record for later.
rc=0; SCRUBSCRIPT_QUIET_MINUTES=0 "$here/scrubscript.py" --sweep > "$tmp/sweep.out" 2>&1 || rc=$?
if [ $rc = 4 ] && cmp -s "$(file 11111111)" "$tmp/orig.jsonl" && ! ls "$tmp/state"/sweep-*.json > /dev/null 2>&1 \
    && [ -e "$tmp/state/waiting-since" ]; then ok "no choice: a sweep scrubs nothing and records nothing"
else bad "no choice: a sweep scrubs nothing and records nothing: exit $rc $(cat "$tmp/sweep.out")"; fi

# Setup refuses to run without a terminal, and inside Claude Code.
flag=--setup
rc=0; "$here/scrubscript.py" $flag < /dev/null > "$tmp/refused.out" 2>&1 || rc=$?
[ $rc != 0 ] && grep -q 'in a terminal and outside Claude Code' "$tmp/refused.out" && [ ! -e "$choice" ] \
    && ok "$flag refuses without a terminal" || bad "$flag refuses without a terminal: exit $rc $(cat "$tmp/refused.out")"
rc=0; CLAUDECODE=1 at_terminal "$here/scrubscript.py" $flag > "$tmp/refused.out" 2>&1 || rc=$?
[ $rc != 0 ] && grep -q 'outside Claude Code' "$tmp/refused.out" && [ ! -e "$choice" ] \
    && ok "$flag refuses inside Claude Code" || bad "$flag refuses inside Claude Code: exit $rc $(cat "$tmp/refused.out")"
# The refusal carries the whole command, so whoever asked an agent for it has one line to paste.
grep -qF "$here/scrubscript.py $flag" "$tmp/refused.out" \
    && ok "a refused $flag prints the command to run in a terminal" || bad "a refused $flag prints the command to run in a terminal: $(cat "$tmp/refused.out")"

# Each of the two ends must be a terminal: setup refuses when only one is.
rc=0; at_terminal sh -c "'$here/scrubscript.py' --setup > '$tmp/piped.out'" > /dev/null 2>&1 || rc=$?
[ $rc != 0 ] && ! grep -q 'AGE-SECRET' "$tmp/piped.out" && [ ! -e "$choice/backup-recipients.txt" ] \
    && ok "setup refuses when its output is not a terminal" || bad "setup refuses when its output is not a terminal: exit $rc"
rc=0; at_terminal sh -c "'$here/scrubscript.py' --setup < /dev/null" > "$tmp/stdin.out" 2>&1 || rc=$?
[ $rc != 0 ] && ! grep -q 'AGE-SECRET' "$tmp/stdin.out" && [ ! -e "$choice/backup-recipients.txt" ] \
    && ok "setup refuses when its input is not a terminal" || bad "setup refuses when its input is not a terminal: exit $rc"

# Without age, setup fails, names the install command and records no choice.
rc=0; SCRUBSCRIPT_AGE="$tmp/no-age" PATH="$tmp/bin:/usr/bin:/bin" at_terminal "$here/scrubscript.py" --setup > "$tmp/noage.out" 2>&1 || rc=$?
if [ $rc != 0 ] && grep -q 'age is not installed' "$tmp/noage.out" && grep -qE 'Install it \((sudo|brew|see)' "$tmp/noage.out" \
    && [ ! -e "$choice/backup-recipients.txt" ] && [ ! -e "$choice/no-backups" ]; then
    ok "setup without age fails, says how to install it, and records no choice"
else bad "setup without age fails, says how to install it, and records no choice: exit $rc $(cat "$tmp/noage.out")"; fi
# An age that seals nothing: setup reports no success until a backup can be made and opened.
printf '#!/bin/sh\ncat > /dev/null\n' > "$tmp/broken-age" && chmod +x "$tmp/broken-age"
rc=0; SCRUBSCRIPT_AGE="$tmp/broken-age" at_terminal "$here/scrubscript.py" --setup > "$tmp/broken.out" 2>&1 || rc=$?
if [ $rc != 0 ] && grep -q 'could not make and open a test backup' "$tmp/broken.out" && ! grep -q 'AGE-SECRET-KEY' "$tmp/broken.out" \
    && [ ! -e "$choice/backup-recipients.txt" ]; then ok "setup whose test backup cannot be opened records no choice"
else bad "setup whose test backup cannot be opened records no choice: exit $rc $(cat "$tmp/broken.out")"; fi
# The code is shown on the alternate screen, and a setup stopped before the code is
# saved records no choice.
rc=0; at_terminal --answer 'Press Enter' $'\x03' -- "$here/scrubscript.py" --setup > "$tmp/stopped.out" 2>&1 || rc=$?
if [ $rc != 0 ] && grep -q $'\x1b\\[?1049h' "$tmp/stopped.out" && [ ! -e "$choice/backup-recipients.txt" ]; then
    ok "the code is shown on the alternate screen, and a setup stopped there records no choice"
else bad "the code is shown on the alternate screen, and a setup stopped there records no choice: exit $rc"; fi

# --no-backups is gone: it is refused as an unknown argument, and records nothing.
rc=0; at_terminal "$here/scrubscript.py" --no-backups > "$tmp/gone.out" 2>&1 || rc=$?
[ $rc = 2 ] && grep -q 'unrecognized arguments: --no-backups' "$tmp/gone.out" && [ ! -e "$choice" ] \
    && ok "--no-backups is refused as an unknown argument" || bad "--no-backups is refused as an unknown argument: exit $rc $(cat "$tmp/gone.out")"

# An install that chose --no-backups before it was removed redacts nothing, and the
# notice says why.
mkdir -p "$choice" && : > "$choice/no-backups"
rc=0; "$here/scrubscript.py" --apply --ended "$(sid 11111111)" > "$tmp/optedout.out" 2>&1 || rc=$?
said=$(printf '%s' "$(payload 22222222)" | "$here/scrubscript.py" --session-start)
if [ $rc = 4 ] && cmp -s "$(file 11111111)" "$tmp/orig.jsonl" && printf '%s' "$said" | python3 -c 'import json, sys
text = json.load(sys.stdin)["systemMessage"]
assert "not redacting" in text and "no longer offered" in text and "--setup" in text, text'; then
    ok "opted out before: nothing is redacted, and the notice says --no-backups is gone"
else bad "opted out before: nothing is redacted, and the notice says --no-backups is gone: exit $rc $said"; fi

# Setup catches up: a session that ended four days ago, after the wait began five days
# ago, and one last written half a day before the wait began.
aged $((5 * 1440)) "$tmp/state/waiting-since"
session 33333333 $((4 * 1440)); session 44444444 $((5 * 1440 + 720))
# What setup prints is kept in a variable: the code must be in no file.
rc=0; said=$(at_terminal --answer 'Press Enter' '' -- "$here/scrubscript.py" --setup 2>&1) || rc=$?
code=$(printf '%s' "$said" | grep -o 'AGE-SECRET-KEY-1[0-9A-Z]*' | head -1)
if [ $rc = 0 ] && [ -n "$code" ] && grep -q '^age1' "$choice/backup-recipients.txt" \
    && ! grep -rqF "$code" "$tmp" && ! grep -q 'SECRET' "$choice/backup-recipients.txt"; then
    ok "setup keeps only the public key, and the recovery code is in no file"
    printf '%s' "${said#*"$code"}" | grep -q $'\x1b\\[?1049l' && ok "the screen that showed the code is left after Enter" \
        || bad "the screen that showed the code is left after Enter"
else bad "setup keeps only the public key, and the recovery code is in no file: exit $rc $said"; fi
if ! leaks 11111111 && ! leaks 33333333 && ! leaks 44444444 && [ ! -e "$tmp/state/waiting-since" ]; then
    ok "setup scrubs every session that ended while no choice was made"
else bad "setup scrubs every session that ended while no choice was made"; fi
[ ! -e "$choice/no-backups" ] && ok "setup removes the mark --no-backups left" || bad "setup removes the mark --no-backups left"
[ -n "$(ls "$tmp/state/backups/"*.age 2> /dev/null)" ] && ok "and backs each change up" || bad "and backs each change up"

# With the choice made, a session start shows nothing.
said=$(printf '%s' "$(payload 22222222)" | "$here/scrubscript.py" --session-start)
[ -z "$said" ] && ok "with a choice made, a session start shows nothing" || bad "with a choice made, a session start shows nothing: $said"

# Set up, and then age is removed: a session end redacts nothing, and the next session
# start says why.
session 55555555 0; rm -f "$tmp/args"
printf '%s' "$(payload 55555555)" | SCRUBSCRIPT_AGE="$tmp/no-age" "$here/scrubscript.py" --session-end
said=$(printf '%s' "$(payload 66666666)" | SCRUBSCRIPT_AGE="$tmp/no-age" SCRUBSCRIPT_SWEEP_MINUTES=0 "$here/scrubscript.py" --session-start)
if [ ! -e "$tmp/args" ] && leaks 55555555 && grep -q 'not scheduled (age is not installed)' "$tmp/log" \
    && printf '%s' "$said" | grep -q 'age, which encrypts the backups, is not installed'; then
    ok "age removed after setup: nothing is redacted, and the notice says why"
else bad "age removed after setup: nothing is redacted, and the notice says why: $said"; fi

# Set up, and then the key in the recipients file is not a key: --apply rewrites nothing
# and says why, a session end schedules nothing, and a session start shows the reason.
recipients="$choice/backup-recipients.txt"
cp "$recipients" "$tmp/good-recipients"; printf 'age1notakey\n' > "$recipients"
session 88888888 0; rm -f "$tmp/args"; cp "$(file 88888888)" "$tmp/orig88.jsonl"
made=$(ls "$tmp/state/backups" 2> /dev/null | wc -l)
rc=0; "$here/scrubscript.py" --apply --ended "$(sid 88888888)" > "$tmp/badkey.out" 2>&1 || rc=$?
if [ $rc = 4 ] && cmp -s "$(file 88888888)" "$tmp/orig88.jsonl" && grep -qF "$recipients" "$tmp/badkey.out" \
    && [ "$(ls "$tmp/state/backups" 2> /dev/null | wc -l)" = "$made" ]; then
    ok "a key that is not a key: --apply rewrites nothing, and names the recipients file"
else bad "a key that is not a key: --apply rewrites nothing, and names the recipients file: exit $rc $(cat "$tmp/badkey.out")"; fi
printf '%s' "$(payload 88888888)" | "$here/scrubscript.py" --session-end
said=$(printf '%s' "$(payload 66666666)" | SCRUBSCRIPT_SWEEP_MINUTES=0 "$here/scrubscript.py" --session-start)
if [ ! -e "$tmp/args" ] && leaks 88888888 && grep -q 'not scheduled (the key in the recipients file cannot be used)' "$tmp/log" \
    && printf '%s' "$said" | python3 -c 'import json, sys
text = json.load(sys.stdin)["systemMessage"]
assert "not redacting" in text and "cannot be used" in text and "--setup" in text, text'; then
    ok "a key that is not a key: a session end schedules nothing, and a session start says why"
else bad "a key that is not a key: a session end schedules nothing, and a session start says why: $said"; fi
# A sweep while the key is bad keeps its record; once the file is fixed, the next sweep
# scrubs what ended meanwhile, with a backup.
rc=0; SCRUBSCRIPT_QUIET_MINUTES=0 "$here/scrubscript.py" --sweep > "$tmp/badsweep.out" 2>&1 || rc=$?
swept_early=$rc
cp "$tmp/good-recipients" "$recipients"; made=$(ls "$tmp/state/backups" 2> /dev/null | wc -l)
rc=0; SCRUBSCRIPT_QUIET_MINUTES=0 "$here/scrubscript.py" --sweep > "$tmp/fixed.out" 2>&1 || rc=$?
if [ $swept_early = 4 ] && [ $rc = 0 ] && ! leaks 88888888 && [ "$(ls "$tmp/state/backups" 2> /dev/null | wc -l)" -gt "$made" ]; then
    ok "once the key is fixed, the next sweep scrubs the session and backs it up"
else bad "once the key is fixed, the next sweep scrubs the session and backs it up: exit $rc $(cat "$tmp/fixed.out")"; fi

[ $fail = 0 ] && echo "all passed" || exit 1
