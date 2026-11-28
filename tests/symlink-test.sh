#!/usr/bin/env bash
# Tests the folders scrubscript reads reached through symlinks, as when a home folder
# sits on another volume. A session that ends or starts with its projects folder, or
# one project's folder, behind a link has its prompt history, debug log and the rest
# beside the projects folder scrubbed too, since those are found from the folder named
# in the hook's transcript path. With the config and state folders behind links, a
# restore finds a file's backups, a scrub's and live redaction's, given the file by its
# link or its real path, and the sweep scrubs again what the restore put back.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
tmp=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/registry"
# The probe for a user manager is the --scope call; every other call starts a unit,
# whose arguments are kept so the test can run its scrub in the foreground.
cat > "$tmp/bin/systemd-run" <<EOF
#!/bin/sh
case " \$* " in *" --scope "*) exit \${FAKE_PROBE_EXIT:-0} ;; esac
printf '%s\n' "\$@" > "$tmp/args"
exit 0
EOF
chmod +x "$tmp/bin/systemd-run"
export PATH="$tmp/bin:$PATH" SCRUBSCRIPT_HOOK_LOG="$tmp/log" SCRUBSCRIPT_STATE="$tmp/state/last-full-scrub.json"
export SCRUBSCRIPT_REGISTRY="$tmp/registry" XDG_CONFIG_HOME="$tmp/config"
unset SCRUBSCRIPT_RULES SCRUBSCRIPT_PROJECTS SCRUBSCRIPT_QUIET_MINUTES SCRUBSCRIPT_SWEEP_MINUTES CLAUDECODE
# As a user who set up backups: without a backup key no scrub rewrites a file.
mkdir -p "$tmp/config/scrubscript"
age-keygen -o "$tmp/backup.key" 2> /dev/null
age-keygen -y "$tmp/backup.key" > "$tmp/config/scrubscript/backup-recipients.txt"

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# Made at run time, so this file holds no credential-shaped literal.
fresh() { python3 -c 'import hashlib, os; print("gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36])'; }
# Ends in this run's process id: a suite running beside this one must not hold a
# session of the same name, or each sees the other's as in use.
sid=$(printf '44444444-2222-4333-8444-%012d' "$$")
# The projects folder the last unit was started with.
scheduled_projects() { sed -n 's/^--setenv=SCRUBSCRIPT_PROJECTS=//p' "$tmp/args"; }
left() { grep -l 'gh''p_' "$@" 2> /dev/null | sed "s#^$tmp/##" | tr '\n' ' '; }

# A config folder whose projects folder, or whose one project's folder, is a link into
# another volume. The session's transcript is reached through the link, as Claude Code
# names it, and its prompt and debug log sit in the config folder.
for linked in projects project; do
    config="$tmp/$linked/claude"; volume="$tmp/$linked/volume"
    if [ $linked = projects ]; then
        mkdir -p "$config" "$volume/projects/-x" && ln -s "$volume/projects" "$config/projects"
    else
        mkdir -p "$config/projects" "$volume/-x" && ln -s "$volume/-x" "$config/projects/-x"
    fi
    export CLAUDE_CONFIG_DIR="$config"
    transcript="$config/projects/-x/$sid.jsonl"
    payload=$(printf '{"session_id":"%s","reason":"exit","source":"startup","transcript_path":"%s"}' "$sid" "$transcript")
    mkdir -p "$config/debug"
    printf '{"m":"token %s"}\n' "$(fresh)" > "$transcript"
    printf '{"display":"my token %s","pastedContents":{},"sessionId":"%s"}\n' "$(fresh)" "$sid" > "$config/history.jsonl"
    printf 'Authorization: token %s\n' "$(fresh)" > "$config/debug/$sid.txt"

    rm -f "$tmp/args"
    printf '%s' "$payload" | "$here/scrubscript.py" --session-end
    [ "$(scheduled_projects)" = "$config/projects" ] && ok "$linked behind a link: the session end names the config's projects folder" \
        || bad "$linked behind a link: the session end names the config's projects folder: $(scheduled_projects)"
    FAKE_PROBE_EXIT=1 SCRUBSCRIPT_PROJECTS="$(scheduled_projects)" "$here/scrubscript.py" --apply --ended "$sid" > "$tmp/scrub.out" 2>&1
    [ -z "$(left "$transcript" "$config/history.jsonl" "$config/debug/$sid.txt")" ] \
        && ok "$linked behind a link: the scrub it schedules reaches the prompt history and the debug log" \
        || bad "$linked behind a link: the scrub it schedules reaches the prompt history and the debug log: left in $(left "$transcript" "$config/history.jsonl" "$config/debug/$sid.txt")"

    rm -f "$tmp/args" "$tmp/state/sweep-started"
    printf '%s' "$payload" | "$here/scrubscript.py" --session-start > /dev/null
    [ "$(scheduled_projects)" = "$config/projects" ] && ok "$linked behind a link: the session start sweeps the config's projects folder" \
        || bad "$linked behind a link: the session start sweeps the config's projects folder: $(scheduled_projects)"
done

# A config folder and a state folder reached through links. A backup is filed under
# the file's resolved path, so a restore finds it given either path, and the sweep
# finds the file the restore queued.
real="$tmp/real"
mkdir -p "$real/claude/projects/-x" "$real/state" "$real/files"
ln -s "$real/claude" "$tmp/claude"; ln -s "$real/state" "$tmp/state-link"; ln -s "$real/files" "$tmp/files"
export CLAUDE_CONFIG_DIR="$tmp/claude" SCRUBSCRIPT_STATE="$tmp/state-link/last-full-scrub.json" FAKE_PROBE_EXIT=1
restore() { "$here/scrubscript.py" --restore --identity "$tmp/backup.key" "$@" < /dev/null > "$tmp/restore.out" 2>&1; }
for by in link real; do
    rm -rf "$real/state/backups" "$real/state/restored"
    printf '{"m":"token %s"}\n' "$(fresh)" > "$real/claude/projects/-x/$sid.jsonl"
    printf '{"display":"my token %s","pastedContents":{},"sessionId":"%s"}\n' "$(fresh)" "$sid" > "$real/claude/history.jsonl"
    "$here/scrubscript.py" --apply --ended "$sid" > "$tmp/scrub.out" 2>&1
    [ -z "$(left "$real/claude/projects/-x/$sid.jsonl" "$real/claude/history.jsonl")" ] \
        && ok "a scrub by session id through a linked config folder" || bad "a scrub by session id through a linked config folder: $(cat "$tmp/scrub.out")"
    if [ $by = link ]; then root=$tmp/claude; else root=$real/claude; fi
    restore "$root/projects/-x/$sid.jsonl" "$root/history.jsonl"
    [ "$(left "$real/claude/projects/-x/$sid.jsonl" "$real/claude/history.jsonl" | wc -w)" -eq 2 ] \
        && ok "a restore given the $by path puts both files back" || bad "a restore given the $by path puts both files back: $(cat "$tmp/restore.out")"
    "$here/scrubscript.py" --sweep > "$tmp/sweep.out" 2>&1
    [ -z "$(left "$real/claude/projects/-x/$sid.jsonl" "$real/claude/history.jsonl")" ] && [ -z "$(ls "$real/state/restored")" ] \
        && ok "the sweep scrubs again what the restore given the $by path put back" \
        || bad "the sweep scrubs again what the restore given the $by path put back: $(cat "$tmp/sweep.out")"
done

# A file outside the config folder, scrubbed by its real path and restored by its link.
printf 'GITHUB_TOKEN=%s\n' "$(fresh)" > "$real/files/notes.txt"
"$here/scrubscript.py" --apply "$real/files/notes.txt" > "$tmp/scrub.out" 2>&1
restore "$tmp/files/notes.txt"
[ -n "$(left "$real/files/notes.txt")" ] && ok "a file scrubbed by its real path restores by its link" \
    || bad "a file scrubbed by its real path restores by its link: $(cat "$tmp/scrub.out" "$tmp/restore.out")"

# Live redaction files its backup with the transcript as Claude Code names it, through
# the link; a restore given the real path finds it.
transcript="$real/claude/projects/-x/$sid.jsonl"
value=$(fresh)
rm -rf "$real/state/backups" "$real/state/restored"
printf '{"m":"start"}\n' > "$transcript"
printf 'here is %s\n' "$value" | "$here/scrubscript.py" --filter --live "$tmp/claude/projects/-x/$sid.jsonl" > "$tmp/filtered" 2>&1
python3 -c 'import json, sys; print(json.dumps({"m": open(sys.argv[1]).read()}))' "$tmp/filtered" >> "$transcript"
restore "$transcript"
grep -qF "$value" "$transcript" && ok "a live backup filed through the link restores given the real path" \
    || bad "a live backup filed through the link restores given the real path: $(cat "$tmp/filtered" "$tmp/restore.out")"

[ $fail = 0 ] && echo "all passed" || exit 1
