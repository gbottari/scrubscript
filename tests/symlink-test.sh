#!/usr/bin/env bash
# Tests the folders scrubscript reads reached through symlinks, as when a home folder
# sits on another volume. A session that ends or starts with its projects folder, or
# one project's folder, behind a link has its prompt history, debug log and the rest
# beside the projects folder scrubbed too, since those are found from the folder named
# in the hook's transcript path.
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
age-keygen 2> /dev/null | age-keygen -y > "$tmp/config/scrubscript/backup-recipients.txt"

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
unset CLAUDE_CONFIG_DIR

[ $fail = 0 ] && echo "all passed" || exit 1
