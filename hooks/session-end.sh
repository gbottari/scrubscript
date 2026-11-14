#!/bin/sh
# SessionEnd: schedule scrubscript for the session that just ended, 15 minutes on, in
# its own memory-capped systemd unit. Claude Code gives SessionEnd hooks about 1.5 s,
# far short of a scrub, and a unit outlives the claude process. scrubscript itself
# skips the session if it was resumed or written in the meantime.
#
# The scrub looks in the projects folder that holds the transcript, so a session saved
# under another config folder is found too. Each end and the scrub's own output go to ~/.local/state/scrubscript/session-end.log.
# Always exits 0: ending a session must never fail on this.
set -u
log=${SCRUBSCRIPT_HOOK_LOG:-$HOME/.local/state/scrubscript/session-end.log}
scrub=${SCRUBSCRIPT_BIN:-$(cd "$(dirname "$0")/.." && pwd)/scrubscript}
mkdir -p "$(dirname "$log")"

# `cat`, not $(</dev/stdin): the hook's stdin can be a socket, which that form reads as empty.
input=$(cat)
sid=$(printf '%s' "$input" | jq -r '.session_id // empty' 2>/dev/null)
reason=$(printf '%s' "$input" | jq -r '.reason // "?"' 2>/dev/null)
transcript=$(printf '%s' "$input" | jq -r '.transcript_path // empty' 2>/dev/null)

if ! printf '%s' "$sid" | grep -Eqx '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'; then
    result="no session id"
elif [ ! -f "$transcript" ]; then
    # A headless run that saves no transcript still ends a session.
    result="no transcript at ${transcript:-?}; nothing to scrub"
elif systemd-run --user --quiet --collect --on-active=15m --unit="scrubscript-$sid" \
    -p MemoryMax=2G -p MemorySwapMax=0 -p Nice=10 \
    --setenv=HOME --setenv=SCRUBSCRIPT_PROJECTS="$(dirname "$(dirname "$transcript")")" \
    -p StandardOutput="append:$log" -p StandardError="append:$log" \
    "$scrub" --apply --ended "$sid" > /dev/null 2>&1; then
    result="scrub scheduled in 15 min"
else
    # The unit name is per session, so this is usually a scrub already pending.
    result="not scheduled (systemd-run failed; one may already be pending)"
fi
printf '%s SessionEnd reason=%s session=%s: %s\n' "$(date -Is)" "$reason" "${sid:-?}" "$result" >> "$log"
exit 0
