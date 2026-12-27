#!/usr/bin/env python3
"""Replace secrets in Claude Code transcripts (or any text files) with [redacted].

    scrubscript [--apply] [--ended] [--rules FILE] <session-id | path>...
    scrubscript [--apply] [--rules FILE] --all
    scrubscript --setup
    scrubscript --restore [--identity FILE] <path>...
    scrubscript --filter [--live TRANSCRIPT [--json]] < text
    scrubscript --status | --doctor
    scrubscript --session-end | --session-start | --sweep
    scrubscript --marker-sent TOOL --live TRANSCRIPT <marker id>...

A session id covers every file Claude Code keeps for that session under
~/.claude/projects: the <id>.jsonl transcript and the <id>/ folder (tool-results,
subagents). It also covers what the session left beside that folder: its lines in
history.jsonl, the prompt history, with the paste-cache files those lines name, its
debug log, the telemetry events it could not send, and its file-history folder, the
copies of the files it edited. A path is scanned as given, file or folder. --all runs every session,
each in its own memory-capped scope, so one huge transcript cannot exhaust the
machine. It ends with one count: the distinct secrets found, how many sessions hold
one, how many of each gitleaks rule, and how many sessions were skipped or failed. A finished --all --apply records when it ran, and the next --all skips
every session untouched since then; --full scans them all regardless. Every --all
also reads the whole prompt history and paste cache, for a prompt whose transcript
is gone and a paste no prompt names, and each debug log, telemetry file and
file-history folder whose session has no transcript, once and then again when it is
written. --status
says when that was and how many sessions changed since, exiting 3 when there is no
record under the current rules, so the next --all would scan everything. Without
--apply it only reports what it would redact; secret values are never printed.

Detection is gitleaks with its default rules, plus your own: gitleaks [[rules]] and
[[allowlists]] tables in ~/.config/scrubscript/rules.toml, or in the file --rules or
SCRUBSCRIPT_RULES names. Changing the rules voids the record of the last full scrub.
Each secret gitleaks reports is replaced everywhere it occurs in that file. Files are streamed
line by line, so memory peaks at the longest line. In JSON and JSONL every edited
line must still parse: a match that would split an escape or that runs across
strings is cut per string value instead, and a secret gitleaks found only inside
base64 is redacted in the decoded blob, which is then encoded again; one found only
after percent-decoding is replaced where the line stores it encoded. A match that
runs over line breaks, such as a private key printed the way it is written, is
replaced as one piece in plain text and cut record by record in JSONL. --apply rescans
what it rewrote, since removing one secret can expose another gitleaks did not
report beside it. A file it still cannot redact cleanly is left untouched.

Nothing is rewritten until the user sets up backups, at a terminal: --setup makes
a post-quantum age key pair, which takes age 1.3 or later, keeps its public half
beside the rules file and shows the secret half once, as the recovery code. No scrub
runs without a backup. The recipients file is an ordinary age recipients file: a
post-quantum age key of your own put in it by hand takes the place of the one --setup
made. age refuses a file that mixes post-quantum and classic keys, and its refusal is
given as the reason nothing is redacted. A file of classic keys alone, age X25519 or
SSH, still gets backups, since a backup a quantum computer could open is safer than
the secret left in place, and --doctor and each session start say to replace it. Each
redacted stretch of a line is kept encrypted to that key, in the state folder, before
the file is rewritten, and a file whose backup cannot be made is not redacted. Nothing
on this machine can read a backup. --restore puts each stretch back where its line is
now, given the recovery code at the terminal or --identity FILE. A backup is kept as
long as its file exists, and the sweep removes it once the file is gone.

A session still in use is skipped by --apply, and --all pins it for the next pass; a
dry run reads it, since it rewrites nothing. Claude
Code opens a transcript only to append and closes it again, so replacing the file
loses nothing as long as no write lands between reading it and replacing it. A
session counts as in use while any process names it (an open file under its id,
its command line, or ~/.claude/sessions) or it was written in the quiet period,
and a file that changed between scan and write is skipped. No one signal names
every live session; the quiet period covers the ones none of them name. --ended
drops the quiet period, for a caller that knows the session just ended: the other
signals still apply.

The prompt history is one file for every session, and live sessions append to it.
Claude Code appends under a lock, a history.jsonl.lock folder. The redacted copy is
made first; the lock is then held only to put the copy in place, and only if no
prompt was added meanwhile. A history that changed, or whose lock Claude Code holds,
is skipped, and the next sweep reaches it.

--session-end is that caller: registered as a Claude Code SessionEnd hook, it reads
the hook's payload on stdin and starts `--apply --ended` for that session a few
seconds later (SCRUBSCRIPT_DELAY_SECONDS, 5), as a memory-capped systemd user unit
where there is a user manager and as a detached process elsewhere. It always exits 0, and logs
what it did, with the scrub's own output, to scrubscript/hooks.log under
$XDG_STATE_HOME (~/.local/state).

A session that is killed runs no SessionEnd hook. --session-start, registered as a
SessionStart hook, covers those: it notes the session as started, and at most every
SCRUBSCRIPT_SWEEP_MINUTES (10) starts --sweep, apart from the hook in the same way.
A sweep scrubs the sessions written since the last sweep that are no longer in use.
The hook records which Claude Code process runs the session, so a sweep knows a
session is over once that process is gone, and scrubs it without waiting out the
quiet period. A session counts as written at the moment it starts, so one resumed
while a sweep runs is left alone. Sessions may start together: one hook among them starts the
sweep, and one sweep runs at a time.
"""

import argparse
import base64
import binascii
import contextlib
import fcntl
import functools
import getpass
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

__version__ = "0.4.0"

# Claude Code keeps its files here, or in the folder CLAUDE_CONFIG_DIR names.
CONFIG = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
PROJECTS = Path(os.environ.get("SCRUBSCRIPT_PROJECTS", CONFIG / "projects"))
REGISTRY = Path(os.environ.get("SCRUBSCRIPT_REGISTRY", CONFIG / "sessions"))
# What was typed and pasted, kept apart from the transcripts: a line per prompt, and
# a file per large paste, named for the hash a prompt's line gives.
HISTORY = PROJECTS.parent / "history.jsonl"
PASTES = PROJECTS.parent / "paste-cache"
# Kept beside the projects folder too, each under the session's id. A rewind restores
# from file-history, the copies of the files the session edited.
DEBUG = PROJECTS.parent / "debug"
TELEMETRY = PROJECTS.parent / "telemetry"
FILE_HISTORY = PROJECTS.parent / "file-history"
# Claude Code holds <file>.lock, a folder, while it appends to its prompt history or
# rewrites it, and takes a lock this old as abandoned.
LOCK_STALE_SECONDS = 10
PROC = Path(os.environ.get("SCRUBSCRIPT_PROC", "/proc"))
QUIET_SECONDS = 60 * int(os.environ.get("SCRUBSCRIPT_QUIET_MINUTES", "60"))
# Per-session cap under --all: a breach kills that one run, not the desktop.
MEMORY_MAX = os.environ.get("SCRUBSCRIPT_MEMORY_MAX", "2G")
STATE_HOME = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
STATE = Path(os.environ.get("SCRUBSCRIPT_STATE", STATE_HOME / "scrubscript/last-full-scrub.json"))
# What the two hooks did, and the output of the scrubs and sweeps they started.
HOOK_LOG = Path(os.environ.get("SCRUBSCRIPT_HOOK_LOG", STATE.parent / "hooks.log"))
# Weeks of lines on a busy machine; the older ones are kept in a second file.
HOOK_LOG_MAX = 1 << 20
MOVED_HOOK_LOG = HOOK_LOG.with_name(HOOK_LOG.name + ".1")
# How long after a session ends its scrub starts: long enough for Claude Code to
# finish writing and exit, short enough that the secret is not left lying.
DELAY_SECONDS = round(float(os.environ.get("SCRUBSCRIPT_DELAY_SECONDS", "5")))
# One file per session a SessionStart hook saw start, named for its id and holding the
# pid of the Claude Code process that runs it, when the hook could tell.
STARTED = STATE.parent / "started"
# The least time between two sweeps that --session-start starts.
SWEEP_SECONDS = 60 * float(os.environ.get("SCRUBSCRIPT_SWEEP_MINUTES", "10"))
# How far back the first sweep of a projects folder looks. Older sessions are --all's.
FIRST_SWEEP_SECONDS = 24 * 3600
# Under --all, the file each per-session run lists the secrets it redacted, or would, in:
# one JSON line per secret with its rule, its SHA-256 and the file it is in, never the
# value. --all reads them for its closing count, which no single run can make, since a
# secret repeats across a session's files and across sessions.
TALLY = os.environ.get("SCRUBSCRIPT_TALLY")
# Sessions whose --apply left a secret behind or skipped them, so the next --all
# rescans them however old their files are.
UNFINISHED = ("FAILED", "SKIP", "found only after decoding")
REDACTED = b"[redacted]"
# What live redaction leaves: a random id per replaced span, which is what a restore finds.
MARKER_ID_HEX = 12
MARKER = re.compile(rb"\[redacted:([0-9a-f]{%d})\]" % MARKER_ID_HEX)
MARKER_TEXT = re.compile(r"\[redacted:[0-9a-f]{%d}\]" % MARKER_ID_HEX)
# While a live filter runs, the bytes each of its markers replaced, by id; otherwise None,
# and a redaction writes the plain REDACTED.
MARKS = None
# Shorter values are left alone: replacing every occurrence of a short string
# would hit ordinary text.
MIN_SECRET_LEN = 8
MAX_PASSES = 3
SESSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

GITLEAKS_CONFIG = r"""
title = "scrubscript"
[extend]
useDefault = true

# Transcripts list the API beta flags of each request, and generic-api-key reads a
# flag after "oauth-2025-04-20" as a key: most of its hits in transcripts are these.
[[allowlists]]
description = "Anthropic API beta-flag names, such as interleaved-thinking-2025-05-14"
targetRules = ["generic-api-key"]
regexTarget = "secret"
regexes = ['''^[a-z]+(?:-[a-z0-9]+)*-\d{4}-?\d{2}-?\d{2}$''']

# Airtable names its bases, tables, fields, records, views and the rest with a
# three-letter prefix and 14 letters and digits, which generic-api-key reads as a key
# after "key:". Its credentials take other prefixes, "pat" and the legacy "key", so those
# are still caught.
[[allowlists]]
description = "Airtable object ids, such as a field id"
targetRules = ["generic-api-key"]
regexTarget = "secret"
regexes = ['''^(?:app|tbl|fld|rec|viw|sel|usr|wsp)[A-Za-z0-9]{14}$''']

# Replaces the stock rule of this id, which takes any 17 letters or digits after
# "airtable", a JSON key name or a plain word too. A legacy key is "key" and 14 letters or
# digits. An allowlist for letters only would pass a real key that holds no digit.
[[rules]]
id = "airtable-api-key"
description = "Airtable legacy API key"
regex = '''(?i)[\w.-]{0,50}?(?:airtable)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(key[a-z0-9]{14})(?:[\x60'"\s;]|\\[nr]|$)'''
keywords = ["airtable"]

# The stock age-secret-key rule knows only classic keys; age 1.3's post-quantum identity,
# which --setup shows as the recovery code, carries "PQ-" before the bech32 separator.
[[rules]]
id = "age-secret-key-pq"
description = "Post-quantum age secret key"
regex = '''\b(AGE-SECRET-KEY-PQ-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b'''
keywords = ["AGE-SECRET-KEY-PQ-1"]

# No stock rule knows PostHog's personal API keys, and generic-api-key misses one behind
# "Bearer " or inside JSON-escaped quotes, as an MCP server's config holds it. No upper
# length: a ceiling set to the key's length today misses it when PostHog changes it.
[[rules]]
id = "posthog-personal-api-key"
description = "PostHog personal API key"
regex = '''\b(phx_[A-Za-z0-9]{40,})\b'''
entropy = 3.5
keywords = ["phx_"]

# A PostHog project key, phc_, is public by design: it ships in every page that sends events.
[[allowlists]]
description = "PostHog project keys"
targetRules = ["generic-api-key"]
regexTarget = "secret"
regexes = ['''^phc_[A-Za-z0-9]{40,44}$''']
"""
DEFAULT_RULES = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "scrubscript/rules.toml"
# The public half of the key the backups are encrypted to, written by --setup beside
# the rules file. Without it backups are not set up, and nothing is rewritten.
RECIPIENTS = DEFAULT_RULES.parent / "backup-recipients.txt"
# The mark the removed --no-backups option left. It turns nothing off any more: an
# install that has it is told that redacting with no backup is gone, and --setup
# removes it.
OPTED_OUT = DEFAULT_RULES.parent / "no-backups"
# The values the user kept at a restore, which no scrub redacts again: one JSON line
# each, with the rule, the first four characters and the SHA-256, never the value.
KEPT = DEFAULT_RULES.parent / "kept.jsonl"
# When a hook first found gitleaks missing or backups not set up: the catch-up sweep
# looks back from here.
WAITING = STATE.parent / "waiting-since"
# Exit status of a scrub refused because no backup can be made.
NOT_REDACTING = 4
# The files a restore put back, for the next sweep to redact what was not kept.
RESTORED = STATE.parent / "restored"
# The files a restore is working on, each holding the restore's pid: no scrub touches
# one until the keep choice is saved or given up.
RESTORING = STATE.parent / "restoring"


def gitleaks_config():
    """The built-in config followed by the user's rules file, when there is one."""
    named = os.environ.get("SCRUBSCRIPT_RULES")
    path = Path(named) if named else DEFAULT_RULES
    if not path.is_file():
        if named:
            sys.exit(f"scrubscript: rules file {path}: no such file")
        return GITLEAKS_CONFIG
    return GITLEAKS_CONFIG + "\n" + path.read_text()


def process_mentions():
    """(command line, open file paths) of the running processes.

    Linux reads /proc. Where there is none (macOS), ps gives the command lines and
    lsof the open files, as one entry with no command line; without lsof only the
    command lines are seen, and the quiet period covers what that misses.
    """
    if (PROC / "self").exists():
        for proc in PROC.glob("[0-9]*"):
            try:
                cmdline = (proc / "cmdline").read_bytes().decode(errors="replace")
            except OSError:
                continue
            files = []
            try:
                for fd in (proc / "fd").iterdir():
                    files.append(os.readlink(fd))
            except OSError:
                pass
            yield cmdline, files
        return
    ps = subprocess.run(["ps", "-A", "-ww", "-o", "args="],
                        capture_output=True, text=True, errors="replace")
    for line in ps.stdout.splitlines():
        yield line, []
    if shutil.which("lsof"):
        try:
            lsof = subprocess.run(["lsof", "-nP", "-Fn"], capture_output=True, text=True,
                                  errors="replace", timeout=120)
        except subprocess.TimeoutExpired:
            return
        yield "", [line[1:] for line in lsof.stdout.splitlines() if line.startswith("n")]


def live_sessions():
    """Session ids some process names: in an open file, its command line, or the registry."""
    ids = set()
    for cmdline, files in process_mentions():
        # A scrub run names the sessions it scrubs; it is not using them.
        if "scrubscript" not in cmdline:
            ids.update(SESSION_ID.findall(cmdline))
        for name in files:
            ids.update(SESSION_ID.findall(name))
    for entry in REGISTRY.glob("*.json"):
        try:
            record = json.loads(entry.read_text())
            os.kill(int(record["pid"]), 0)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        ids.add(record.get("sessionId", ""))
    return ids


def sessions_of(path):
    """The session ids a path belongs to.

    Claude Code names a project's folder after its working directory, which can hold
    another session's id, as a scratch folder does, so what lies above a file in the
    config folder says nothing about whose it is.
    """
    resolved = Path(path).resolve()
    for root, skip in ((PROJECTS, 1), (PROJECTS.parent, 0)):
        try:
            parts = resolved.relative_to(root.resolve()).parts[skip:]
            break
        except ValueError:
            continue
    else:
        parts = resolved.parts
    return {found for part in parts for found in SESSION_ID.findall(part)}


def started_at(sid):
    """When a SessionStart hook last saw the session start, or 0."""
    try:
        return (STARTED / sid).stat().st_mtime
    except OSError:
        return 0


def process_of(sid):
    """The pid of the Claude Code process a SessionStart hook saw running the session, or None."""
    try:
        return int((STARTED / sid).read_text())
    except (OSError, ValueError):
        return None


def gone(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        pass
    return False


def session_ids():
    return sorted({p.stem for p in PROJECTS.glob("*/*.jsonl") if SESSION_ID.fullmatch(p.stem)})


def resolve(arg):
    """Targets for one command-line argument, and whether it names a session."""
    if SESSION_ID.fullmatch(arg):
        targets = sorted(PROJECTS.glob(f"*/{arg}.jsonl")) + sorted(
            p for p in PROJECTS.glob(f"*/{arg}") if p.is_dir()
        )
        if not targets:
            sys.exit(f"scrubscript: no session {arg} under {PROJECTS}")
        named = [DEBUG / f"{arg}.txt", *sorted(p for p in TELEMETRY.glob(f"*.{arg}.*") if not is_temporary(p)),
                 FILE_HISTORY / arg]
        return targets + [p for p in named if p.exists()], True
    path = Path(arg)
    if not path.exists():
        sys.exit(f"scrubscript: {arg}: no such file, folder or session id")
    return [path], False


def strays():
    """What sessions with no transcript left beside the projects folder, which no session's scrub reaches."""
    known = set(session_ids())
    left = [p for folder in (DEBUG, TELEMETRY) for p in sorted(folder.glob("*"))
            if p.is_file() and not p.is_symlink() and not is_temporary(p)]
    left += [p for p in sorted(FILE_HISTORY.glob("*")) if p.is_dir()]
    return [p for p in left if not known & set(SESSION_ID.findall(p.name))]


def files_under(targets):
    for target in targets:
        if target.is_dir():
            yield from (p for p in target.rglob("*") if p.is_file() and not is_temporary(p))
        else:
            yield target


def gitleaks():
    """The gitleaks binary, or None: SCRUBSCRIPT_GITLEAKS names one that is not on PATH."""
    return shutil.which(os.environ.get("SCRUBSCRIPT_GITLEAKS", "gitleaks"))


# What a gitleaks that cannot scan a folder prints: before 8.19 it has no dir command,
# and 8.19.0 has one that fails on a flag of its own.
OLD_GITLEAKS_SAYS = (b'unknown command "dir"', b"flag accessed but not defined")


def gitleaks_too_old():
    """Whether the gitleaks found is older than 8.19.1, the first that scans a folder."""
    return scans_no_folder(gitleaks())


@functools.lru_cache(maxsize=None)
def scans_no_folder(binary):
    """Whether this gitleaks is one of the old ones that cannot scan a folder.

    Its version cannot be read: a distribution's build may print no number. So it is
    asked to scan an empty folder, which takes about 50 ms, and an old one is known by
    what it prints: seen on 8.16.0, 8.18.4 and 8.19.0, against 8.19.1 and 8.30.1. A
    gitleaks that fails any other way, or cannot be run at all, is not called old.
    Asked once in a run and given one second, because the hook that runs when a session
    ends asks too, and has about that long to start the scrub.
    """
    with tempfile.TemporaryDirectory(prefix="scrubscript-") as empty:
        try:
            run = subprocess.run([binary, "dir", empty, "--no-banner", "--exit-code", "0"],
                                 capture_output=True, timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            return False
    return run.returncode != 0 and any(said in run.stderr for said in OLD_GITLEAKS_SAYS)


def need_gitleaks():
    binary = gitleaks()
    if not binary:
        sys.exit("scrubscript: gitleaks is not installed, and it does the detection. Install it "
                 f"({install_hint('gitleaks')}), or name its binary in SCRUBSCRIPT_GITLEAKS.")
    return binary


def kept_digests():
    """The SHA-256 of each value the user kept; a line that is not a kept entry is passed over."""
    digests = set()
    try:
        lines = KEPT.read_text().splitlines()
    except OSError:
        return digests
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("sha256"), str):
            digests.add(entry["sha256"])
    return digests


def digest_of(value):
    return hashlib.sha256(value).hexdigest()


def scan(targets, workdir, text=None):
    """gitleaks' findings for these files and folders, or for text given on its standard input.

    A finding whose secret the user kept is marked Kept: no scrub and no --filter
    redacts it, and its occurrences are guarded from shorter findings inside them.
    """
    binary = need_gitleaks()
    config = workdir / "gitleaks.toml"
    # Not in gitleaks_config(): what it holds is the scan's fingerprint, and leaving
    # scrubscript's own copies out finds nothing a scan before it missed.
    config.write_text(gitleaks_config() + TEMPORARY_ALLOWLIST)

    def run(target, n, view_text=None, decode=True):
        report = workdir / f"report-{n}.json"
        given = text if view_text is None else view_text
        proc = subprocess.run(
            [binary, *(["dir", str(target)] if given is None else ["stdin"]), "--config", str(config),
             *([] if decode else ["--max-decode-depth", "0"]),
             "--gitleaks-ignore-path", str(workdir), "--no-banner", "--no-color",
             "--log-level", "error", "--exit-code", "0",
             "--report-format", "json", "--report-path", str(report)],
            input=given, capture_output=True,
        )
        if proc.returncode != 0 and not decode and b"--max-decode-depth" in proc.stderr:
            # A gitleaks before 8.20 has no such flag, and decodes nothing anyway.
            return run(target, n, view_text)
        if proc.returncode != 0:
            # Asked only now, so that a scan that works pays nothing for the question.
            if gitleaks_too_old():
                print(not_redacting_message(OLD_GITLEAKS), file=sys.stderr)
                sys.exit(NOT_REDACTING)
            sys.exit(f"scrubscript: gitleaks failed on {target}:\n{proc.stderr.decode(errors='replace')}")
        found = around_markers(json.loads(report.read_text() or "[]"))
        report.unlink()
        return found

    findings = []
    for i, target in enumerate(targets if text is None else ["standard input"]):
        findings += run(target, i)
    findings += unescaped_findings(targets, workdir, text, findings, run)
    kept = kept_digests()
    for f in findings:
        f["Kept"] = bool(kept) and digest_of(f["Secret"].encode()) in kept
    return findings


# How many levels of JSON string inside JSON string are decoded: text a tool printed is
# one level down in a transcript, and a transcript quoted in a subagent's is two.
UNESCAPE_DEPTH = 4
ESCAPED_QUOTE = b'\\"'


def unescaped(line, depth=1):
    """(depth, text) for each JSON string in the line that holds an escaped quote, decoded,
    and in turn for each such string inside that text, down to UNESCAPE_DEPTH."""
    for token in JSON_STRING.finditer(line):
        if ESCAPED_QUOTE not in token.group(0):
            continue
        try:
            text = json.loads(token.group(0)).encode(errors="surrogatepass")
        except ValueError:
            continue
        yield depth, text
        if depth < UNESCAPE_DEPTH:
            yield from unescaped(text, depth + 1)


# A line no rule matches across: generic-api-key reaches over line breaks, between a name
# and its value, through whitespace, quotes, word characters and assignment operators.
VIEW_SEPARATOR = b"~\n"


def near_quotes(parts):
    """The indices of the lines worth scanning decoded: each line holding a quote, with the
    lines around it out to the nearest line that is not blank on each side. A line with no
    quote reads as it does in the raw text, but a match can begin or end on it."""
    keep = set()
    for k, part in enumerate(parts):
        if b'"' not in part:
            continue
        keep.add(k)
        for step in (-1, 1):
            j = k + step
            while 0 <= j < len(parts):
                keep.add(j)
                if parts[j].strip():
                    break
                j += step
    return sorted(keep)


def stored_forms(secret, depth):
    """The forms a secret found at this depth can take in the raw line: JSON-escaped once
    per level, by a writer that keeps non-ASCII as it is, as Claude Code does, or not."""
    forms = []
    for ascii_only in (False, True):
        form = secret
        for _ in range(depth):
            form = json.dumps(form, ensure_ascii=ascii_only)[1:-1]
        forms.append(form.encode(errors="surrogatepass"))
    return forms


def unescaped_findings(targets, workdir, text, raw_findings, run):
    """What gitleaks finds in the JSON strings of these files or this text once their
    escapes are undone, each placed on its raw line in the form that line stores it.

    Inside a JSON string a double quote is stored as \\", and generic-api-key, which
    reads `NAME = "value"`, finds nothing there. So each string that holds one is decoded
    and scanned as the text it stands for, which is what a scan of that text in plain
    would read. A finding the raw scan made already is dropped, and so is one that runs
    over a separator, since no file holds what it matched. One whose form is on no raw
    line stays in its decoded form, so it is reported as found only after decoding.
    run(target, name, text) scans a folder, or text when given.
    """
    sources = [None] if text is not None else [p for p in files_under(targets) if not p.is_symlink()]
    views = workdir / "views"
    # For each source, the (raw line number, depth) of each line of its view, and the
    # numbers of its view's separator lines.
    origin = defaultdict(list)
    separators = defaultdict(set)
    view_text = []

    def view_of(lines, i, out):
        for number, line in enumerate(lines, 1):
            if ESCAPED_QUOTE not in line:
                continue
            for depth, piece in unescaped(line):
                parts = piece.split(b"\n")
                previous = None
                for k in near_quotes(parts):
                    # Lines that are not neighbours in the piece must not read as neighbours.
                    if previous != k - 1:
                        origin[i].append((number, depth))
                        separators[i].add(len(origin[i]))
                        out(VIEW_SEPARATOR)
                    origin[i].append((number, depth))
                    out(parts[k] + b"\n")
                    previous = k

    def source_of(file):
        try:
            return int(Path(file).relative_to(views).parts[0])
        except ValueError:
            return int(Path(file).resolve().relative_to(views.resolve()).parts[0])

    def raw_lines(i):
        return contextlib.nullcontext(text.split(b"\n")) if text is not None else open(sources[i], "rb")

    for i, source in enumerate(sources):
        if source is None:
            view_of(text.split(b"\n"), i, view_text.append)
            continue
        try:
            with open(source, "rb") as src:
                if not any(ESCAPED_QUOTE in line for line in src):
                    continue
                src.seek(0)
                # The source's whole path, so gitleaks' allowlists of paths still apply.
                view = views / str(i) / str(source.resolve()).lstrip("/")
                view.parent.mkdir(parents=True)
                with open(view, "wb") as out:
                    view_of(src, i, out.write)
        except OSError:
            continue
    if not origin:
        return []
    # Not decoded: a base64 run reads the same raw as decoded, and the raw scan decodes it.
    if text is not None:
        found = run("standard input", "view", b"".join(view_text), decode=False)
    else:
        found = run(views, "view", decode=False)

    seen = {(f.get("File"), f["StartLine"], f["Secret"]) for f in raw_findings}
    placed = defaultdict(list)
    for f in found:
        if text is None:
            i = source_of(f["File"])
            f["File"] = str(sources[i])
        else:
            i = 0
        # The private-key rule matches over any lines, separators too, and a match that
        # takes one in joins text no file holds together: there is nothing to redact.
        first = f["StartLine"]
        if separators[i] & set(range(first, first + f["Secret"].count("\n") + 1)):
            continue
        number, depth = origin[i][first - 1]
        f["StartLine"] = number
        placed[(i, number)].append((f, depth))
    out = []
    for i in sorted({i for i, _ in placed}):
        wanted = {number for j, number in placed if j == i}
        with raw_lines(i) as lines:
            for number, line in enumerate(lines, 1):
                if number not in wanted:
                    continue
                for f, depth in placed[(i, number)]:
                    form = next((s for s in stored_forms(f["Secret"], depth) if s in line), None)
                    if form is not None:
                        f["Secret"] = form.decode(errors="surrogatepass")
                    if (f.get("File"), number, f["Secret"]) not in seen:
                        seen.add((f.get("File"), number, f["Secret"]))
                        out.append(f)
    return out


def replacement(value):
    """What goes where these bytes stood: a new marker in a live filter, else REDACTED."""
    if MARKS is None:
        return REDACTED
    while (mark := os.urandom(MARKER_ID_HEX // 2).hex()) in MARKS:
        pass
    MARKS[mark] = value
    return b"[redacted:%s]" % mark.encode()


def around_markers(findings):
    """The findings with every marker taken out of them, so nothing ever redacts one.

    A finding that lies inside a marker goes. One that runs through a marker becomes a
    finding per stretch of text around it, a line at a time, so each is still redacted.
    """
    kept = []
    for finding in findings:
        secret, match = finding["Secret"], finding.get("Match", "")
        if any(secret in marker for marker in MARKER_TEXT.findall(match)) and secret not in MARKER_TEXT.sub("", match):
            continue
        if not MARKER_TEXT.search(secret):
            kept.append(finding)
            continue
        line = finding["StartLine"]
        # A plain [redacted] beside it is what an earlier pass already cut from the match.
        for piece in re.split(f"({MARKER_TEXT.pattern}|\\[redacted\\]|\n)", secret):
            if piece == "\n":
                line += 1
            elif piece and piece != REDACTED.decode() and not MARKER_TEXT.fullmatch(piece):
                kept.append({**finding, "Secret": piece, "StartLine": line})
    return kept


def unkept(findings):
    return [f for f in findings if not f.get("Kept")]


def filter_text(live=None, as_json=False):
    """--filter: standard input with its secrets redacted, on standard output.

    For text on its way into a transcript, before it is stored. Text that cannot be
    scanned or redacted cleanly is not printed at all, and the exit status says so:
    whether it then goes on as it was is the caller's choice.

    live names the transcript of the session the text goes into, as live redaction
    runs it. Then each replaced span becomes a marker with a random id, what stood there
    is kept encrypted under that id, filed with that transcript, before the text is
    printed, and without a backup nothing is: with no backup key, no age or no
    transcript the text is not printed and the exit status is NOT_REDACTING. Only files
    are checked for first, so no age run is added to text with nothing to replace.
    as_json says the text is JSON the transcript stores as JSON, already escaped there.
    """
    global MARKS
    if live is not None:
        MARKS = {}
        reason = (NO_GITLEAKS if not gitleaks() else NO_SETUP if backup_target() is None
                  else NO_AGE if not age() else None)
        if reason or not live:
            print(not_redacting_message(reason) if reason else
                  "scrubscript: no transcript to file the backup with, so nothing is replaced", file=sys.stderr)
            sys.exit(NOT_REDACTING)
    original, found, owners = sys.stdin.buffer.read(), {}, {}
    text = original
    for _ in range(MAX_PASSES):
        with tempfile.TemporaryDirectory(prefix="scrubscript-") as workdir:
            findings = scan([], Path(workdir), text)
        if not unkept(findings):
            break
        lines = text.split(b"\n")
        lines = [line + b"\n" for line in lines[:-1]] + lines[-1:]
        rule_of = {f["Secret"].encode(): f["RuleID"] for f in findings}
        try:
            out = []
            for line, _, present in redacted(lines, findings, None):
                out.append(line)
                here = {value: rule_of.get(value, "?") for value in present}
                found.update(here)
                for mark in MARKER.findall(line):
                    owners.setdefault(mark.decode(), here)
            new = b"".join(out)
        except Unclean:
            sys.exit("scrubscript: a secret could not be redacted cleanly")
        if new == text:
            break
        text = new
    records = live_records(text, found, owners, as_json) if live else []
    if records:
        try:
            seal(Path(live), records, LIVE)
        except OSError as error:
            print(f"scrubscript: the backup could not be made, so nothing is replaced: {error}", file=sys.stderr)
            sys.exit(NOT_REDACTING)
        # For the hooks module to tell the model what each marker stands for: the rule, never
        # the value. A line per marker, so standard error cut short loses only the last.
        for r in records:
            print(json.dumps({"issued": {r["id"]: rules_of(MARKS[r["id"]], r["secrets"])}}), file=sys.stderr)
    sys.stdout.buffer.write(text)


def rules_of(span, secrets):
    """The rules of the secrets inside the span a marker replaced, read as it stands or, for
    a base64 run, decoded. A record carries every secret on its line; a span that holds
    none of them either way has all."""
    try:
        decoded = base64.b64decode(span)
    except ValueError:
        decoded = b""
    inside = {s["rule"] for s in secrets if (value := base64.b64decode(s["value"])) in span or value in decoded}
    return sorted(inside or {s["rule"] for s in secrets})


def marker_sent(tool, transcript, ids):
    """--marker-sent: log that a tool call carried markers this session issued, by id alone."""
    log_hook("MarkerSent", tool, Path(transcript).stem if transcript else "?",
             f"{len(ids)} issued marker{'s' if len(ids) != 1 else ''} ({', '.join(ids)})")


def live_records(text, found, owners, as_json):
    """One record per marker this filter left in the text: its id and what stood there.

    A span cut out of a value over several JSON lines has no secret of its own on the
    line, so it carries those of the whole piece, for the choice of which to keep.
    """
    records = []
    for mark in dict.fromkeys(m.decode() for m in MARKER.findall(text)):
        if mark in MARKS:
            held = owners.get(mark) or found
            records.append({"id": mark, "was": MARKS[mark].decode(errors="surrogateescape"),
                            "secrets": [{"rule": rule, "value": base64.b64encode(value).decode()}
                                        for value, rule in sorted(held.items())],
                            **({"json": True} if as_json else {})})
    return records


def parses(line):
    try:
        json.loads(line)
    except ValueError:
        return False
    return True


def trimmed(secret):
    """The secret without a trailing backslash that opens the next JSON escape.

    gitleaks' jwt rule admits backslashes, so in `\"Bearer eyJ...\"` it swallows the
    backslash of the closing escaped quote; replacing that leaves a bare quote.
    """
    run = len(secret) - len(secret.rstrip(b"\\"))
    return secret[:-1] if run % 2 else secret


JSON_STRING = re.compile(rb'"(?:[^"\\]|\\.)*"')


def escaped_at(line, i):
    """Whether line[i] is the character an escape's backslash applies to."""
    run = 0
    while i - run > 0 and line[i - run - 1] == 0x5C:
        run += 1
    return run % 2 == 1


def cut_spans(line, spans):
    """Redact the part of each JSON string value a span covers, keeping the JSON valid.

    A match can straddle JSON structure (a private key whose match runs on into the
    next string, a token ending on its closing quote), so the cut is made per string
    value, widened so no escape is split, and object keys are left alone.
    """
    cuts = []
    for token in JSON_STRING.finditer(line):
        ts, te = token.start() + 1, token.end() - 1
        rest = line[token.end():token.end() + 64].lstrip()
        if rest.startswith(b":"):
            continue
        for a, b in spans:
            s, e = max(a, ts), min(b, te)
            if s >= e:
                continue
            if escaped_at(line, s):
                s -= 1
            if e < te and escaped_at(line, e):
                e += 1
            cuts.append((s, e))
    merged = []
    for s, e in sorted(cuts):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    for s, e in reversed(merged):
        line = line[:s] + replacement(line[s:e]) + line[e:]
    return line


def crosses_strings(secret):
    """Whether the match holds an unescaped quote, so it runs across JSON strings."""
    run = 0
    for byte in secret:
        if byte == 0x22 and run % 2 == 0:
            return True
        run = run + 1 if byte == 0x5C else 0
    return False


def spans_of(line, value):
    found, start = [], 0
    while (k := line.find(value, start)) >= 0:
        found.append((k, k + len(value)))
        start = k + 1
    return found


def outside(spans, guarded):
    return [(a, b) for a, b in spans if not any(a < y and x < b for x, y in guarded)]


def replace_outside(line, secrets, guarded):
    """The line with each secret replaced, longest first, except where it lies in a guarded span."""
    taken = list(guarded)
    cuts = []
    for secret in secrets:
        start = 0
        while (k := line.find(secret, start)) >= 0:
            span = (k, k + len(secret))
            if outside([span], taken):
                cuts.append(span)
                taken.append(span)
                start = span[1]
            else:
                start = k + 1
    for a, b in sorted(cuts, reverse=True):
        line = line[:a] + replacement(line[a:b]) + line[b:]
    return line


# What ends a word around a secret: a kept value that gitleaks did not report is found
# as the whole word a shorter secret sits in.
WORD_END = frozenset(b" \t\r\n\"'`,;()[]{}<>\\")


def word_around(line, a, b):
    while a > 0 and line[a - 1] not in WORD_END:
        a -= 1
    while b < len(line) and line[b] not in WORD_END:
        b += 1
    return a, b


def guarded_spans(line, secrets, kept):
    """Where kept values stand in the line, so no secret is cut out of them.

    kept is (the kept values gitleaks reported in this scan, the digests of every
    kept value). A kept value it did not report is found as the word around an
    occurrence of a secret, when that word's digest is a kept one.
    """
    values, digests = kept
    guarded = [span for value in values for span in spans_of(line, value)]
    guarded += [marker.span() for marker in MARKER.finditer(line)]
    if digests:
        for secret in secrets:
            for a, b in spans_of(line, trimmed(secret)):
                x, y = word_around(line, a, b)
                if (x, y) != (a, b) and digest_of(line[x:y]) in digests:
                    guarded.append((x, y))
    return guarded


def left_in(line, secrets, kept):
    """Whether a secret is still in the line anywhere but inside a kept value."""
    guarded = guarded_spans(line, secrets, kept)
    return any(outside(spans_of(line, trimmed(s)), guarded) for s in secrets)


def redact_line(line, secrets, check_json, kept=((), frozenset())):
    """(new line, secrets found on it, or None when it cannot be redacted cleanly).

    A kept value's occurrences are guarded: a shorter secret inside one is not cut out of it.
    A DOCUMENT line is a piece of a JSON document that need not parse on its own, so its
    secrets are always cut inside string values.
    """
    guarded = guarded_spans(line, secrets, kept)
    present = [s for s in secrets if outside(spans_of(line, trimmed(s)), guarded)]
    if not present:
        return line, present
    # Each span of a live filter gets its own marker, which only the spans can give.
    if guarded or MARKS is not None:
        new = replace_outside(line, [trimmed(s) for s in present], guarded)
    else:
        new = line
        for secret in present:
            new = new.replace(trimmed(secret), REDACTED)
    # Replacing a match that crosses strings can still parse with a key cut out of it.
    straddles = check_json and any(crosses_strings(trimmed(s)) for s in present)
    if not check_json or not new.strip() or (check_json is not DOCUMENT and parses(new) and not straddles):
        return new, present
    spans = outside([span for secret in present for span in spans_of(line, trimmed(secret))], guarded)
    new = cut_spans(line, spans)
    return (new if check_json is DOCUMENT or parses(new) else None), present


# A base64 run, possibly wrapped: inside a JSON string a line break is the two bytes \n.
BASE64_RUN = re.compile(rb"(?:[A-Za-z0-9+/_-]{4,}(?:(?:\\r)?\\n)?)+={0,2}")


def redact_base64(line, secrets):
    """(new line, secrets redacted) for secrets gitleaks found only by decoding base64.

    Each run that decodes to bytes holding a secret is decoded, redacted and encoded
    again, keeping its line width. Its content changes length, which is harmless in a
    transcript but would corrupt a binary attachment, and no secret is found in one.
    """
    done = set()

    def decode(chunks):
        """(bytes, urlsafe) or (None, False)."""
        flat = b"".join(chunks)
        if len(flat) < 24:
            return None, False
        urlsafe = b"-" in flat or b"_" in flat
        try:
            padded = flat + b"=" * (-len(flat) % 4)
            if urlsafe:
                return base64.b64decode(padded, altchars=b"-_", validate=True), True
            return base64.b64decode(padded, validate=True), False
        except (binascii.Error, ValueError):
            return None, False

    def recode(match):
        parts = re.split(rb"(?:\\r)?\\n", match.group(0))
        # A word before a line break reads as a chunk too, so the blob may start a
        # chunk or two in; it ends at the first chunk wider than its wrap width.
        for start in range(min(3, len(parts))):
            width, end = len(parts[start]), start + 1
            while end < len(parts) and len(parts[end - 1]) == width and len(parts[end]) <= width:
                end += 1
            raw, urlsafe = decode(parts[start:end])
            hit = [s for s in secrets if raw is not None and s in raw]
            if not hit:
                continue
            done.update(hit)
            if MARKS is not None:
                # A marker inside the encoding could not be found again: the run is its span.
                tokens = re.split(rb"((?:\\r)?\\n)", match.group(0))
                return (b"".join(tokens[:2 * start]) + replacement(b"".join(tokens[2 * start:2 * end - 1]))
                        + b"".join(tokens[2 * end - 1:]))
            for secret in sorted(hit, key=len, reverse=True):
                raw = raw.replace(secret, REDACTED)
            encoded = base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)
            if not parts[end - 1].endswith(b"="):
                encoded = encoded.rstrip(b"=")
            wrapped = [encoded[i:i + width] for i in range(0, len(encoded), width)] if end - start > 1 else [encoded]
            return b"\\n".join(parts[:start] + wrapped + parts[end:])
        return match.group(0)

    return BASE64_RUN.sub(recode, line), done


def percent_encoded(secret):
    """A pattern for the secret as a URL stores it: each byte as itself or as %XX, in either case."""
    def byte_form(byte):
        hex_digits = b"".join(b"[%s%s]" % (c.upper(), c.lower()) if c.isalpha() else c
                              for c in (bytes([d]) for d in b"%02X" % byte))
        return b"(?:%s|%%%s)" % (re.escape(bytes([byte])), hex_digits)
    return re.compile(b"".join(byte_form(byte) for byte in secret))


def redact_percent(line, secrets, check_json):
    """(new line, secrets redacted) for secrets gitleaks found only by percent-decoding.

    Each stretch of the line that decodes to a secret is replaced whole, as the line
    stores it, and the rest of the line is left as it was. In JSON a replace that would
    not parse is cut per string value instead, as redact_line cuts one.
    """
    if b"%" not in line:
        return line, set()
    patterns = {secret: percent_encoded(secret) for secret in secrets}
    patterns = {secret: pattern for secret, pattern in patterns.items() if pattern.search(line)}
    merged = []
    for a, b in sorted(m.span() for pattern in patterns.values() for m in pattern.finditer(line)):
        if merged and a < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    if not merged:
        return line, set()
    new = line
    for a, b in reversed(merged):
        new = new[:a] + replacement(line[a:b]) + new[b:]
    if check_json is DOCUMENT or (check_json and not parses(new)):
        new = cut_spans(line, merged)
    return new, {secret for secret, pattern in patterns.items() if not pattern.search(new)}


def history_view(sessions, folder):
    """(a copy of the prompt history holding only these sessions' prompts, the pastes they name).

    Every other line is copied empty, so a finding's line number is its line in the
    history itself. The copy holds what the prompts hold: the folder is the caller's
    private one.
    """
    if not sessions or not HISTORY.is_file():
        return None, []
    marks = [sid.encode() for sid in sessions]
    folder.mkdir()
    view, pastes = folder / HISTORY.name, set()
    with open(HISTORY, "rb") as src, open(view, "wb") as dst:
        for line in src:
            entry = None
            if any(mark in line for mark in marks):
                try:
                    entry = json.loads(line)
                except ValueError:
                    pass
            if not isinstance(entry, dict) or entry.get("sessionId") not in sessions:
                dst.write(b"\n")
                continue
            dst.write(line)
            pasted = entry.get("pastedContents")
            for paste in pasted.values() if isinstance(pasted, dict) else ():
                name = paste.get("contentHash") if isinstance(paste, dict) else None
                if isinstance(name, str) and re.fullmatch(r"[0-9a-f]+", name):
                    pastes.add(PASTES / f"{name}.txt")
    return view, sorted(p for p in pastes if p.is_file())


def take_lock(path):
    """Take the lock Claude Code holds while it writes this file; the lock folder, or None.

    Whoever makes the folder holds the lock and removes it when done. One older than
    LOCK_STALE_SECONDS was abandoned, and is taken over. A session that finds the lock
    held retries for a few seconds and may then drop the prompt it was saving, so the
    caller holds it for one rename and no longer.
    """
    lock = Path(f"{path.resolve()}.lock")
    for _ in range(40):
        try:
            os.mkdir(lock)
            return lock
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > LOCK_STALE_SECONDS:
                    os.rmdir(lock)
                    continue
            except OSError:
                continue
            time.sleep(0.05)
    return None


def redact_spanning(block, pieces, check_json):
    """The lines a match that runs over these lines leaves, or None when it is not there.

    pieces is the match split at its line breaks: the end of the first line, whole
    lines, the start of the last. Plain text gets the match replaced as one piece. In
    JSON each line's part is cut inside its string values, so each line stays a record.
    """
    texts = [line.rstrip(b"\n") for line in block]
    if len(block) != len(pieces) or not texts[0].endswith(pieces[0]) or not block[-1].startswith(pieces[-1]) \
            or texts[1:-1] != pieces[1:-1]:
        return None
    start = len(texts[0]) - len(pieces[0])
    if not check_json:
        return [block[0][:start] + replacement(b"\n".join(pieces)) + block[-1][len(pieces[-1]):]]
    return [cut_spans(block[0], [(start, len(texts[0]))]),
            *(cut_spans(line, [(0, len(text))]) for line, text in zip(block[1:-1], texts[1:-1])),
            cut_spans(block[-1], [(0, len(pieces[-1]))])]


def stamp(path):
    st = path.stat()
    return st.st_size, st.st_mtime_ns


class Unclean(Exception):
    """A line could not be redacted and stay valid."""


# A JSON file that is one document over many lines, as Gemini CLI writes its chats:
# its lines do not parse one by one, so the document is checked whole.
DOCUMENT = "document"


def json_layout(path):
    """How a file's lines are JSON: True for one record per line, DOCUMENT, or None."""
    if path.suffix == ".jsonl":
        return True
    if path.suffix != ".json":
        return None
    data = path.read_bytes()
    if all(parses(line) for line in data.split(b"\n") if line.strip()):
        return True
    return DOCUMENT if parses(data) else None


def redacted(lines, findings, check_json):
    """Each line with the findings' secrets redacted: (new line, what stood there, secrets redacted).

    check_json says every line is JSON and must stay so; None says it of each line that
    is JSON as it stands; DOCUMENT says the lines together are one JSON document that
    must stay so. A match that runs over lines comes back as one line in plain
    text. Raises Unclean for a line that cannot be redacted cleanly.
    """
    kept = (sorted({f["Secret"].encode() for f in findings if f.get("Kept")}, key=len, reverse=True), kept_digests())
    findings = unkept(findings)
    secrets = sorted({s for f in findings if len(s := f["Secret"].encode()) >= MIN_SECRET_LEN}, key=len, reverse=True)
    by_line, spanning = defaultdict(set), {}
    for f in findings:
        if len(f["Secret"]) >= MIN_SECRET_LEN:
            by_line[f["StartLine"]].add(f["Secret"].encode())
            if "\n" in f["Secret"]:
                spanning[f["StartLine"]] = f["Secret"].encode().split(b"\n")
    numbered = enumerate(lines, 1)
    document = [] if check_json is DOCUMENT else None
    for number, line in numbered:
        # (the line, what the text held where this line will stand, a match cut out of it already)
        block = [(line, line, [])]
        pieces = spanning.get(number)
        if pieces:
            held = [line] + [text for _, text in itertools.islice(numbered, len(pieces) - 1)]
            as_json = all(parses(text) for text in held) if check_json is None else check_json
            cut = redact_spanning(held, pieces, as_json)
            block = [(text, text, []) for text in held]
            if cut is not None:
                block = list(zip(cut, held if len(cut) > 1 else [b"".join(held)],
                                 [[b"\n".join(pieces)]] + [[]] * (len(cut) - 1)))
        for line, held, cut_out in block:
            as_json = parses(held) if check_json is None else check_json
            new, present = redact_line(line, secrets, as_json, kept)
            encoded = [s for s in by_line.get(number, ()) if s not in present]
            if new is not None and encoded:
                new, done = redact_base64(new, encoded)
                present = present + sorted(done)
                encoded = [s for s in encoded if s not in done]
            if new is not None and encoded:
                new, done = redact_percent(new, encoded, as_json)
                present = present + sorted(done)
            if new is None or left_in(new, present, kept) or \
                    (as_json and as_json is not DOCUMENT and new.strip() and not parses(new)):
                raise Unclean
            if document is not None:
                document.append(new)
            yield new, held, present + cut_out
    if document is not None and not parses(b"".join(document)):
        raise Unclean


def backup_folder():
    return STATE.parent / "backups"


def path_key(path):
    """A short name for one file, from a hash of its full path."""
    return hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:16]


def backups_of(path):
    """The scrub's encrypted backups of one file, newest first: they are named for a hash of its path."""
    name = path_key(path)
    return sorted((p for p in backup_folder().glob(f"{name}.*.age") if f".{LIVE}." not in p.name), reverse=True)


def live_backups_of(path):
    """The backups live redaction filed with one transcript, newest first."""
    return sorted(backup_folder().glob(f"{path_key(path)}.{LIVE}.*.age"), reverse=True)


def age():
    """The age binary, or None: SCRUBSCRIPT_AGE names one that is not on PATH."""
    return shutil.which(os.environ.get("SCRUBSCRIPT_AGE", "age"))


def age_keygen():
    """The age-keygen beside the age binary, or the one on PATH, or None."""
    binary = age()
    beside = Path(binary).with_name("age-keygen") if binary else None
    return str(beside) if beside and os.access(beside, os.X_OK) else shutil.which("age-keygen")


# Where to read how to install each tool, for a platform with no package manager known here.
INSTALL_PAGES = {"age": "https://github.com/FiloSottile/age#installation",
                 "gitleaks": "https://github.com/gitleaks/gitleaks#installing"}


def install_hint(package):
    """The command that installs age or gitleaks with this platform's package manager.

    scrubscript names the command and never runs it, nor downloads a binary itself.
    """
    if sys.platform == "darwin":
        return f"brew install {package}"
    for manager, command in (("apt-get", "sudo apt install"), ("pacman", "sudo pacman -S"),
                             ("dnf", "sudo dnf install"), ("zypper", "sudo zypper install"),
                             ("apk", "sudo apk add"), ("brew", "brew install")):
        if shutil.which(manager):
            # Checked 2026-11-22: Ubuntu 24.04 to 26.04 and Debian 13 package gitleaks 8.16.
            if package == "gitleaks" and manager == "apt-get":
                return (f"{command} {package} only if your release packages 8.19.1 or later, which Ubuntu 24.04 "
                        "and Debian 13 do not; otherwise https://github.com/gitleaks/gitleaks/releases")
            if package == "age" and manager == "apt-get":
                return (f"{command} {package} only if your release packages 1.3 or later; "
                        "otherwise https://github.com/FiloSottile/age/releases")
            return f"{command} {package}"
    return f"see {INSTALL_PAGES[package]}"


def backup_target():
    """The recipients file each backup is encrypted to, or None when there is none."""
    return str(RECIPIENTS) if RECIPIENTS.is_file() else None


# Why no scrub may rewrite a file.
NO_GITLEAKS, OLD_GITLEAKS, NO_SETUP, NO_AGE, BAD_KEY = "no gitleaks", "old gitleaks", "no setup", "no age", "bad key"
# The reasons a fresh install has, which leave no sweep record to catch up from.
WAITS = (NO_GITLEAKS, OLD_GITLEAKS, NO_SETUP)


def key_error():
    """age's own one-line error when it cannot encrypt to the recipients file, else None.

    Asking age is the only check that agrees with what a backup will do.
    """
    try:
        probe = subprocess.run([age(), "-R", str(RECIPIENTS)], input=b"probe", stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=3)
    except (OSError, subprocess.SubprocessError) as error:
        return str(error)
    if probe.returncode == 0:
        return None
    lines = probe.stderr.decode(errors="replace").strip().splitlines()
    return lines[0] if lines else f"age exited {probe.returncode}"


def not_redacting():
    """Why no scrub may rewrite a file, or None: nothing to find secrets with, or no backup to keep."""
    if not gitleaks():
        return NO_GITLEAKS
    return OLD_GITLEAKS if gitleaks_too_old() else backup_problem()


def backup_problem():
    """Why no backup can be made, or None: backups not set up, no age, or a key age cannot use."""
    if backup_target() is None:
        return NO_SETUP
    if not age():
        return NO_AGE
    return BAD_KEY if key_error() else None


def own_command():
    """How the user runs this script: the installed command, or the plugin's own file."""
    if Path(sys.argv[0]).name == "scrubscript":
        return "scrubscript"
    return f"python3 {shlex.quote(os.path.abspath(__file__))}"


def not_redacting_message(reason):
    """What to tell the user about a refusal, with the command for each way out."""
    cmd = own_command()
    if reason == NO_GITLEAKS:
        return (f"scrubscript is not redacting: gitleaks, which finds the secrets, is not installed. "
                f"Install it ({install_hint('gitleaks')}), version 8.19.1 or later.")
    if reason == OLD_GITLEAKS:
        return (f"scrubscript is not redacting: the gitleaks at {gitleaks()} is older than 8.19.1, the first "
                f"version that scans the way scrubscript asks. Install a newer one ({install_hint('gitleaks')}), or name a newer "
                f"binary in SCRUBSCRIPT_GITLEAKS.")
    if reason == NO_SETUP:
        before = ("Redacting with no backup is no longer offered, so the --no-backups choice made here "
                  "no longer applies. " if OPTED_OUT.exists() else "")
        return (f"scrubscript is not redacting, at a session's end or as text comes in, until you set up backups. "
                f"{before}In a terminal no agent can "
                f"read, run `{cmd} --setup`: it shows the recovery code that undoes every redaction.")
    if reason == BAD_KEY:
        return (f"scrubscript is not redacting: the key in {RECIPIENTS} cannot be used ({key_error()}). "
                f"Fix the key in that file, or run `{cmd} --setup` in a terminal for a new key.")
    return (f"scrubscript is not redacting: age, which encrypts the backups, is not installed. "
            f"Install it ({install_hint('age')}).")


def classic_key_message():
    """What to tell the user whose recipients file holds a key that is not post-quantum.

    Redaction goes on with such a key: a backup a quantum computer could open is
    still safer than the secret left in the transcript.
    """
    return (f"scrubscript backs up redactions to a key in {RECIPIENTS} that is not a post-quantum age key, so a "
            f"quantum computer could open them. In a terminal no agent can read, run `{own_command()} --setup` "
            f"(age 1.3 or later) for a post-quantum key, then `--rekey` with the recovery code you have now to move the older backups onto it.")


def not_redacting_short(reason):
    """The refusal in a few words, for the hook log."""
    return {NO_GITLEAKS: "gitleaks is not installed", OLD_GITLEAKS: "gitleaks is older than 8.19.1",
            NO_SETUP: "backups not set up", NO_AGE: "age is not installed",
            BAD_KEY: "the key in the recipients file cannot be used"}[reason]


def at_own_terminal():
    """Whether a person runs this at a terminal, outside Claude Code."""
    return not os.environ.get("CLAUDECODE") and sys.stdin.isatty() and sys.stdout.isatty()


def refuse_outside_terminal(flag, why, arguments=()):
    """Exit unless a person runs this at a terminal of their own, outside Claude Code.

    The refusal ends with the whole command, since the one who reads it is often an
    agent that was asked to run it, and has to hand the person a line to paste.
    """
    if not at_own_terminal():
        command = " ".join([own_command(), flag.split()[0], *map(shlex.quote, arguments)])
        sys.exit(f"scrubscript: run {flag} yourself, in a terminal and outside Claude Code: {why}. "
                 f"The command to run there:\n  {command}")


def mark_waiting():
    """Note when a hook first found nothing redacting, so the first sweep after can catch up from there."""
    try:
        WAITING.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(WAITING, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        pass


def write_choice(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(f".{path.name}.tmp")
    partial.write_text(text)
    os.replace(partial, path)


# Post-quantum recipients: age's own, and age-plugin-tagpq's hardware-token ones.
POST_QUANTUM_PREFIXES = ("age1pq1", "age1tagpq1")


def post_quantum_recipients():
    """Whether every key in the recipients file is a post-quantum age key.

    Read as bytes: age accepts a comment that is not UTF-8, so this must too.
    """
    keys = [line.strip() for line in RECIPIENTS.read_bytes().decode(errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    return bool(keys) and all(key.startswith(POST_QUANTUM_PREFIXES) for key in keys)


def setup():
    """--setup: make a key pair, keep the public half, show the secret half once as the recovery code.

    The key is post-quantum (hybrid ML-KEM-768 and X25519), so setup takes age 1.3 or
    later; no classic key is made.

    The secret key comes from age-keygen through a pipe and goes nowhere but the
    terminal. A backup is encrypted to the public half and opened with that key, and only
    once that works is the key recorded.
    """
    refuse_outside_terminal("--setup", "the recovery code it shows would otherwise be written to a "
                            "session's transcript and sent to the model")
    binary, keygen = age(), age_keygen()
    if not binary or not keygen:
        sys.exit(f"scrubscript: age is not installed, and it encrypts the backups. Install it "
                 f"({install_hint('age')}), then run --setup again. Nothing was changed.")
    made = subprocess.run([keygen, "-pq"], capture_output=True)
    secret = next((line for line in made.stdout.decode(errors="replace").splitlines()
                   if line.startswith("AGE-SECRET-KEY-")), None)
    if made.returncode != 0 or not secret:
        sys.exit(f"scrubscript: age-keygen could not make a post-quantum key, which takes age 1.3 or later "
                 f"({install_hint('age')}): {made.stderr.decode(errors='replace').strip()}")
    public = subprocess.run([keygen, "-y"], input=f"{secret}\n".encode(), capture_output=True)
    recipient = public.stdout.decode().strip()
    # A backup made and opened before anything is recorded: the key must work.
    with tempfile.TemporaryDirectory(prefix="scrubscript-setup-") as workdir:
        sealed = Path(workdir) / "probe.age"
        with open(sealed, "wb") as dst:
            made = subprocess.run([binary, "-r", recipient], input=b"probe", stdout=dst, stderr=subprocess.PIPE)
        opened = subprocess.run([binary, "--decrypt", "-i", "-", str(sealed)], input=f"{secret}\n".encode(),
                                capture_output=True)
    if public.returncode != 0 or made.returncode != 0 or opened.stdout != b"probe":
        sys.exit("scrubscript: age could not make and open a test backup, so backups were not set up: "
                 f"{(made.stderr or opened.stderr).decode(errors='replace').strip()}")
    # The code is shown on the terminal's alternate screen, which most terminals clear
    # on leaving it, so it stays out of the scrollback and of a scrollback saved to disk.
    sys.stdout.write("\033[?1049h\033[H")
    print("This is your scrubscript recovery code. It is shown this once and kept nowhere on this machine:\n")
    print(f"    {secret}\n")
    print("Save it now, in a password manager. It is the only way to open a backup: --restore asks for it.\n"
          "Never paste it into a Claude Code session, where it would be written to the transcript.\n"
          "This screen is cleared when you press Enter.")
    try:
        input("\nPress Enter once the code is saved. ")
    finally:
        sys.stdout.write("\033[?1049l")
        sys.stdout.flush()
    # Recorded only now: a setup stopped before Enter leaves no key whose code was not saved.
    again = RECIPIENTS.is_file()
    write_choice(RECIPIENTS, "# The public key scrubscript encrypts its backups to. Its secret half is the\n"
                 "# recovery code --setup showed once; it is kept nowhere on this machine.\n"
                 "# age refuses to mix post-quantum and classic keys: a key added here must be post-quantum too.\n"
                 + recipient + "\n")
    OPTED_OUT.unlink(missing_ok=True)
    print("Backups are on: every redaction can be undone with the recovery code you saved.")
    if again:
        print("Backups made before this keep needing the recovery code you had then; the new one opens "
              f"the backups made from now on. To move the older ones onto the new key, run `{own_command()} --rekey` "
              "and give it the code you had then.")
    return catch_up()


def catch_up():
    """Scrub the sessions that ended while backups were not set up: a sweep, here and now."""
    print("Scrubbing the sessions that ended in the meantime...", flush=True)
    return sweep()


# A backup's first line names its format: older backups held whole lines, and are not read.
BACKUP_FORMAT = 2


def common_prefix(a, b):
    """The length of the start a and b share, found by comparing halves rather than bytes."""
    low, high = 0, min(len(a), len(b))
    while low < high:
        mid = (low + high + 1) // 2
        if a[low:mid] == b[low:mid]:
            low = mid
        else:
            high = mid - 1
    return low


def stretch(was, now, line, occurrence, secrets):
    """What puts one redacted line back: where it is, and the stretch of it that differs.

    The line is found by the SHA-256 of its redacted form and which occurrence of that
    text in the file it is. Only the bytes between the first and the last that differ
    are kept, so a long line costs what its secrets cost and two distant secrets on it
    keep the text between them. The secrets found there are kept by rule and value, for
    the choice of which restored values to keep.
    """
    start = common_prefix(was, now)
    tail = common_prefix(was[start:][::-1], now[start:][::-1])
    return {"line": line, "occurrence": occurrence, "start": start,
            "end": len(now) - tail, "was": base64.b64encode(was[start:len(was) - tail]).decode(),
            "secrets": [{"rule": rule, "value": base64.b64encode(value).decode()} for rule, value in secrets]}


# The middle of a live backup's name, and its format: each record names one marker.
LIVE, LIVE_FORMAT = "live", 3
# The end of a backup's name while age is writing it.
PARTIAL = ".partial"


class Sealing:
    """A backup filed with one file, its records encrypted as they are added.

    The backup is encrypted to the public key in the recipients file, so this machine
    can write it and only the holder of the secret key can read it. Each record goes to
    age's standard input as it is added: no readable copy of the records touches the
    disk, and none is held here, so a scrub holds one line's record at a time however
    much its backup keeps. age writes beside the backup's name, under a name no restore
    or sweep reads as a backup, and only finish() gives the backup its name, once age
    has exited 0; every other way out must call abandon(), which stops age and removes
    what it wrote, and which does nothing after finish(). A sidecar beside the backups
    names the file, so the sweep can tell when it is gone without opening one, and
    removes the file's backups of either kind with it.
    """

    def __init__(self, path, kind=None):
        recipient = backup_target()
        binary = age()
        if not binary:
            raise OSError("age is not installed, and it encrypts the backup")
        if not recipient:
            raise OSError("backups are not set up")
        self.path, self.folder = path, backup_folder()
        os.makedirs(self.folder, mode=0o700, exist_ok=True)
        self.backup = self.folder / f"{path_key(path)}.{kind + '.' if kind else ''}{time.time_ns()}.age"
        self.writing = self.backup.with_name(self.backup.name + PARTIAL)
        self.errors = tempfile.TemporaryFile()
        try:
            with os.fdopen(os.open(self.writing, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as dst:
                self.age = subprocess.Popen([binary, "-R", recipient], stdin=subprocess.PIPE, stdout=dst,
                                            stderr=self.errors)
        except BaseException:
            self.writing.unlink(missing_ok=True)
            self.errors.close()
            raise
        try:
            self.add({"path": str(path.resolve()), "format": LIVE_FORMAT if kind == LIVE else BACKUP_FORMAT,
                      **({"kind": kind} if kind else {})})
        except BaseException:
            self.abandon()
            raise

    def add(self, record):
        try:
            self.age.stdin.write(json.dumps(record).encode())
            self.age.stdin.write(b"\n")
        except BrokenPipeError:
            raise self.failure() from None

    def failure(self):
        """age's own account of why it stopped, once it has exited."""
        self.age.wait()
        self.errors.seek(0)
        return OSError(f"age: {self.errors.read().decode(errors='replace').strip()}")

    def finish(self):
        """Wait for age to seal what was added; returns the backup, under its name."""
        try:
            self.age.stdin.close()
        except BrokenPipeError:
            pass
        if self.age.wait() != 0:
            raise self.failure()
        os.replace(self.writing, self.backup)
        self.errors.close()
        sidecar = self.folder / f"{path_key(self.path)}.path"
        try:
            with os.fdopen(os.open(sidecar, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as named:
                named.write(str(self.path.resolve()) + "\n")
        except FileExistsError:
            pass
        return self.backup

    def abandon(self):
        if self.age.poll() is None:
            self.age.kill()
        self.age.wait()
        with contextlib.suppress(BrokenPipeError):
            self.age.stdin.close()
        self.errors.close()
        self.writing.unlink(missing_ok=True)


def seal(path, records, kind=None):
    """Encrypt these records, filed with one file; returns the backup."""
    sealing = Sealing(path, kind)
    try:
        for record in records:
            sealing.add(record)
        return sealing.finish()
    except BaseException:
        sealing.abandon()
        raise


# Backups made before sidecars name nothing, cannot be read, and expired after this long.
OLD_BACKUP_SECONDS = 14 * 86400

# A backup still named .partial this long after age last wrote to it was left by a scrub
# that was killed: the file is made when the scrub reaches its first changed line, and a
# scrub of a 589 MB transcript took minutes, so a day is far past any scrub still
# writing, and a stale one kept that long costs nothing.
PARTIAL_SECONDS = 86400


# How long a live backup waits for its transcript to appear. The file is made seconds
# after a session's first record; an hour also covers a clock step or a slow first turn.
LIVE_GRACE_SECONDS = 3600


def prune_backups():
    """Remove the backups of each file that is gone: they can put nothing back.

    A live backup is filed before Claude Code has written its transcript, so one younger
    than LIVE_GRACE_SECONDS stays, with its sidecar, while the file is missing. A backup
    in the older format has no sidecar and is not read any more, so it is removed once
    it is as old as that format kept a backup. A backup a killed scrub left half
    written, under its .partial name, is removed once no scrub can still be writing it.
    """
    folder, now = backup_folder(), time.time()
    for sidecar in folder.glob("*.path"):
        try:
            if Path(sidecar.read_text().strip()).exists():
                continue
        except OSError:
            continue
        waiting = False
        for backup in folder.glob(f"{sidecar.stem}.*"):
            if backup == sidecar:
                continue
            # A live backup age is still writing is spared too: finish() needs it to rename.
            named = backup.name.removesuffix(PARTIAL)
            try:
                if named.startswith(f"{sidecar.stem}.{LIVE}.") and named.endswith(".age") \
                        and now - backup.stat().st_mtime < LIVE_GRACE_SECONDS:
                    waiting = True
                    continue
            except OSError:
                continue
            backup.unlink(missing_ok=True)
        if not waiting:
            sidecar.unlink(missing_ok=True)
    for backup in folder.glob("*.age"):
        try:
            if not (folder / f"{backup.name.split('.')[0]}.path").exists() \
                    and now - backup.stat().st_mtime > OLD_BACKUP_SECONDS:
                backup.unlink()
        except OSError:
            pass
    for writing in folder.glob(f"*.age{PARTIAL}"):
        try:
            if now - writing.stat().st_mtime > PARTIAL_SECONDS:
                writing.unlink()
        except OSError:
            pass


# A file is rewritten through a copy beside it, which a kill leaves behind. Its name ends
# in this, which no other tool gives a file: only a name that does is ever taken for
# scrubscript's own, kept out of every scan and restore, and removed.
TEMPORARY_MARK = ".scrubscript-tmp"
# tempfile's name for prefix ".<name>.": eight characters of its own alphabet, then the mark.
TEMPORARY_NAME = re.compile(r"\..+\.[a-z0-9_]{8}" + re.escape(TEMPORARY_MARK))
# The same, for gitleaks, which matches it against a file's whole path.
TEMPORARY_ALLOWLIST = f"""
# scrubscript's own temporary copies, as a scrub or restore is writing them or a kill left them.
[[allowlists]]
description = "scrubscript's temporary files"
paths = ['''(?:^|/)\\.[^/]+\\.[a-z0-9_]{{8}}{re.escape(TEMPORARY_MARK)}$''']
"""
# A copy last written this long ago was left by a run that was killed. It must not stay
# long: a killed restore's copy holds the restored values in plain text, and no scan reads
# a marked copy. A run writes its copy line by line, and after the last line only seals
# the backup and renames, so a copy not written to for an hour is dead. A copy removed
# under a run that is still alive, as across a suspend, only fails that run's rename:
# the original stays as it was.
LEFTOVER_SECONDS = 3600


def temporary_beside(path):
    """An open file beside path, for the copy that replaces it, under a marked name."""
    return tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", suffix=TEMPORARY_MARK,
                                       delete=False)


def is_temporary(path):
    return TEMPORARY_NAME.fullmatch(Path(path).name) is not None


# How versions before TEMPORARY_MARK named the copy of a file: nothing in it is proof.
UNMARKED_NAME = re.compile(r"\.(.+)\.[a-z0-9_]{8}")


def scrubbed_places():
    """Every file in the folders scrubs rewrite files in, and the copies beside the prompt history."""
    for top in (PROJECTS, PASTES, DEBUG, TELEMETRY, FILE_HISTORY):
        for root, _, names in os.walk(top):
            yield from (Path(root) / name for name in names)
    yield from HISTORY.parent.glob(f".{HISTORY.name}.*")


def unmarked_leftovers():
    """Files named the way older versions named a temporary copy, beside the file it would copy."""
    return [path for path in scrubbed_places()
            if (named := UNMARKED_NAME.fullmatch(path.name)) and (path.parent / named.group(1)).is_file()]


def remove_leftovers():
    """Remove the temporary copies killed runs left beside the files scrubs rewrite.

    Only a regular file of this user's whose name carries the mark, last written more
    than LEFTOVER_SECONDS ago. A file named like the copies of older versions, without
    the mark, could be another tool's, and is never touched: --doctor lists them.
    """
    now, me = time.time(), os.getuid()
    for path in scrubbed_places():
        if not is_temporary(path):
            continue
        try:
            st = path.lstat()
            if stat.S_ISREG(st.st_mode) and st.st_uid == me and now - st.st_mtime > LEFTOVER_SECONDS:
                path.unlink()
        except OSError:
            continue


def put_back(path, records):
    """Put each redacted stretch back where its line is now; (a one-line report, the records put back).

    A line is found by the digest of what it holds now and which occurrence of that
    text it is, not by its number, so lines added since the redaction stay as they
    are. The file is replaced the way a scrub replaces it: not if it changed meanwhile,
    and the prompt history only under its lock.
    """
    wanted = defaultdict(dict)
    for record in records:
        wanted[record["line"]][record["occurrence"]] = record
    before, st, lock, restored = stamp(path), path.stat(), None, []
    seen = Counter()
    out = temporary_beside(path)
    try:
        with out, open(path, "rb") as src:
            for line in src:
                digest = hashlib.sha256(line).hexdigest()
                # Only the texts a record names are counted: no other line's occurrence matters.
                bucket = wanted.get(digest)
                record = bucket.pop(seen[digest], None) if bucket is not None else None
                if bucket is not None:
                    seen[digest] += 1
                if record:
                    line = line[:record["start"]] + base64.b64decode(record["was"]) + line[record["end"]:]
                    restored.append(record)
                out.write(line)
        if restored and path.resolve() == HISTORY.resolve():
            lock = take_lock(path)
            if not lock:
                return f"SKIP {path}: Claude Code holds its lock", []
        if not restored:
            return f"SKIP {path}: none of the lines this backup redacted are there", []
        if stamp(path) != before:
            return f"SKIP {path}: changed while restoring", []
        os.chmod(out.name, st.st_mode & 0o7777)
        os.replace(out.name, path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    finally:
        if os.path.exists(out.name):
            os.unlink(out.name)
        if lock:
            os.rmdir(lock)
    missing = len(records) - len(restored)
    return (f"restored {len(restored)} line(s) in {path}" + (f"; {missing} no longer there" if missing else ""),
            restored)


def session_files(transcript):
    """(a transcript and every file under its session's folder, the folders that could not be listed)."""
    found, unread = [], []

    def note(error):
        # A session with no folder of its own is the usual case.
        if not isinstance(error, FileNotFoundError):
            unread.append(error.filename)

    for root, _, names in os.walk(transcript.with_suffix(""), onerror=note):
        found += [path for name in names if (path := Path(root) / name).is_file() and not is_temporary(path)]
    return [transcript] + sorted(found), unread


def put_back_live(transcript, records, restored):
    """Replace each record's own marker with what stood there; (a report, the ids put back, stopped, clashing ids).

    Markers are looked for in the transcript and in each file under its session's
    folder, and every place one stands is put back, since one piece can be stored more
    than once. Two records with one id and different values are refused. In a JSONL file
    plain text is escaped, a tool's record stands as it was filtered, and a line that
    would not parse keeps its markers. A file is replaced the way a scrub replaces one:
    not if it changed meanwhile. Each file is added to restored as soon as it holds a
    value again, because a restore keeps its modification time and only that queue
    leads a sweep to it. A restore that stops at a file keeps what it already put back.
    """
    values, clashing = {}, set()
    for record in records:
        value = (record["was"], bool(record.get("json")))
        if values.setdefault(record["id"], value) != value:
            clashing.add(record["id"])
    placed, changed = set(), []
    files, unread = session_files(transcript)
    for path in files:
        try:
            before = stamp(path)
            data = path.read_bytes()
        except FileNotFoundError:
            continue
        except OSError:
            unread.append(path)
            continue
        if b"[redacted:" not in data:
            continue
        is_jsonl, found = path.suffix == ".jsonl", set()

        def fill(match, into):
            mark = match.group(1).decode()
            if mark not in values or mark in clashing:
                return match.group(0)
            into.add(mark)
            was, is_json = values[mark]
            return (escape(was) if is_jsonl and not is_json else was).encode(errors="surrogateescape")

        if is_jsonl:
            lines = data.split(b"\n")
            for n, line in enumerate(lines):
                here = set()
                filled = MARKER.sub(lambda match: fill(match, here), line)
                if here and parses(filled):
                    lines[n] = filled
                    found |= here
            new = b"\n".join(lines)
        else:
            new = MARKER.sub(lambda match: fill(match, found), data)
        if new == data:
            continue
        why = "it changed while restoring" if stamp(path) != before else None
        if not why:
            partial = None
            try:
                st = path.stat()
                partial = temporary_beside(path)
                with partial:
                    partial.write(new)
                os.chmod(partial.name, st.st_mode & 0o7777)
                os.replace(partial.name, path)
                restored.add(path)
                changed.append(path)
                placed |= found
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
            except OSError as error:
                why = error.strerror or str(error)
            finally:
                # It holds the restored values in clear text, where no scrub looks.
                if partial and os.path.exists(partial.name):
                    os.unlink(partial.name)
        if why:
            return (f"SKIP {transcript}: stopped at {path}: {why}. The {len(changed)} file(s) already put back are "
                    "redacted again by the next sweep, and the backups are kept", placed, True, clashing)
    if unread:
        # It may hold a marker of a backup whose other places all came back.
        names = ", ".join(str(path) for path in unread)
        return (f"SKIP {transcript}: could not read {names}. The {len(changed)} file(s) already put back are "
                "redacted again by the next sweep, and the backups are kept", placed, True, clashing)
    if not placed:
        return f"SKIP {transcript}: no marker of these backups is in its files", placed, False, clashing
    missing = len(values) - len(placed) - len(clashing)
    return (f"restored {len(placed)} live redaction(s) in {len(changed)} file(s) of {transcript}"
            + (f"; {missing} not in any file" if missing else ""), placed, False, clashing)


def restore_live(path, binary, opener, code, values, restored):
    """Put back the live backups of one transcript this key opens; True when something stayed redacted.

    A backup the key does not open keeps its markers, and no other backup depends on
    it. One is removed once every marker it holds has been put back.
    """
    opened, closed, older = [], 0, 0
    for backup in live_backups_of(path):
        run = subprocess.run([binary, "--decrypt", *opener, str(backup)], input=code,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        lines = run.stdout.splitlines() if run.returncode == 0 else []
        if not lines:
            closed += 1
            continue
        if json.loads(lines[0]).get("format") != LIVE_FORMAT:
            older += 1
            continue
        opened.append((backup, [json.loads(line) for line in lines[1:]]))
    if not opened and not closed and not older:
        return False
    failed = closed > 0 or older > 0
    if opened:
        report, placed, stopped, clashing = put_back_live(path, [r for _, records in opened for r in records], restored)
        print(report)
        for backup, records in opened:
            for record in records:
                if record["id"] in placed:
                    for secret in record.get("secrets", []):
                        values.setdefault(base64.b64decode(secret["value"]), secret["rule"])
            if not stopped and all(record["id"] in placed for record in records):
                backup.unlink()
        if clashing:
            print(f"  {len(clashing)} marker(s) share an id with a different value, so none of them was put back; "
                  "their backups are kept")
        everything = {record["id"] for _, records in opened for record in records}
        failed = failed or stopped or bool(everything - placed)
    if closed:
        print(f"  {closed} live backup(s) cannot be opened with this key, and their markers stay")
    if older:
        print(f"  {older} live backup(s) were written by an earlier development version, which this version does "
              "not read, so what they hold stays redacted")
    return failed


def escape(text):
    """Text as it stands inside a JSON string in a transcript line."""
    return json.dumps(text, ensure_ascii=False)[1:-1]


def rekey(identity):
    """--rekey: encrypt every backup the old key opens to the recipients file instead; 0 when none failed.

    Moves the backups made before a --setup onto its new post-quantum key, so the old
    recovery code is no longer needed and a copy taken before the move is the only one
    a quantum computer could open. The old code is asked for at the terminal, or read
    from --identity FILE, as --restore does. age decrypts into a pipe that a second age
    encrypts from, so no plaintext reaches the disk. A backup the old key does not
    open, such as one already on the new key, is left as it is. Each backup keeps its
    name, mode and time, which the sweep reads to decide when it goes.
    """
    binary = age()
    if not binary:
        sys.exit(f"scrubscript: age is not installed, and it opens the backups. Install it ({install_hint('age')}).")
    if backup_problem() or not post_quantum_recipients():
        sys.exit(f"scrubscript: --rekey moves the backups onto the post-quantum key in {RECIPIENTS}, and there is "
                 f"none to use. In a terminal, run `{own_command()} --setup` first, then --rekey with the old code.")
    backups = sorted([*backup_folder().glob("*.age"), *backup_folder().glob("*.age.unplaced")])
    if not backups:
        print(f"no backups in {backup_folder()}: nothing to re-encrypt")
        return 0
    if identity:
        opener, code = ["-i", identity], None
    else:
        refuse_outside_terminal("--rekey without --identity", "the recovery code it asks for would otherwise "
                                "be written to a session's transcript and sent to the model")
        opener, code = ["-i", "-"], getpass.getpass("Old recovery code: ").strip().encode() + b"\n"
    moved, kept, failed = 0, 0, 0
    for backup in backups:
        outcome = rekey_one(binary, opener, code, backup)
        moved, kept, failed = moved + (outcome == "moved"), kept + (outcome == "kept"), failed + (outcome == "failed")
    print(f"re-encrypted {moved} backup(s) to {RECIPIENTS}; left {kept} the old key does not open as they were"
          + (f"; {failed} could not be re-encrypted and were left as they were" if failed else ""))
    return 1 if failed else 0


def rekey_one(binary, opener, code, backup):
    """Re-encrypt one backup in place; "moved", "kept" when the old key does not open it, or "failed"."""
    partial = backup.with_name(f".{backup.name}.rekey")
    try:
        before = backup.stat()
        with open(partial, "wb") as sealed:
            opened = subprocess.Popen([binary, "--decrypt", *opener, str(backup)], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            sealing = subprocess.Popen([binary, "-R", str(RECIPIENTS)], stdin=opened.stdout, stdout=sealed,
                                       stderr=subprocess.PIPE)
            opened.stdout.close()
            opened.stdin.write(code or b"")
            opened.stdin.close()
            sealing_error = sealing.communicate()[1]
            opened.wait()
        if opened.returncode != 0:
            return "kept"
        if sealing.returncode != 0:
            print(f"FAILED {backup.name}: {sealing_error.decode(errors='replace').strip()}")
            return "failed"
        os.chmod(partial, stat.S_IMODE(before.st_mode))
        os.utime(partial, ns=(before.st_atime_ns, before.st_mtime_ns))
        # A --restore meanwhile may have put the backup back and removed it.
        if not backup.exists():
            return "kept"
        os.replace(partial, backup)
        return "moved"
    except OSError as error:
        print(f"FAILED {backup.name}: {error}")
        return "failed"
    finally:
        partial.unlink(missing_ok=True)


def restore(paths, identity):
    """Undo the redactions of these files from their encrypted backups, newest first; 0 only when all came back.

    Without an identity file the recovery code is asked for at the terminal, and goes
    to age on its standard input: it is never written to a file. With one, age reads
    the secret key from it, and asks for its passphrase when it has one. A backup that
    was put back is removed; one that could not be stops the older ones of that file,
    which hold the lines as they were before it.
    """
    binary = age()
    if not binary:
        sys.exit(f"scrubscript: age is not installed, and it opens the backups. Install it ({install_hint('age')}).")
    live, failed, todo, values = live_sessions(), False, [], {}
    for path in paths:
        backups = backups_of(path) + live_backups_of(path)
        if not path.is_file() or not backups:
            print(f"SKIP {path}: no backup of it in {backup_folder()}, so nothing to put back")
            failed = True
        elif live & sessions_of(path):
            print(f"SKIP {path}: a process still names its session")
            failed = True
        else:
            todo.append((path, backups))
    if not todo:
        return 1
    if identity:
        opener, code = ["-i", identity], None
    else:
        refuse_outside_terminal("--restore without --identity", "the recovery code it asks for would otherwise "
                                "be written to a session's transcript and sent to the model",
                                [str(path) for path, _ in todo])
        opener, code = ["-i", "-"], getpass.getpass("Recovery code: ").strip().encode() + b"\n"
    restored = set()
    for path, _ in todo:
        mark_restoring(path)
    try:
        failed = put_back_all(todo, binary, opener, code, identity, values, restored) or failed
        choose_kept(values)
    finally:
        # Until the keep choice is made, or given up, every scrub leaves these files
        # alone, and only then are they queued for the next sweep: a scrub meanwhile
        # would redact again a value the user was about to keep.
        for path in sorted(restored):
            queue_restored(path)
        for path, _ in todo:
            (RESTORING / path_key(path)).unlink(missing_ok=True)
    return 1 if failed else 0


def put_back_all(todo, binary, opener, code, identity, values, restored):
    """Put back each file's backups, the scrub's newest first and then live redaction's; True when one could not be.

    A scrub's backup finds its line by what the line holds, so one that cannot be put
    back stops what would change those lines: the older ones, and the live markers. The
    values put back are gathered in values, and the files restored in restored.
    """
    failed = False
    for path, _ in todo:
        for backup in backups_of(path):
            opened = subprocess.run([binary, "--decrypt", *opener, str(backup)], input=code,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL if code else None)
            if opened.returncode != 0:
                print(f"FAILED {path}: " + (f"age could not open {backup.name} with {identity}" if identity
                                            else f"the recovery code does not open {backup.name}"))
                failed = True
                break
            lines = opened.stdout.splitlines()
            header = json.loads(lines[0]) if lines else {}
            if header.get("format") != BACKUP_FORMAT:
                print(f"SKIP {path}: {backup.name} was made by an older scrubscript, and is not read")
                failed = True
                break
            records = [json.loads(line) for line in lines[1:]]
            report, put = put_back(path, records)
            print(report)
            if not report.startswith("restored"):
                failed = True
                break
            if len(put) < len(records):
                # What could not be placed is kept, encrypted as it was, for as long as
                # the file exists; no restore reads it again.
                kept = backup.with_name(backup.name + ".unplaced")
                os.replace(backup, kept)
                print(f"  kept the backup of the {len(records) - len(put)} stretch(es) not placed, in {kept}")
                failed = True
            else:
                backup.unlink()
            restored.add(path)
            for record in put:
                for secret in record.get("secrets", []):
                    values.setdefault(base64.b64decode(secret["value"]), secret["rule"])
        else:
            failed = restore_live(path, binary, opener, code, values, restored) or failed
        if not any(p.suffix != ".path" for p in backup_folder().glob(f"{path_key(path)}.*")):
            (backup_folder() / f"{path_key(path)}.path").unlink(missing_ok=True)
    return failed


def mark_restoring(path):
    RESTORING.mkdir(parents=True, exist_ok=True)
    (RESTORING / path_key(path)).write_text(str(os.getpid()))


def restoring(path):
    """Whether a restore that is still running is working on this file.

    A mark left by a restore that was killed names a process that is gone, and counts
    for nothing.
    """
    try:
        pid = int((RESTORING / path_key(path)).read_text())
    except (OSError, ValueError):
        return False
    return pid != os.getpid() and not gone(pid)


def queue_restored(path):
    """Name a restored file for the next sweep, which redacts again what was not kept."""
    RESTORED.mkdir(parents=True, exist_ok=True)
    (RESTORED / path_key(path)).write_text(str(path.resolve()) + "\n")


def choose_kept(values):
    """Ask which restored values to keep; each kept one is never redacted again.

    A value is shown by its rule and first four characters. Nothing is kept unless it
    is picked, and without a terminal nothing is asked: the next sweep redacts every
    restored value again, with a new backup.
    """
    if not values:
        return
    listed = sorted(values.items(), key=lambda item: (item[1], item[0]))
    if not at_own_terminal():
        print(f"{len(listed)} restored value(s) are redacted again at the next sweep. To keep one, "
              "restore at a terminal and pick it.")
        return
    print("\nThe next sweep redacts these restored values again, unless you keep them:")
    for n, (value, rule) in enumerate(listed, 1):
        print(f"  {n:>3}  {rule:<24} {value[:4].decode(errors='replace')}...")
    answer = input("Keep which? Their numbers, separated by spaces; Enter keeps none: ").split()
    picked = sorted({int(a) for a in answer if a.isdigit() and 1 <= int(a) <= len(listed)})
    if not picked:
        print("None kept.")
        return
    known = kept_digests()
    KEPT.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(KEPT, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as kept:
        if os.fstat(kept.fileno()).st_size == 0:
            kept.write("# Values scrubscript keeps, picked at a restore. Remove a line to have the value redacted again.\n")
        for n in picked:
            value, rule = listed[n - 1]
            if digest_of(value) not in known:
                kept.write(json.dumps({"rule": rule, "starts": value[:4].decode(errors="replace"),
                                       "sha256": digest_of(value)}) + "\n")
    print(f"Kept {len(picked)} value(s), in {KEPT}.")


def scrub_file(path, findings, apply, scanned_stamp, appended_to=False):
    """Redact one file, streaming it line by line; returns a one-line report.

    appended_to marks the prompt history, which live sessions add lines to at any
    moment. A line added since the scan is copied as it is, where another file would
    be refused for having changed. The redacted copy replaces the history under Claude
    Code's own lock on it, and only if no line was added while the copy was made.
    """
    rules = Counter(f["RuleID"] for f in unkept(findings))
    candidates = {f["Secret"].encode() for f in unkept(findings)}
    too_short = sum(1 for s in candidates if len(s) < MIN_SECRET_LEN)
    summary = ", ".join(f"{n} {rule}" for rule, n in rules.most_common())
    if apply and restoring(path):
        return f"SKIP {path}: a restore of it is in progress ({summary})"
    if apply and backup_target() is None:
        return f"SKIP {path}: backups are not set up, and no scrub runs without one ({summary})"
    if appended_to:
        scanned_stamp = stamp(path)
    elif stamp(path) != scanned_stamp:
        return f"SKIP {path}: changed since the scan ({summary})"

    seen, kept, lock, sealing = set(), None, None, None
    occurrences = Counter()
    rule_of = {f["Secret"].encode(): f["RuleID"] for f in findings}
    check_json = json_layout(path)
    out = temporary_beside(path) if apply else None
    try:
        with open(path, "rb") as src:
            try:
                for new, held, present in redacted(src, findings, check_json):
                    seen.update(present)
                    if out:
                        out.write(new)
                        digest = hashlib.sha256(new).hexdigest()
                        if new != held:
                            record = stretch(held, new, digest, occurrences[digest],
                                             [(rule_of.get(s, "?"), s) for s in present])
                            # Sealed as it is made, so the backup is never held whole.
                            try:
                                sealing = sealing or Sealing(path)
                                sealing.add(record)
                            except OSError as error:
                                out.close()
                                os.unlink(out.name)
                                return f"SKIP {path}: its original could not be kept ({error.strerror or error})"
                        occurrences[digest] += 1
            except Unclean:
                if out:
                    out.close()
                    os.unlink(out.name)
                return f"SKIP {path}: a secret could not be redacted cleanly ({summary})"
        if out:
            out.close()
            if seen and appended_to:
                lock = take_lock(path)
                if not lock:
                    os.unlink(out.name)
                    return f"SKIP {path}: Claude Code holds its lock ({summary})"
            if not seen or stamp(path) != scanned_stamp:
                os.unlink(out.name)
                if seen:
                    return f"SKIP {path}: changed while redacting ({summary})"
            else:
                st = path.stat()
                try:
                    sealing = sealing or Sealing(path)
                    kept = sealing.finish()
                except OSError as error:
                    os.unlink(out.name)
                    return f"SKIP {path}: its original could not be kept ({error.strerror or error})"
                os.chmod(out.name, st.st_mode & 0o7777)
                os.replace(out.name, path)
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    except BaseException:
        if out and os.path.exists(out.name):
            out.close()
            os.unlink(out.name)
        raise
    finally:
        # A scrub that skips the file, or fails, leaves no backup and no age running.
        if sealing:
            sealing.abandon()
        if lock:
            os.rmdir(lock)

    notes = []
    if apply and seen and kept:
        notes.append(f"original kept in {kept}")
    if too_short:
        notes.append(f"{too_short} too short to redact")
    left = len(candidates) - too_short - len(seen)
    if left > 0:
        notes.append(f"{left} found only after decoding, left in place")
    if TALLY and seen:
        with open(TALLY, "a") as f:
            f.writelines(json.dumps({"rule": rule_of.get(v, "?"), "sha256": digest_of(v), "file": str(path)}) + "\n"
                         for v in seen)
    verb = "redacted" if apply else "would redact"
    return f"{verb} {len(seen)} secret(s) in {path}: {summary}" + (f"; {'; '.join(notes)}" if notes else "")


# Raise it with any change that lets the scan find what it missed before, such as reading
# JSON strings decoded: a session recorded as scrubbed was only read the earlier way. A
# change that redacts what a scan already found and left needs none: --all rescans every
# session it left unfinished.
SCAN_VERSION = 2


def fingerprint():
    """What a recorded scrub was run with: a new rule, gitleaks build or SCAN_VERSION voids it."""
    digest = hashlib.sha256(f"{SCAN_VERSION}\n{gitleaks_config()}".encode())
    with open(need_gitleaks(), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def last_full_scrub():
    """(time, pinned session ids) of the last full --apply under these rules."""
    try:
        state = json.loads(STATE.read_text())
    except (OSError, ValueError):
        return None, set()
    if state.get("fingerprint") != fingerprint():
        return None, set()
    return state["since"], set(state["rescan"])


def newest_by_session():
    """Newest mtime among each session's files, from one walk of the tree."""
    newest = {}
    for root, _, files in os.walk(PROJECTS):
        # <project>/<id>.jsonl, or anything under <project>/<id>/.
        parts = Path(root).relative_to(PROJECTS).parts
        for name in files:
            if is_temporary(name):
                continue
            if len(parts) == 1:
                sid = name.removesuffix(".jsonl") if name.endswith(".jsonl") else None
            else:
                sid = parts[1] if len(parts) > 1 else None
            if sid and SESSION_ID.fullmatch(sid):
                try:
                    mtime = os.stat(os.path.join(root, name)).st_mtime
                except OSError:
                    continue
                newest[sid] = max(newest.get(sid, 0), mtime)
    return newest


def status():
    since, pinned = last_full_scrub()
    if since is None:
        print("scrubscript: no full scrub under the current rules; the next --all scans "
              "every session (hours): run scrubscript --all --apply.")
        return 3
    ran = json.loads(STATE.read_text())["ran"]
    newest = newest_by_session()
    pending = sum(1 for sid in session_ids() if sid in pinned or newest.get(sid, 0) >= since)
    # Every --all --apply moves the record, incremental runs included.
    print(f"scrubscript: last --all --apply {ran}; {pending} session(s) to scan since")
    return 0


def doctor():
    """Check what a scrub depends on, one line per check; 1 when one fails."""
    failed = False

    def report(level, text):
        nonlocal failed
        failed |= level == "FAIL"
        print(f"{level:<5} {text}")

    binary = gitleaks()
    if not binary:
        report("FAIL", not_redacting_message(NO_GITLEAKS))
    elif gitleaks_too_old():
        report("FAIL", not_redacting_message(OLD_GITLEAKS))
    else:
        # Planted at run time, so this file holds no credential-shaped literal.
        token = "gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36]
        with tempfile.TemporaryDirectory(prefix="scrubscript-doctor-") as workdir:
            planted = Path(workdir) / "planted" / "t.jsonl"
            planted.parent.mkdir()
            # Apart from the planted file: scan() has gitleaks ignore its work folder.
            (Path(workdir) / "work").mkdir()
            planted.write_text(json.dumps({"content": f"GITHUB_TOKEN={token}"}) + "\n")
            try:
                found = scan([planted.parent], Path(workdir) / "work")
            except SystemExit as e:
                report("FAIL", str(e.code).strip())
            else:
                if any(f.get("RuleID") == "github-pat" for f in found):
                    report("ok", f"gitleaks at {binary} finds a planted GitHub token")
                else:
                    report("FAIL", f"gitleaks at {binary} missed a planted GitHub token: "
                           "check the allowlists in your rules file")
        named = os.environ.get("SCRUBSCRIPT_RULES")
        rules = Path(named) if named else DEFAULT_RULES
        report("ok", f"your rules: {rules}" if rules.is_file()
               else f"no rules file at {rules}; the stock rules apply")

    # gitleaks has its own line above.
    reason = backup_problem()
    if reason:
        report("FAIL", not_redacting_message(reason))
    else:
        report("ok", f"each redaction is kept encrypted to {backup_target()}, in {backup_folder()}")
        if not post_quantum_recipients():
            report("FAIL", classic_key_message())

    if PROJECTS.is_dir():
        report("ok", f"{sum(1 for _ in session_ids())} session(s) under {PROJECTS}")
    else:
        report("WARN", f"no transcripts folder at {PROJECTS}: set SCRUBSCRIPT_PROJECTS "
               "or CLAUDE_CONFIG_DIR if Claude Code keeps them elsewhere")

    try:
        STATE.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=STATE.parent):
            pass
        report("ok", f"state and hook log in {STATE.parent}")
    except OSError as e:
        report("FAIL", f"cannot write the state folder {STATE.parent}: {e}")

    unmarked = unmarked_leftovers()
    if unmarked:
        report("WARN", f"{len(unmarked)} file(s) named like the temporary copy of the file beside them, as a scrub "
               f"killed under an older scrubscript left one: {unmarked[0]}"
               + (f" and {len(unmarked) - 1} more" if len(unmarked) > 1 else "")
               + ". Scrubs read them as session files; scrubscript never removes them, so check and delete them by hand")

    if systemd_user():
        report("ok", f"scrubs run as systemd user units, capped at {MEMORY_MAX}")
    else:
        report("ok", "scrubs run as detached processes, with no memory cap (no systemd user manager)")

    ends = []
    for log in (MOVED_HOOK_LOG, HOOK_LOG):
        try:
            ends += [line for line in log.read_text().splitlines() if " SessionEnd " in line]
        except OSError:
            pass
    if ends:
        report("ok", f"last SessionEnd hook: {ends[-1].split(' ', 1)[0]}")
    else:
        report("WARN", "no SessionEnd hook has run yet: end a session, and if this stays, "
               "install the plugin or register the hooks")
    return 1 if failed else 0

def systemd_user():
    """Whether a systemd user manager is here to run a command in a scope or on a timer."""
    if not shutil.which("systemd-run"):
        return False
    probe = subprocess.run(["systemd-run", "--user", "--scope", "--quiet", "--", "true"],
                           capture_output=True)
    return probe.returncode == 0


def detach(name, cmd, env, delay):
    """Run cmd after the delay in a process of its own session; why not, or None.

    The hook that asks for this is gone long before the delay ends, and its process
    group may be killed with it, so the wait happens in a grandchild that has left the
    group. A lock file under that name holds the grandchild's pid until the delay is
    over, so a second request for the same name starts nothing.
    """
    pending = STATE.parent / "pending"
    pending.mkdir(parents=True, exist_ok=True)
    lock = pending / name
    for _ in range(2):
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            break
        except FileExistsError:
            try:
                os.kill(int(lock.read_text()), 0)
                return "one is already pending"
            except (OSError, ValueError):
                lock.unlink(missing_ok=True)  # left by a process that is gone
    else:
        return "could not take the lock"
    ready_r, ready_w = os.pipe()
    child = os.fork()
    if child:
        os.close(fd)
        os.close(ready_w)
        os.read(ready_r, 1)  # until the grandchild has written its pid
        os.close(ready_r)
        os.waitpid(child, 0)
        return None
    try:
        os.setsid()
        if os.fork():
            os._exit(0)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        os.close(ready_r)
        os.close(ready_w)
        null = os.open(os.devnull, os.O_RDONLY)
        log = open_hook_log()
        os.dup2(null, 0)
        os.dup2(log, 1)
        os.dup2(log, 2)
        time.sleep(delay)
        lock.unlink(missing_ok=True)
        os.execve(cmd[0], cmd, env)
    finally:
        os._exit(1)


def start_apart(name, args, projects, delay):
    """Run this script with args outside the hook's process; (started, a note on how).

    A hook has about 1.5 s and may be killed with its process group, so the work runs
    as a memory-capped systemd user unit where there is a user manager and as a
    detached process elsewhere. One unit or process per name at a time.
    """
    cmd = [sys.executable, os.path.abspath(__file__), *args]
    # The work looks in the projects folder that holds the transcript, so a session
    # saved under another config folder is found too.
    # The registry is named too: a systemd unit does not get this hook's CLAUDE_CONFIG_DIR.
    env = dict(os.environ, SCRUBSCRIPT_PROJECTS=str(projects), SCRUBSCRIPT_REGISTRY=str(REGISTRY))
    if not systemd_user():
        why = detach(name, cmd, env, delay)
        return why is None, why or "detached process"
    # --setenv=HOME: a unit gets the user manager's HOME, which is not this one when a
    # second Claude Code install runs under a HOME of its own.
    # The XDG folders too: the backup key and the rules are found through them.
    settings = ["--setenv=HOME"] + [f"--setenv={key}" for key in ("XDG_CONFIG_HOME", "XDG_STATE_HOME")
                                    if os.environ.get(key)] + [
        f"--setenv={key}={value}" for key, value in sorted(env.items()) if key.startswith("SCRUBSCRIPT_")]
    # AccuracySec: a timer may fire up to a minute late by default, far past the delay.
    timer = [f"--on-active={delay}s", "--timer-property=AccuracySec=1s"] if delay else []
    # The unit would create a missing log under the user manager's umask, readable by all.
    try:
        os.close(open_hook_log())
    except OSError:
        pass
    run = subprocess.run(
        ["systemd-run", "--user", "--quiet", "--collect", *timer,
         f"--unit=scrubscript-{name}", "-p", f"MemoryMax={MEMORY_MAX}", "-p", "MemorySwapMax=0",
         "-p", "Nice=10", "-p", f"StandardOutput=append:{HOOK_LOG}",
         "-p", f"StandardError=append:{HOOK_LOG}", *settings, *cmd],
        capture_output=True)
    # The unit name is taken while a unit of that name exists, so a failure is
    # usually one already pending.
    return run.returncode == 0, "" if run.returncode == 0 else "systemd-run failed; one may already be pending"


def projects_of(transcript):
    """The projects folder a hook's transcript path names.

    The prompt history and the other files beside the projects folder are found from
    it, so it must not be resolved: a projects folder, or one project's folder, that
    is a link into another volume would lead away from the config folder.
    """
    return Path(os.path.abspath(transcript)).parent.parent


def schedule(sid, projects):
    """Start a scrub of one ended session after the delay; returns what was done."""
    reason = not_redacting()
    if reason:
        return f"not scheduled ({not_redacting_short(reason)})"
    started, note = start_apart(sid, ["--apply", "--ended", sid], projects, DELAY_SECONDS)
    if not started:
        return f"not scheduled ({note})"
    return f"scrub scheduled in {DELAY_SECONDS} s" + (f" ({note})" if note else "")


def hook_payload():
    """The hook's JSON payload from stdin, or an empty dict for anything else."""
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


def open_hook_log():
    """The hook log, opened to append and owner-only: it names sessions and the files scrubbed.

    A log of HOOK_LOG_MAX bytes or more is first moved to MOVED_HOOK_LOG, replacing the
    one there, so the two hold the newest lines in at most about twice that. The log is
    moved, never cut, because writers take no lock and a unit's output arrives through a
    descriptor systemd opened: a writer that opened it before the move goes on appending
    to the moved file until it exits. Of the writers that find it full at once, each
    moves it only if it is still the file they opened, so it is moved once.
    """
    fd = append_owner_only(HOOK_LOG)
    if os.fstat(fd).st_size >= HOOK_LOG_MAX:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if os.path.samestat(os.fstat(fd), os.stat(HOOK_LOG)):
                os.replace(HOOK_LOG, MOVED_HOOK_LOG)
        except OSError:
            pass  # moved by another writer, and not yet made again
        os.close(fd)
        fd = append_owner_only(HOOK_LOG)
    return fd


def append_owner_only(path):
    """Open path to append, made 0600, and tighten one made earlier where that is allowed."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass  # a writer must not fail on the mode: the detached scrub opens the log to start
    return fd


def log_hook(event, detail, sid, result):
    try:
        with os.fdopen(open_hook_log(), "a") as log:
            log.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {event} {detail} "
                      f"session={sid}: {result}\n")
    except OSError:
        pass


def session_end():
    """The SessionEnd hook: schedule a scrub of the session whose payload is on stdin.

    Claude Code gives the hook about 1.5 s, far short of a scrub, so the scrub runs
    later and apart. Nothing here may fail the hook: ending a session must always work.
    """
    sid, reason, result = "?", "?", "failed"
    try:
        HOOK_LOG.parent.mkdir(parents=True, exist_ok=True)
        payload = hook_payload()
        reason = str(payload.get("reason") or "?")
        transcript = payload.get("transcript_path")
        named = payload.get("session_id")
        if not isinstance(named, str) or not SESSION_ID.fullmatch(named):
            result = "no session id"
        elif not isinstance(transcript, str) or not os.path.isfile(transcript):
            # A headless run that saves no transcript still ends a session.
            sid, result = named, f"no transcript at {transcript or '?'}; nothing to scrub"
        else:
            sid, result = named, schedule(named, projects_of(transcript))
        if not_redacting() in WAITS:
            mark_waiting()
    except Exception as error:  # noqa: BLE001 - see the docstring
        result = f"failed: {error}"
    log_hook("SessionEnd", f"reason={reason}", sid, result)


def parent_of(pid):
    try:
        stat = (PROC / str(pid) / "stat").read_text()
        return int(stat[stat.rindex(")") + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        pass
    ps = subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True)
    return int(ps.stdout) if ps.stdout.strip().isdigit() else None


def claude_process(sid):
    """The pid of the Claude Code process running the session, or None.

    It is the hook's parent, or close above it when a shell runs the hook's command,
    and the registry is what tells it from a shell: Claude Code lists itself there
    under its pid, with the session it runs.
    """
    pid = os.getppid()
    for _ in range(3):
        try:
            if json.loads((REGISTRY / f"{pid}.json").read_text()).get("sessionId") == sid:
                return pid
        except (OSError, ValueError, AttributeError):
            pass
        pid = parent_of(pid)
        if not pid or pid <= 1:
            break
    return None


def sweep_is_due():
    """Whether this session start should start a sweep: at most one per SWEEP_SECONDS.

    Sessions often start together, each running this hook. The check and the mark
    happen under a lock on the mark's own file, so of any number of hooks running at
    once exactly one finds the sweep due.
    """
    fd = os.open(STATE.parent / "sweep-started", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False  # a hook running at this moment is deciding it
        mark = os.fstat(fd)
        if mark.st_size and time.time() - mark.st_mtime < SWEEP_SECONDS:
            return False
        os.pwrite(fd, b"1", 0)
        return True
    finally:
        os.close(fd)


def session_start():
    """The SessionStart hook: note the session as started, and start a sweep when one is due.

    The sweep is what reaches a session that ended with no SessionEnd hook run, by a
    crash or a kill. Nothing here may fail the hook. Its output is a systemMessage or
    nothing: Claude Code shows that to the user and keeps it out of the model's context,
    where any other output of a SessionStart hook would go. It says so while no scrub
    may rewrite a file, and why.
    """
    sid, source, result, notice = "?", "?", None, None
    try:
        HOOK_LOG.parent.mkdir(parents=True, exist_ok=True)
        payload = hook_payload()
        source = str(payload.get("source") or "?")
        named = payload.get("session_id")
        if isinstance(named, str) and SESSION_ID.fullmatch(named):
            sid = named
            STARTED.mkdir(parents=True, exist_ok=True)
            (STARTED / sid).write_text(str(claude_process(sid) or ""))
        transcript = payload.get("transcript_path")
        projects = projects_of(transcript) if isinstance(transcript, str) else PROJECTS
        reason = not_redacting()
        if reason:
            if reason in WAITS:
                mark_waiting()
            notice = not_redacting_message(reason)
            result = f"not redacting ({not_redacting_short(reason)})"
        else:
            if not post_quantum_recipients():
                notice = classic_key_message()
                result = "classic backup key"
            if projects.is_dir() and sweep_is_due():
                started, note = start_apart("sweep", ["--sweep"], projects, 0)
                result = ", ".join(filter(None, [result, "sweep started" + (f" ({note})" if note else "")
                                                 if started else f"no sweep ({note})"]))
    except Exception as error:  # noqa: BLE001 - see the docstring
        result = f"failed: {error}"
    if result:
        log_hook("SessionStart", f"source={source}", sid, result)
    if notice:
        print(json.dumps({"systemMessage": notice}))


def scope_prefix():
    """The command prefix that runs one session's scrub in a memory-capped, low-priority scope."""
    if not systemd_user():
        return []
    # A low CPU weight of its own: a child scope sits outside the caller's, so a
    # weight set on the caller would not reach it.
    return ["systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={MEMORY_MAX}",
            "-p", "MemorySwapMax=0", "-p", "CPUWeight=25", "--nice=10", "--"]


def scrub_each(sessions, apply, scope, show_skips=True, ended=False, tally=None):
    """Scrub each session, or path, in a run of its own; (ids left unfinished, ids skipped as in use, the exit
    status of each run that failed, by id).

    ended says the sessions are known to be over, so their runs drop the quiet period.
    tally, a folder, gets each run's list of secrets, in a file named for its place in sessions.
    """
    me = os.path.abspath(__file__)
    unfinished, skipped, failed = set(), set(), {}
    for i, sid in enumerate(sessions):
        cmd = scope + [sys.executable, me, *(["--apply"] if apply else []),
                       *(["--ended"] if ended else []), sid]
        env = {**os.environ, "SCRUBSCRIPT_TALLY": str(Path(tally) / f"{i}.jsonl")} if tally else None
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        lines = proc.stdout.splitlines()
        if proc.returncode != 0:
            failed[sid] = proc.returncode
            lines.append(f"FAILED {sid}: exit {proc.returncode}")
        for line in lines:
            if line.startswith("SKIP"):
                skipped.add(sid)
                if not show_skips:
                    continue
            if not line.startswith(("no secrets found", "dry run:")):
                print(line, flush=True)
            if any(mark in line for mark in UNFINISHED):
                unfinished.add(sid)
    return unfinished, skipped, failed


def ended_by_signal(failed, capped):
    """A line for each run a signal ended, which its exit status alone does not say.

    Under systemd, a run that passes the memory cap of its scope is killed with SIGKILL,
    and so is one killed by hand or by the kernel's own out-of-memory killer: the line
    names the cap as the likely cause, not the certain one.
    """
    lines = []
    for sid, code in sorted(failed.items()):
        if code >= 0:
            continue
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = "a signal"
        line = f"the run of {sid} was ended by {name} (signal {-code})"
        if -code == signal.SIGKILL and capped:
            line += (f", which under systemd is most likely the memory cap on each run, SCRUBSCRIPT_MEMORY_MAX "
                     f"({MEMORY_MAX} here): unless something else killed it, raise that and run --all again")
        lines.append(line)
    return lines


def closing_count(tally, n_sessions, apply, unscanned, unread):
    """One line: the distinct secrets the runs in the tally folder found, the sessions
    holding one, and a count per rule. The first n_sessions runs are sessions; the rest
    are the prompt history, the paste cache and the files no transcript owns. unread of
    those sessions were skipped or failed: the line names them, so that it never reads
    as an all-clear for a session nothing looked at."""
    rule_of, sessions, other_files = {}, 0, set()
    for path in Path(tally).glob("*.jsonl"):
        records = []
        for line in path.read_text().splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                # Cut off by a kill while its run wrote it. That run exited non-zero, so
                # scrub_each already counts it as unfinished.
                continue
        if not records:
            continue
        if int(path.stem) < n_sessions:
            sessions += 1
        else:
            # One run reads the whole paste cache, so its files are told apart by name.
            other_files.update(r["file"] for r in records)
        for r in records:
            rule_of.setdefault(r["sha256"], r["rule"])
    where = f"{sessions} session{'' if sessions == 1 else 's'}"
    others = len(other_files)
    if others:
        where += f" and {others} other file{'' if others == 1 else 's'} (prompt history, pastes, debug logs)"
    if not rule_of:
        read = n_sessions - unread
        line = f"no secrets found in {read} session{'' if read == 1 else 's'}"
    else:
        rules = Counter(rule_of.values())
        line = (f"{'redacted' if apply else 'found'} {len(rule_of)} secret{'' if len(rule_of) == 1 else 's'} "
                f"in {where}: " + ", ".join(f"{n} {rule}" for rule, n in sorted(rules.items(), key=lambda kv: (-kv[1], kv[0]))))
    if unread:
        line += f"; {unread} session{'' if unread == 1 else 's'} skipped or failed"
    if unscanned:
        line += f"; the {unscanned} unchanged since the last full scrub were not read, --full reads them"
    return line


def run_all(apply, full):
    """Every session changed since the last full scrub, or every session without one."""
    started = time.time()
    since, pinned = (None, set()) if full else last_full_scrub()
    sessions = session_ids()
    newest = newest_by_session() if since is not None else {}
    scope = scope_prefix()
    if not scope:
        print("scrubscript: no systemd user manager here, so sessions run without a memory cap",
              file=sys.stderr)
    changed = [sid for sid in sessions
               if since is None or sid in pinned or newest.get(sid, 0) >= since]
    # A session's scrub reads its own prompts in the history. The rest is reached only
    # here: a prompt whose transcript is gone, a paste no prompt names.
    rest = [str(p) for p in (HISTORY, PASTES) if p.exists()]
    # By its files' times, not a folder's own: a rewrite keeps a file's time and moves its folder's.
    rest += [str(p) for p in strays()
             if since is None or str(p) in pinned
             or max((f.stat().st_mtime for f in files_under([p])), default=0) >= since]
    with tempfile.TemporaryDirectory(prefix="scrubscript-tally-") as tally:
        unfinished, skipped, failed = scrub_each(changed + rest, apply, scope, tally=tally)
        print(f"{len(sessions)} sessions: {len(sessions) - len(changed)} unchanged since the last full scrub, "
              f"{len(unfinished)} left unfinished")
        print(closing_count(tally, len(changed), apply, len(sessions) - len(changed),
                            len((skipped | set(failed)) & set(changed))))
        for line in ended_by_signal(failed, bool(scope)):
            print(line)
    if apply:
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps({
            "since": started - QUIET_SECONDS,
            "ran": time.strftime("%Y-%m-%d %H:%M", time.localtime(started)),
            "fingerprint": fingerprint(),
            "rescan": sorted(unfinished),
        }, indent=2) + "\n")
    return 1 if failed else 0


def sweep():
    """Scrub the sessions written since the last sweep that are no longer in use.

    A session whose Claude Code process is gone is over, and is scrubbed at once: that
    is the killed session, reached by the first sweep after it died. Without a process
    on record, a session too recent to tell from a live one is kept for the next sweep,
    as is one a process still names. One whose scrub failed is not: the next sweep would fail the
    same way, and --all still reaches it. The first sweep looks back a day. The record
    is the sweep's own, one per projects folder and apart from the full scrub's, so a
    new gitleaks build does not stop the sweeps. One sweep runs at a time; a second
    one leaves at once.

    While no scrub may rewrite a file, a sweep scrubs nothing and keeps its record as it
    was, so the first sweep after --setup reaches every session that ended meanwhile.
    A hook that found backups not set up left a mark of when, and the sweep looks back to a
    day before it, however long ago that was.
    """
    STATE.parent.mkdir(parents=True, exist_ok=True)
    lock = os.open(STATE.parent / "sweep.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0
        return sweep_held()
    finally:
        os.close(lock)  # and with it the lock, which a caller that goes on would keep


def sweep_held():
    """sweep(), once it holds the lock."""
    prune_backups()
    remove_leftovers()
    reason = not_redacting()
    if reason:
        print(not_redacting_message(reason), file=sys.stderr)
        return NOT_REDACTING
    started = time.time()
    folder = hashlib.sha256(str(PROJECTS.resolve()).encode()).hexdigest()[:12]
    record = STATE.parent / f"sweep-{folder}.json"
    try:
        state = json.loads(record.read_text())
        since, kept = float(state["since"]), set(state["rescan"])
    except (OSError, ValueError, KeyError, TypeError):
        since, kept = started - FIRST_SWEEP_SECONDS, set()
    try:
        waited = WAITING.stat().st_mtime
        since = min(since, waited - FIRST_SWEEP_SECONDS)
    except OSError:
        waited = None
    newest = newest_by_session()
    over, due, recent = [], [], set()
    for sid in session_ids():
        if sid not in kept and newest.get(sid, 0) < since:
            continue
        pid = process_of(sid)
        if pid and gone(pid):
            over.append(sid)
        elif started - max(newest.get(sid, 0), started_at(sid)) < QUIET_SECONDS:
            recent.add(sid)
        else:
            due.append(sid)
    scope = scope_prefix()
    _, skipped, failed = scrub_each(over, True, scope, show_skips=False, ended=True)
    _, skipped_due, failed_due = scrub_each(due, True, scope, show_skips=False)
    # A restore keeps a file's modification time, so a restored file is found by its
    # name in the queue. One still in use waits for the next sweep.
    queued = {}
    for entry in RESTORED.glob("*"):
        try:
            queued[entry.read_text().strip()] = entry
        except OSError:
            continue
    # A file of a session started a moment ago also waits: the start may be the resume
    # that rewinds from the copies just restored.
    present = sorted(path for path in queued if os.path.isfile(path)
                     and all(started - started_at(sid) >= QUIET_SECONDS for sid in sessions_of(path)))
    unfinished_restored, skipped_restored, failed_restored = scrub_each(present, True, scope, show_skips=False)
    # One whose scrub failed stays queued too: nothing else would reach it again.
    for path, entry in queued.items():
        if path in present and path not in skipped_restored and path not in unfinished_restored:
            entry.unlink(missing_ok=True)
        elif not os.path.isfile(path):
            entry.unlink(missing_ok=True)
    failed |= failed_restored
    again = recent | skipped | skipped_due
    failed |= failed_due
    partial = record.with_suffix(".tmp")
    partial.write_text(json.dumps({"since": started, "rescan": sorted(again)}, indent=2) + "\n")
    os.replace(partial, record)
    if waited is not None:
        WAITING.unlink(missing_ok=True)
    for mark in STARTED.glob("*"):
        try:
            if started - mark.stat().st_mtime > QUIET_SECONDS:
                mark.unlink()
        except OSError:
            pass
    if over or due or present:
        restored = f" and {len(present)} restored file(s)" if present else ""
        print(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} sweep: {len(over) + len(due)} session(s){restored} scanned, "
              f"{len(failed)} failed, {len(again)} to look at again", flush=True)
    return 0


def main(argv=None):
    # No abbreviations: a flag this program does not have must not be read as one it has.
    parser = argparse.ArgumentParser(prog="scrubscript", description=__doc__.split("\n\n")[0], allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"scrubscript {__version__}")
    parser.add_argument("targets", nargs="*", metavar="session-id|path")
    parser.add_argument("--all", action="store_true", help="every session, each in a memory-capped scope")
    parser.add_argument("--apply", action="store_true", help="rewrite the files; default is a dry run")
    parser.add_argument("--full", action="store_true", help="with --all, ignore the last full scrub")
    parser.add_argument("--status", action="store_true", help="when the last full scrub ran, what changed since")
    parser.add_argument("--doctor", action="store_true", help="check gitleaks, the folders and the hooks")
    parser.add_argument("--ended", action="store_true", help="the sessions just ended: no quiet period")
    parser.add_argument("--rules", metavar="FILE", help="extra gitleaks rules; default ~/.config/scrubscript/rules.toml")
    parser.add_argument("--restore", action="store_true",
                        help="put back what the encrypted backups of these files hold; asks for the recovery code")
    parser.add_argument("--identity", metavar="FILE",
                        help="with --restore or --rekey, an age identity file that opens the backups, "
                             "in place of the code")
    parser.add_argument("--rekey", action="store_true",
                        help="move every backup the old recovery code opens onto the key --setup made since")
    parser.add_argument("--setup", action="store_true",
                        help="turn backups on: make a key, keep its public half, show the recovery code once")
    parser.add_argument("--filter", action="store_true",
                        help="print standard input with its secrets redacted, for text not yet in a transcript")
    parser.add_argument("--live", metavar="TRANSCRIPT",
                        help="with --filter, as live redaction runs it: back up what is replaced, filed with "
                        "this transcript, and replace nothing without a backup")
    parser.add_argument("--json", action="store_true",
                        help="with --live, the text is JSON that the transcript stores as JSON")
    parser.add_argument("--marker-sent", metavar="TOOL",
                        help="log to hooks.log that a call to TOOL carried the marker ids given, which the session "
                        "named with --live issued")
    parser.add_argument("--session-end", action="store_true",
                        help="as a Claude Code SessionEnd hook: schedule a scrub of the session on stdin")
    parser.add_argument("--session-start", action="store_true",
                        help="as a Claude Code SessionStart hook: start a sweep when one is due")
    parser.add_argument("--sweep", action="store_true",
                        help="scrub the sessions written since the last sweep that are no longer in use")
    args = parser.parse_args(argv)
    if args.session_end:
        session_end()
        return
    if args.session_start:
        session_start()
        return
    if args.rules:
        # In the environment, so the per-session runs of --all read the same file.
        os.environ["SCRUBSCRIPT_RULES"] = os.path.abspath(args.rules)
    if args.status:
        sys.exit(status())
    if args.doctor:
        sys.exit(doctor())
    if args.setup:
        sys.exit(setup())
    if args.sweep:
        sys.exit(sweep())
    if args.filter:
        filter_text(args.live, args.json)
        return
    if args.marker_sent:
        marker_sent(args.marker_sent, args.live, args.targets)
        return
    if args.rekey:
        sys.exit(rekey(args.identity))
    if args.restore:
        if not args.targets:
            parser.error("--restore takes the files to restore")
        sys.exit(restore([Path(arg) for arg in args.targets], args.identity))
    if bool(args.targets) == args.all:
        parser.error("give session ids or paths, or --all")
    reason = args.apply and not_redacting()
    if reason:
        print(not_redacting_message(reason), file=sys.stderr)
        sys.exit(NOT_REDACTING)

    if args.all:
        sys.exit(run_all(args.apply, args.full))

    # A dry run rewrites nothing, so a session still in use is read like any other.
    quiet = 0 if args.ended or not args.apply else QUIET_SECONDS
    live = live_sessions() if args.apply else set()
    targets, sessions = [], []
    for arg in args.targets:
        t, is_session = resolve(arg)
        named = live & ({arg} if is_session else sessions_of(arg))
        if named:
            print(f"SKIP session {' '.join(sorted(named))}: a process still names it")
            continue
        if is_session:
            newest = max(max((p.stat().st_mtime for p in files_under(t)), default=0), started_at(arg))
            if time.time() - newest < quiet:
                print(f"SKIP session {arg}: written or started in the last {quiet // 60} min; "
                      "add --ended if the session is over")
                continue
            sessions.append(arg)
        targets += t
    if not targets:
        return
    if any(p.resolve() == HISTORY.resolve() for p in targets):
        sessions = []  # the whole history is read, so no view of it is needed

    # Redacting one secret can expose another gitleaks did not report beside it, so
    # --apply rescans what it rewrote until a pass changes nothing.
    for attempt in range(MAX_PASSES if args.apply else 1):
        with tempfile.TemporaryDirectory(prefix="scrubscript-") as workdir:
            # Apart from the scan's own files: scan() has gitleaks ignore its work folder.
            (Path(workdir) / "scan").mkdir()
            view, pastes = history_view(sessions, Path(workdir) / "history")
            stamps = {p.resolve(): stamp(p) for p in files_under(targets + pastes)}
            findings = scan(targets + pastes + ([view] if view else []), Path(workdir) / "scan")
            by_file = defaultdict(list)
            for f in findings:
                found = Path(f["File"])
                by_file[HISTORY if view and found.resolve() == view.resolve() else found].append(f)
            # A file whose only findings are kept values has nothing to redact. A gitleaks
            # that ignores the allowlist of scrubscript's own copies still reports them.
            by_file = {path: found for path, found in by_file.items() if unkept(found) and not is_temporary(path)}
        rewritten = []
        for path in sorted(by_file):
            is_history = path.resolve() == HISTORY.resolve()
            report = scrub_file(path, by_file[path], args.apply, stamps.get(path.resolve()), appended_to=is_history)
            print(report if attempt == 0 else f"pass {attempt + 1}: {report}")
            if report.startswith("redacted") and not report.startswith("redacted 0 "):
                rewritten.append(path)
        if not by_file and attempt == 0:
            print("no secrets found")
        if not rewritten:
            break
        # After a view, the next pass reads the sessions' prompts through a new one.
        targets = [p for p in rewritten if not view or p != HISTORY]
    if by_file and not args.apply:
        print("dry run: rerun with --apply to rewrite these files")


if __name__ == "__main__":
    main()
