"""A scrub of one session: a dry run changes nothing, --apply redacts each credential
across the transcript and tool-results while JSONL stays valid and mtime is kept, the
text around a credential and near-misses stay, and no credential is printed. A session
some process names (an open file, its command line, the session registry) or one
written in the quiet period is skipped, and --ended shortens that period.
"""

import json
import os
import re
import subprocess

import pytest

from scrubscript_support import aged, session  # noqa: F401  (a fixture)


def test_a_dry_run_changes_nothing_and_reports_both_files(sandbox, session):
    result = sandbox.run(session.sid)
    assert session.unchanged(), f"dry run changes nothing: {result}"
    assert "would redact 3 secret" in result.output and re.search(r"would redact 1 secret.*out\.txt", result.output), \
        f"dry run reports both files: {result}"
    assert not session.leaks(result.output), f"no key value printed: {result}"


def test_apply_redacts_every_key_and_keeps_the_rest(sandbox, session):
    before = os.stat(session.transcript).st_mtime_ns
    result = sandbox.run("--apply", session.sid)
    transcript, tool_result = session.transcript.read_text(), session.tool_result.read_text()
    assert not session.leaks(transcript) and not session.leaks(tool_result), f"every key redacted: {result}"
    assert "GITHUB_TOKEN=[redacted]" in transcript and '"token [redacted]"' in tool_result, \
        "text beside a credential kept"
    assert "KeyError: 'abcdefghijkl' Error:SomethingWentWrong Time:1234567890123" in transcript \
        and "interleaved-thinking-2025-05-14" in transcript, "near-misses left alone"
    for line in transcript.splitlines():
        json.loads(line)  # JSONL still parses
    assert os.stat(session.transcript).st_mtime_ns == before, "mtime kept"
    assert not session.leaks(result.output), f"no key value printed: {result}"


def skipped_while(sandbox, session, what):
    """Each signal alone marks the session in use; it must come out untouched."""
    result = sandbox.run("--apply", session.sid)
    assert "a process still names it" in result.output and session.unchanged(), \
        f"in use by {what}: skipped: {result}"


# Processes are read from /proc where there is one and from ps and lsof elsewhere; a
# /proc that does not exist puts the second way under test on Linux too.
@pytest.mark.parametrize("procfs", ["/proc", "no-proc"])
def test_a_session_in_use_by_an_open_file_or_a_command_line_is_skipped(sandbox, session, holder, monkeypatch, procfs):
    via = "/proc" if procfs == "/proc" else "ps and lsof"
    monkeypatch.setenv("SCRUBSCRIPT_PROC", procfs if procfs == "/proc" else str(sandbox.root / procfs))
    with open(session.tool_result) as held:
        # sleep holds the file open, as its standard input.
        sleeper = subprocess.Popen(["sleep", "300"], stdin=held)
    try:
        skipped_while(sandbox, session, f"an open file, read from {via}")
    finally:
        sleeper.kill()
        sleeper.wait()
    proc = holder(session.sid)
    skipped_while(sandbox, session, f"a command line, read from {via}")
    proc.kill()


def test_a_session_in_the_registry_is_skipped_and_a_dry_run_still_reads_it(sandbox, session, claude_process):
    (sandbox.registry / f"{claude_process}.json").write_text(
        json.dumps({"pid": claude_process, "sessionId": session.sid}) + "\n")
    skipped_while(sandbox, session, "the session registry")
    result = sandbox.run(session.sid)
    assert "would redact 3 secret" in result.output, f"a dry run reads a session in use: {result}"


def test_ended_scrubs_a_session_the_full_quiet_period_would_skip(sandbox, session):
    aged(30, session.transcript)
    first = sandbox.run("--apply", session.sid)
    second = sandbox.run("--apply", "--ended", session.sid)
    assert "SKIP session" in first.output and not session.leaks(session.transcript), \
        f"--ended scrubs a session the full quiet period would skip: {first} {second}"


def test_a_recently_written_session_is_skipped_and_a_dry_run_still_reads_it(sandbox, session):
    session.tool_result.touch()
    result = sandbox.run("--apply", session.sid)
    assert f"SKIP session {session.sid}: written or started in the last 60 min; add --ended" in result.output \
        and session.leaks(session.transcript), \
        f"recently written session skipped, with the way past the quiet period: {result}"
    result = sandbox.run(session.sid)
    assert "would redact 3 secret" in result.output, f"a dry run reads a recently written session: {result}"
