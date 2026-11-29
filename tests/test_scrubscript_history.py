"""Claude Code keeps what was typed and pasted a second time, beside the projects folder:
a line per prompt in history.jsonl and a file per large paste in paste-cache. A
session's scrub redacts its own lines there and the pastes they name. Live sessions
append to the history, so its redacted copy is put in place only under Claude Code's
own lock on it, and a prompt appended during the scan, or while the copy was being
made, is kept. --all reaches what no session's scrub does, on a later run too: a prompt
whose transcript is gone and a paste no prompt names.
"""

import re
import shutil

import pytest

from scrubscript_support import aged, every_line_parses, history, run_split, script, session  # noqa: F401


@pytest.fixture(autouse=True)
def no_quiet_period(monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")


def test_a_dry_run_reports_the_sessions_prompts_and_paste_and_changes_neither(sandbox, session, history):
    result = sandbox.run(session.sid)
    assert history.path.read_bytes() == history.orig and session.key3 in history.named_paste.read_text() \
        and re.search(r"would redact 2 secret.*history\.jsonl", result.output) \
        and re.search(r"would redact 1 secret.*0123456789abcdef", result.output), \
        f"dry run reports the session's prompts and paste, and changes neither: {result}"
    assert not session.leaks(result.output), "no key value printed for the history"


def test_a_sessions_prompts_and_the_paste_they_name_are_redacted(sandbox, session, history):
    result = sandbox.run("--apply", session.sid)
    assert not session.leaks(history.path) and not session.leaks(history.named_paste) \
        and "GITHUB_TOKEN=[redacted]" in history.path.read_text(), \
        f"a session's prompts and the paste they name are redacted: {result}"
    assert every_line_parses(history.path) and len(history.path.read_text().splitlines()) == 4 \
        and not history.lock.exists(), "the history keeps its lines, each still JSON, and its lock is released"
    assert not session.leaks(result.output), "no key value printed for the history"


def test_a_locked_history_is_left_alone_and_an_abandoned_lock_taken_over(sandbox, session, history):
    history.lock.mkdir()
    # Dated ahead, so it stays a held lock however long the run takes: a lock is taken over by age.
    aged(-5, history.lock)
    held = sandbox.run("--apply", session.sid)
    assert re.search(r"SKIP .*history\.jsonl", held.output) and history.path.read_bytes() == history.orig \
        and history.lock.is_dir(), f"a history locked by Claude Code is left alone, with its lock: {held}"
    aged(1, history.lock)
    stale = sandbox.run("--apply", session.sid)
    assert not session.leaks(history.path) and not history.lock.exists(), f"an abandoned lock is taken over: {stale}"


def test_a_prompt_appended_during_the_scan_is_kept(sandbox, session, history, tmp_path, monkeypatch):
    """A gitleaks that appends a prompt to the history each time it is run, the way a live
    session would during the scan."""
    calls = tmp_path / "typing.calls"
    line = ('{"display":"typed meanwhile","pastedContents":{},"timestamp":9,'
            f'"project":"/home/someone","sessionId":"{history.gone}"}}')
    typing = script(tmp_path / "typing-gitleaks",
                    f"#!/bin/sh\necho run >> '{calls}'\necho '{line}' >> '{history.path}'\n"
                    f'exec "{shutil.which("gitleaks")}" "$@"\n')
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(typing))
    result = sandbox.run("--apply", session.sid)
    text = history.path.read_text()
    assert not session.leaks(text) and every_line_parses(history.path) \
        and text.count("typed meanwhile") == len(calls.read_text().splitlines()), \
        f"a prompt appended during the scan is kept, and the history still redacted: {result}"


def test_a_history_appended_to_while_its_copy_was_made_is_left_alone(sandbox, session, history):
    """A prompt that lands while the redacted copy is being made, here just before the lock
    is taken, is not in the copy: the history is left as it is, for a later scrub."""
    def type_late(module):
        take_lock = module.take_lock

        def typed_late(path):
            history.append("typed late")
            return take_lock(path)
        module.take_lock = typed_late

    result = run_split("--apply", session.sid, patch=type_late)
    text = history.path.read_text()
    assert re.search(r"SKIP .*history\.jsonl: changed while redacting", result.out) and "typed late" in text \
        and session.key1 in text and not history.lock.exists(), \
        f"a history appended to while its copy was made is left alone, with the new prompt: {result}"


def test_all_redacts_a_prompt_with_no_transcript_and_a_paste_no_prompt_names(sandbox, session, history):
    sandbox.run("--apply", session.sid)
    assert history.key4 in history.path.read_text() and session.leaks(history.stray_paste), \
        "a session's scrub reads another session's prompt or a paste it does not name"
    result = sandbox.run("--all", "--apply")
    assert history.key4 not in history.path.read_text() and not session.leaks(history.stray_paste) \
        and every_line_parses(history.path), \
        f"--all redacts a prompt with no transcript and a paste no prompt names: {result}"
    assert not session.leaks(result.output) and history.key4 not in result.output, \
        "no key value printed for the history"
    with open(history.path, "a") as f:
        f.write('{"display":"GITHUB_TOKEN=%s","pastedContents":{},"timestamp":5,"project":"/home/someone",'
                '"sessionId":"%s"}\n' % (history.key4, history.gone))
    again = sandbox.run("--all", "--apply")
    assert "1 unchanged since the last full scrub" in again.output and history.key4 not in history.path.read_text(), \
        f"a later --all reads the history again: {again}"
