"""Three more folders beside the projects folder are kept under a session's id: its debug
log, telemetry it could not send, and copies of the files it edited. A session's scrub
redacts its own. --all reaches those whose session has no transcript, and reads one
again only once it is written. debug/latest links to the newest log, which is scrubbed
under its own name: the link is not followed.
"""

import re

import pytest

from conftest import fresh_token, session_id
from scrubscript_support import aged, every_line_parses, session  # noqa: F401  (a fixture)


class Beside:
    def __init__(self, sandbox, session):
        claude = sandbox.claude
        self.gone = session_id("99999999")
        self.key4 = fresh_token()
        sid, gone, events = session.sid, self.gone, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        for folder in ("debug", "telemetry", f"file-history/{sid}", f"file-history/{gone}"):
            (claude / folder).mkdir(parents=True)
        self.copy = claude / "file-history" / sid / "0123456789abcdef@v1"
        self.stray_copy = claude / "file-history" / gone / "fedcba9876543210@v2"
        self.debug_log = claude / "debug" / f"{sid}.txt"
        self.unsent = claude / "telemetry" / f"1p_failed_events.{sid}.{events}.json"
        self.stray_log = claude / "debug" / f"{gone}.txt"
        self.stray_unsent = claude / "telemetry" / f"1p_failed_events.{gone}.{events}.json"
        self.newest = sandbox.root / "newest-log.txt"
        self.copy.write_text(f"API_URL=https://x\nGITHUB_TOKEN={session.key3}\n")
        self.stray_copy.write_text(f"export AWS_ACCESS_KEY_ID={session.aws}\n")
        self.debug_log.write_text(f"2026-01-02T03:04:05Z [DEBUG] request sent\n[DEBUG] token {session.key3}\n")
        self.unsent.write_text('{"event_type":"e","event_data":{"note":"GITHUB_TOKEN=%s"}}\n'
                               '{"event_type":"e","event_data":{}}\n' % session.key1)
        self.stray_log.write_text(f"[DEBUG] token {self.key4}\n")
        self.stray_unsent.write_text('{"event_type":"e","event_data":{"note":"export AWS_ACCESS_KEY_ID=%s"}}\n'
                                     % session.aws)
        self.newest.write_text(f"[DEBUG] token {session.key2}\n")
        self.latest = claude / "debug" / "latest"
        self.latest.symlink_to(self.newest)
        aged(120, self.debug_log, self.unsent, self.stray_log, self.stray_unsent, self.copy, self.stray_copy)


@pytest.fixture
def beside(sandbox, session, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    return Beside(sandbox, session)


def test_a_sessions_own_files_beside_the_projects_folder_are_redacted(sandbox, session, beside):
    result = sandbox.run("--apply", session.sid)
    assert not session.leaks(beside.copy) and "API_URL=https://x" in beside.copy.read_text(), \
        f"a session's copies of the files it edited are redacted: {result}"
    assert not session.leaks(beside.debug_log) and not session.leaks(beside.unsent) \
        and every_line_parses(beside.unsent) and "[DEBUG] request sent" in beside.debug_log.read_text(), \
        f"a session's debug log and unsent telemetry are redacted: {result}"
    assert not session.leaks(result.output), "no key value printed for the debug log and telemetry"


def test_all_redacts_what_a_session_with_no_transcript_left(sandbox, session, beside):
    sandbox.run("--apply", session.sid)
    assert beside.key4 in beside.stray_log.read_text() and session.leaks(beside.stray_unsent) \
        and session.leaks(beside.stray_copy), "a session's scrub reads another session's debug log, telemetry or copies"
    result = sandbox.run("--all", "--apply")
    assert not session.leaks(beside.stray_copy), f"--all redacts the copies a session with no transcript left: {result}"
    assert beside.key4 not in beside.stray_log.read_text() and not session.leaks(beside.stray_unsent) \
        and every_line_parses(beside.stray_unsent), \
        f"--all redacts a debug log and telemetry whose session has no transcript: {result}"
    assert beside.latest.is_symlink() and session.key2 in beside.newest.read_text(), \
        "the link to the newest debug log is not followed"
    assert not session.leaks(result.output) and beside.key4 not in result.output, \
        "no key value printed for the debug log and telemetry"

    # Holding a token, but dated before the recorded scrub: not written since.
    with open(beside.stray_log, "a") as f:
        f.write(f"[DEBUG] token {beside.key4}\n")
    with open(beside.stray_copy, "a") as f:
        f.write(f"export AWS_ACCESS_KEY_ID={session.aws}\n")
    aged(120, beside.stray_log, beside.stray_copy)
    before = sandbox.run("--all")
    aged(0, beside.stray_log, beside.stray_copy)
    after = sandbox.run("--all")
    assert beside.gone not in before.output \
        and re.search(rf"would redact 1 secret.*{beside.gone}\.txt", after.output) \
        and re.search(r"would redact 1 secret.*fedcba9876543210@v2", after.output), \
        f"a stray file or folder is read again only once it is written again: {before} {after}"
