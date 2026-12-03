"""How a restore of live redaction's backups fails and what it leaves behind.

A restore that stops partway keeps every file it already put back in the queue the next
sweep redacts from, and keeps the backup for another try. A value that needs JSON
escaping comes back in the encoding of what holds it: a transcript line still parses and
reads as the original text, and a later scrub can redact it. A sweep keeps a live backup
filed before its transcript exists, until the transcript has had time to appear.
"""

import base64
import builtins
import errno
import hashlib
import json
import os
import re
import stat
import subprocess
import time

import pytest

from conftest import fresh_token, session_id
from live_support import live, store


@pytest.fixture
def box(sandbox):
    """Backups on, and a project folder; sessions are made with box.session(n)."""
    sandbox.backups_on()
    sandbox.project = sandbox.projects / "-x"
    sandbox.project.mkdir()
    sandbox.backups = sandbox.state.parent / "backups"

    def session(n):
        sid = session_id(f"{n:08d}")
        return sid, sandbox.project / f"{sid}.jsonl"

    sandbox.session = session
    return sandbox


def restore(box, transcript, key=None):
    return box.run("--restore", "--identity", str(key or box.key), str(transcript))


def parses(transcript):
    return all(json.loads(line) for line in transcript.read_text().splitlines())


def name_of(transcript):
    return hashlib.sha256(str(transcript).encode()).hexdigest()[:16]


def live_backups(box, transcript):
    return list(box.backups.glob(f"{name_of(transcript)}.live.*.age"))


def test_a_restore_that_fails_on_its_second_file_reports_it_with_the_first_put_back(box, monkeypatch):
    sid, transcript = box.session(33)
    long = transcript.with_suffix("") / "tool-results" / "long.txt"
    long.parent.mkdir(parents=True)
    token = fresh_token()
    piece = live(transcript, f"export GITHUB_TOKEN={token} and the rest of the line\n")
    store(transcript, piece)
    long.write_text(piece)

    real = os.chmod

    def chmod(path, mode, **kwargs):
        if os.path.basename(str(path)).startswith(".long.txt."):
            raise OSError(errno.EIO, "injected failure")
        return real(path, mode, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "chmod", chmod)
        result = restore(box, transcript)
    assert result.code == 1 and token in transcript.read_text() and token not in long.read_text() \
        and "Traceback" not in result.output, \
        f"a restore that fails on its second file reports it, with the first put back: {result}"
    queued = [p for p in (box.state.parent / "restored").rglob("*") if p.is_file()]
    assert any(str(transcript) in p.read_text().splitlines() for p in queued), \
        "the file already put back is queued for the next sweep"
    assert "restored value(s)" in result.output, f"and its value is offered to keep: {result}"
    assert live_backups(box, transcript), "the backup stays for another try"
    assert not list(box.project.rglob(".long.txt.*")), "a failed write leaves no temporary copy of the file"
    result = box.run("--sweep")
    assert token not in transcript.read_text(), f"the next sweep redacts the file put back: {result}"


def test_a_restored_transcript_keeps_its_mode(box):
    # One scrub backup and one live backup, so both ways of writing the file back are used.
    sid, transcript = box.session(34)
    marked = fresh_token()
    store(transcript, live(transcript, f"export GITHUB_TOKEN={marked} and the rest of the line\n"))
    scrubbed = fresh_token()
    with open(transcript, "a") as f:
        f.write(json.dumps({"m": f"token {scrubbed}"}) + "\n")
    transcript.chmod(0o600)
    box.run("--apply", "--ended", sid)
    assert scrubbed not in transcript.read_text(), "the scrub redacts the transcript"
    result = restore(box, transcript)
    assert marked in transcript.read_text() and scrubbed in transcript.read_text(), \
        f"both backups are put back: {result}"
    assert stat.S_IMODE(transcript.stat().st_mode) == 0o600, \
        f"a restored transcript keeps its mode: {oct(transcript.stat().st_mode)}"


def test_a_multi_line_key_comes_back_with_every_line_parsing_and_a_later_scrub_redacts_it(box):
    sid, transcript = box.session(41)
    body = "\n".join(base64.b64encode(os.urandom(48)).decode() for _ in range(6))
    original = ("PRIVATE_KEY=-----BEGIN " + "RSA PRIVATE KEY-----\n" + body
                + "\n-----END " + "RSA PRIVATE KEY----- done")
    store(transcript, live(transcript, original))
    second = body.splitlines()[0]
    assert second not in transcript.read_text(), "the multi-line key is redacted before the restore"
    result = restore(box, transcript)
    message = json.loads(transcript.read_text().splitlines()[0])["message"]["content"][0]["text"]
    assert parses(transcript) and message == original, f"a multi-line key comes back with every line parsing: {result}"
    result = box.run("--apply", "--ended", sid)
    assert second[:40] not in transcript.read_text() and parses(transcript), \
        f"and a later scrub redacts it again: {result}"


@pytest.fixture
def escaped_rule(box):
    """A rule of the user's for a value that may hold a literal backslash and n."""
    (box.config / "rules.toml").write_text("[[rules]]\nid = \"fake-escaped\"\n"
                                           "regex = '''FAKEVALUE=(\\S{24,})'''\nsecretGroup = 1\n")


def test_a_value_with_a_literal_backslash_reads_as_it_did(box, escaped_rule):
    # Raw in a JSON string, a backslash and n would read as a line break.
    sid, transcript = box.session(42)
    h = hashlib.sha256(os.urandom(16)).hexdigest()
    original = "plain words FAKEVALUE=" + h[:16] + chr(92) + "n" + h[16:40] + " and more words"
    store(transcript, live(transcript, original))
    result = restore(box, transcript)
    message = json.loads(transcript.read_text().splitlines()[0])["message"]["content"][0]["text"]
    assert parses(transcript) and message == original, f"a value with a literal backslash reads as it did: {result}"


def test_a_tools_record_comes_back_with_its_escapes_as_they_were(box, escaped_rule):
    # A tool's record is JSON text already, and the transcript stores it as JSON.
    sid, transcript = box.session(43)
    h = hashlib.sha256(os.urandom(16)).hexdigest()
    original = {"stdout": "line one", "note": "FAKEVALUE=" + h[:16] + chr(92) + "n" + h[16:40] + " end"}
    piece = live(transcript, json.dumps(original, separators=(",", ":")), as_json=True)
    transcript.write_text(json.dumps({"type": "user", "toolUseResult": json.loads(piece)}, separators=(",", ":")) + "\n")
    result = restore(box, transcript)
    assert parses(transcript) and json.loads(transcript.read_text().splitlines()[0])["toolUseResult"] == original, \
        f"a tool's record comes back with its escapes as they were: {result}"


def test_a_sweep_keeps_a_live_backup_whose_transcript_is_not_written_yet(box):
    # Live redaction files a backup before Claude Code has written the transcript.
    sid, transcript = box.session(44)
    early = fresh_token()
    piece = live(transcript, f"export GITHUB_TOKEN={early} and the rest of the line\n")
    box.run("--sweep")
    assert live_backups(box, transcript) and (box.backups / f"{name_of(transcript)}.path").exists(), \
        f"a sweep keeps a live backup whose transcript is not written yet: {sorted(p.name for p in box.backups.iterdir())}"
    store(transcript, piece)
    result = restore(box, transcript)
    assert early in transcript.read_text(), f"and the restore finds it once the transcript exists: {result}"


def test_a_live_backup_whose_transcript_never_appeared_is_removed_after_the_grace_period(box):
    sid, transcript = box.session(45)
    live(transcript, f"export GITHUB_TOKEN={fresh_token()} and the rest of the line\n")
    old = time.time() - 3700
    for backup in live_backups(box, transcript):
        os.utime(backup, (old, old))
    box.run("--sweep")
    assert not list(box.backups.glob(f"{name_of(transcript)}.*")), \
        f"a live backup whose transcript never appeared is removed after the grace period: {sorted(p.name for p in box.backups.iterdir())}"


def test_a_backup_in_an_older_form_is_named_as_such_and_left_alone_and_a_wrong_key_is_reported(box):
    # It opens, and is not read: the restore says that, and does not send the user looking for another key.
    sid, transcript = box.session(46)
    transcript.write_text('{"m":"GITHUB_TOKEN=[redacted] end"}\n')
    records = [{"path": str(transcript), "format": 2, "kind": "live"},
               {"before": "GITHUB_TOKEN=", "now": "[redacted]", "after": " end", "was": "old-form-value", "secrets": []}]
    backup = box.backups / f"{name_of(transcript)}.live.1.age"
    box.backups.mkdir(parents=True, exist_ok=True)
    recipient = (box.config / "backup-recipients.txt").read_text().split()[0]
    sealed = subprocess.run(["age", "-r", recipient], input=("\n".join(map(json.dumps, records)) + "\n").encode(),
                            stdout=subprocess.PIPE, check=True).stdout
    backup.write_bytes(sealed)
    (box.backups / f"{name_of(transcript)}.path").write_text(f"{transcript}\n")
    result = restore(box, transcript)
    assert result.code == 1 and "earlier development version" in result.output and "cannot be opened" not in result.output \
        and "old-form-value" not in transcript.read_text() and backup.exists(), \
        f"a backup in an older form is named as such, and left alone: {result}"

    wrong = box.root / "wrong.key"
    subprocess.run(["age-keygen", "-pq", "-o", str(wrong)], check=True, capture_output=True)
    result = restore(box, transcript, wrong)
    assert result.code == 1 and "cannot be opened" in result.output and "earlier development version" not in result.output, \
        f"a key that does not open it is still reported as that: {result}"


def test_a_live_backup_with_one_marker_gone_restores_the_rest_exits_1_and_the_backup_stays(box):
    sid, transcript = box.session(47)
    one, two = fresh_token(), fresh_token()
    store(transcript, live(transcript, f"first GITHUB_TOKEN={one} then GITHUB_TOKEN={two} end"))
    text = transcript.read_text()
    marks = re.findall(r"\[redacted:[0-9a-f]{12}\]", text)
    transcript.write_text(text.replace(marks[1], "edited out"))
    result = restore(box, transcript)
    assert result.code == 1 and one in transcript.read_text() and "1 not in any file" in result.output \
        and live_backups(box, transcript), \
        f"a live backup with one marker gone: the rest comes back, exit 1, and the backup stays: {result}"


def test_one_backups_markers_all_gone_while_anothers_come_back_exits_1(box):
    sid, transcript = box.session(48)
    one, two = fresh_token(), fresh_token()
    store(transcript, live(transcript, f"first GITHUB_TOKEN={one} end"))
    store(transcript, live(transcript, f"second GITHUB_TOKEN={two} end"))
    transcript.write_text(transcript.read_text().splitlines()[0] + "\n")
    result = restore(box, transcript)
    assert result.code == 1 and one in transcript.read_text(), \
        f"one backup's markers all gone while another's come back: exit 1: {result}"


def test_a_scrubs_backup_with_one_line_gone_exits_1(box):
    sid, transcript = box.session(49)
    transcript.write_text(f'{{"m":"GITHUB_TOKEN={fresh_token()}"}}\n{{"m":"GITHUB_TOKEN={fresh_token()}"}}\n')
    box.run("--apply", "--ended", sid)
    transcript.write_text(transcript.read_text().splitlines()[0] + '\n{"m":"edited"}\n')
    result = restore(box, transcript)
    assert result.code == 1 and "1 no longer there" in result.output, f"a scrub's backup with one line gone: exit 1: {result}"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads what mode 000 forbids")
@pytest.mark.parametrize("shape,n", [("file", 50), ("folder", 51)])
def test_an_unreadable_session_file_keeps_the_backup_for_another_try(box, shape, n):
    # A session file that cannot be read may hold a marker.
    sid, transcript = box.session(n)
    held = transcript.with_suffix("") / "tool-results" / "held.txt"
    held.parent.mkdir(parents=True)
    value = fresh_token()
    piece = live(transcript, f"export GITHUB_TOKEN={value} and the rest\n")
    store(transcript, piece)
    held.write_text(piece)
    locked = held if shape == "file" else held.parent
    locked.chmod(0)
    try:
        result = restore(box, transcript)
    finally:
        locked.chmod(0o700)
        if shape == "file":
            held.chmod(0o600)
    assert result.code == 1 and value in transcript.read_text() and value not in held.read_text() \
        and live_backups(box, transcript), \
        f"an unreadable {shape}: the transcript comes back, exit 1, and the backup stays: {result}"
    result = restore(box, transcript)
    assert result.code == 0 and value in held.read_text() and not live_backups(box, transcript), \
        f"and once the {shape} is readable a second restore finishes: {result}"


def test_live_backups_whose_markers_are_in_different_files_are_all_put_back_and_removed(box):
    # One piece stands in the transcript and another only in a tool result, each with a
    # marker of its own backup.
    sid, transcript = box.session(52)
    long = transcript.with_suffix("") / "tool-results" / "long.txt"
    long.parent.mkdir(parents=True)
    first, second = fresh_token(), fresh_token()
    store(transcript, live(transcript, f"export GITHUB_TOKEN={first} and the rest\n"))
    long.write_text(live(transcript, f"export GITHUB_TOKEN={second} and the rest\n"))
    assert len(live_backups(box, transcript)) == 2, "each piece has a backup of its own"
    result = restore(box, transcript)
    assert result.code == 0 and first in transcript.read_text() and second in long.read_text() \
        and not live_backups(box, transcript), \
        f"every live backup is put back and removed, whichever file holds its markers: {result}"


def test_a_restore_marks_each_file_with_its_own_pid_until_the_keep_choice_is_made(box, monkeypatch):
    sid, transcript = box.session(53)
    store(transcript, live(transcript, f"export GITHUB_TOKEN={fresh_token()} and the rest\n"))
    marks = {}

    def keep_none(prompt):
        folder = box.state.parent / "restoring"
        marks.update({p.name: p.read_text() for p in folder.iterdir()})
        return ""

    monkeypatch.setattr(builtins, "input", keep_none)
    result = box.run("--restore", "--identity", str(box.key), str(transcript),
                     patch=lambda module: setattr(module, "at_own_terminal", lambda: True))
    assert result.code == 0 and marks == {name_of(transcript): str(os.getpid())}, \
        f"while the keep choice waits, the file is marked with the restore's pid: {marks} {result}"
    assert not list((box.state.parent / "restoring").iterdir()), "and the mark goes once it is made"
