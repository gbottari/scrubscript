"""The backups live redaction keeps, through --filter --live <transcript>, as hooks/live.ts runs it.

What it replaces is kept encrypted, filed with the transcript, and holds nothing
readable. A restore finds each piece by its marker, in the transcript as a message and as
a tool's record, and in an over-long output file beside it, puts the token back in all
three, and offers to keep it; a kept value is never replaced again. Without a backup key,
without age, with a key age cannot use or with no transcript, live redaction replaces
nothing and says why. Plain --filter keeps no backup.

A restore that offers to keep values asks at a terminal, so those checks run
scrubscript.py in a process of its own on tests/at-terminal.py's pty. Everything else runs
in-process.
"""

import hashlib
import json
import os
import random
import re
import string
import time

import pytest

from conftest import fresh_token, session_id
from conftest import at_terminal
from live_support import live, script, split

SID = session_id("11111111")
MARKER = re.compile(r"\[redacted:[0-9a-f]{12}\]")


@pytest.fixture
def paths(sandbox):
    project = sandbox.projects / "-x"
    project.mkdir()
    sandbox.backups_dir = sandbox.state.parent / "backups"
    return project


def setup_at_terminal():
    """Turn backups on as a person does; the recovery code --setup shows."""
    shown = at_terminal("--answer", "Press Enter", "", "--", *script(), "--setup").output
    found = re.search(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]*", shown)
    assert found, f"setup shows a recovery code: {shown}"
    return found.group(0)


def test_not_set_up_nothing_is_replaced_and_the_reason_names_setup(sandbox, paths):
    token = fresh_token()
    result = split("--filter", "--live", str(paths / f"{SID}.jsonl"), stdin=f"token {token}\n".encode())
    assert result.code == 4 and not result.out and "--setup" in result.err and not sandbox.backups_dir.exists(), \
        f"not set up: nothing is replaced: {result}"


def test_plain_filter_still_redacts_and_keeps_no_backup(sandbox, paths):
    result = sandbox.run("--filter", stdin=f"token {fresh_token()}\n".encode())
    assert result.output == "token [redacted]\n" and not sandbox.backups_dir.exists(), \
        f"plain --filter still redacts, and keeps no backup: {result}"


def test_no_age_nothing_is_replaced(sandbox, paths, monkeypatch):
    sandbox.backups_on()
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(sandbox.root / "no-age"))
    result = split("--filter", "--live", str(paths / f"{SID}.jsonl"), stdin=f"token {fresh_token()}\n".encode())
    assert result.code == 4 and not result.out, f"no age: nothing is replaced: {result}"


def test_a_key_age_cannot_use_replaces_nothing_and_leaves_no_backup(sandbox, paths):
    sandbox.backups_on()
    (sandbox.config / "backup-recipients.txt").write_text("age1notakey\n")
    result = split("--filter", "--live", str(paths / f"{SID}.jsonl"), stdin=f"token {fresh_token()}\n".encode())
    assert result.code == 4 and not result.out and not list(sandbox.backups_dir.glob("*")), \
        f"a key age cannot use: nothing is replaced, and no backup is left: {result}"


def test_no_transcript_nothing_is_replaced(sandbox, paths):
    sandbox.backups_on()
    result = split("--filter", "--live", "", stdin=f"token {fresh_token()}\n".encode())
    assert result.code == 4 and not result.out, f"no transcript: nothing is replaced: {result}"


@pytest.fixture
def session(sandbox, paths):
    """Backups turned on at a terminal, and three pieces filtered the way live.ts filters them.

    A message's text, which Claude Code then writes JSON-escaped; a tool's record, which
    is JSON text already; and an over-long output, written to its own file.
    """
    code = setup_at_terminal()
    transcript = paths / f"{SID}.jsonl"
    long = paths / SID / "tool-results" / "long.txt"
    long.parent.mkdir(parents=True)
    t1, t2, t3 = fresh_token(), fresh_token(), fresh_token()
    said = live(transcript, f'line one\n"quoted" GITHUB_TOKEN={t1} and more\n')
    record = live(transcript, json.dumps({"stdout": f"export GITHUB_TOKEN={t2}\n", "stderr": ""},
                                         separators=(",", ":")), as_json=True)
    long.write_text(live(transcript, "".join(f"filler GITHUB_TOKEN={t3} filler\n" for _ in range(3))))
    with open(transcript, "w") as f:
        f.write(json.dumps({"type": "user", "message": {"content": [{"type": "text", "text": said}]}},
                           ensure_ascii=False, separators=(",", ":")) + "\n")
        f.write(json.dumps({"type": "user", "toolUseResult": json.loads(record)}, separators=(",", ":")) + "\n")

    class Session:
        pass

    s = Session()
    s.code, s.transcript, s.long, s.tokens = code, transcript, long, (t1, t2, t3)
    return s


def test_each_piece_is_redacted_with_one_live_backup_each_holding_nothing_readable(sandbox, session):
    t1, t2, t3 = session.tokens
    text, long = session.transcript.read_text(), session.long.read_text()
    backups = sandbox.backups_dir
    assert not any(t in text + long for t in session.tokens) and len(MARKER.findall(long)) == 3 \
        and len(list(backups.glob("*.live.*.age"))) == 3, \
        f"each piece is redacted, with one live backup each: {sorted(p.name for p in backups.iterdir())}"
    for backup in backups.iterdir():
        held = backup.read_bytes()
        assert not any(w.encode() in held for w in (t1, t2, t3, "GITHUB_TOKEN", "filler")), \
            f"no live backup holds anything readable: {backup.name}"
    assert any(str(session.transcript) in p.read_text().splitlines() for p in backups.glob("*.path")), \
        "the live backups are filed with the transcript"


def test_a_restore_puts_every_token_back_offers_to_keep_one_and_a_kept_value_is_not_replaced(sandbox, session):
    t1, t2, t3 = session.tokens
    shown = at_terminal("--answer", "Recovery code: ", session.code, "--answer", "Keep which?", "1",
                        "--", *script(), "--restore", str(session.transcript)).output
    text = session.transcript.read_text()
    assert t1 in text and t2 in text and session.long.read_text().count(t3) == 3 \
        and all(json.loads(line) for line in text.splitlines()), \
        f"a restore puts every token back, and every line still parses: {shown}"
    assert re.search(r"1  github-pat +ghp_\.\.\.", shown) and not any(t in shown for t in session.tokens), \
        f"the restore lists the values by rule and first four characters, and prints none: {shown}"
    assert not list(sandbox.backups_dir.glob("*.live.*.age")), "the live backups put back are removed"

    kept_file = sandbox.config / "kept.jsonl"
    digests = {json.loads(line)["sha256"] for line in kept_file.read_text().splitlines() if not line.startswith("#")}
    kept = next(t for t in session.tokens if hashlib.sha256(t.encode()).hexdigest() in digests)
    result = split("--filter", "--live", str(session.transcript), stdin=f"token {kept}\n".encode())
    assert result.out.decode() == f"token {kept}\n", "a kept value is not replaced by live redaction again"
    result = split("--filter", "--live", str(session.transcript), stdin=f"token {fresh_token()}\n".encode())
    assert re.fullmatch(r"token \[redacted:[0-9a-f]{12}\]\n", result.out.decode()), f"another value still is: {result}"


@pytest.fixture
def twin(sandbox, paths):
    """Three tokens filtered live into one transcript, two of them in identical text."""
    sandbox.backups_on()
    path = paths / f"{session_id('22222222')}.jsonl"
    a, b, c = fresh_token(), fresh_token(), fresh_token()
    for value in (a, b):
        piece = live(path, f"GITHUB_TOKEN={value}")
        with open(path, "a") as f:
            f.write(json.dumps({"text": piece}) + "\n")
    piece = live(path, f"a line of its own GITHUB_TOKEN={c} and its tail")
    with open(path, "a") as f:
        f.write(json.dumps({"text": piece}) + "\n")
    return path, (a, b, c)


def test_two_tokens_in_identical_text_each_come_back_in_their_own_place(sandbox, twin):
    path, (a, b, c) = twin
    result = sandbox.run("--restore", "--identity", str(sandbox.key), str(path))
    first, second = path.read_text().splitlines()[:2]
    assert a in first and b in second and b not in first and a not in second, \
        f"two tokens in identical text each come back in their own place: {result}"
    assert c in path.read_text(), f"a piece with text of its own is put back too: {result}"
    assert not list(sandbox.backups_dir.glob("*.unplaced")), "no backup is left unplaced"
    assert "3 restored value(s)" in result.output, f"and the three values are named for the next sweep: {result}"


def test_each_restored_value_is_offered_to_keep_at_a_terminal(sandbox, twin):
    path, _ = twin
    shown = at_terminal("--answer", "Keep which?", "", "--", *script(), "--restore", "--identity",
                        str(sandbox.key), str(path)).output
    assert len(re.findall(r"^ +[0-9]+  github-pat", shown, re.M)) == 3, f"and each value is offered to keep: {shown}"


def test_a_double_quoted_generic_value_in_a_tool_record_is_replaced_and_restored_byte_for_byte(sandbox, paths):
    sandbox.backups_on()
    path = paths / f"{session_id('33333333')}.jsonl"
    # Letters and digits by turns, so it holds none of generic-api-key's stopwords.
    r = random.Random(os.urandom(8))
    generic = "".join(r.choice(string.ascii_letters) + r.choice(string.digits) for _ in range(20))
    record = json.dumps({"stdout": f'DEPLOY_API_KEY = "{generic}"\n', "stderr": ""}, separators=(",", ":"))
    filtered = live(path, record, as_json=True)
    path.write_text(json.dumps({"type": "user", "toolUseResult": json.loads(filtered)}, separators=(",", ":")) + "\n")
    text = path.read_text()
    assert generic not in text and re.search(r'DEPLOY_API_KEY = \\"\[redacted:[0-9a-f]{12}\]\\"', text) \
        and any(str(path) in p.read_text().splitlines() for p in sandbox.backups_dir.glob("*.path")), \
        f"a double-quoted generic value in a tool's record is replaced, with a live backup: {filtered}"
    result = sandbox.run("--restore", "--identity", str(sandbox.key), str(path))
    want = json.dumps({"type": "user", "toolUseResult": json.loads(record)}, separators=(",", ":")) + "\n"
    assert path.read_text() == want, f"and a restore puts the record back byte for byte: {result}"


def test_the_sweep_spares_a_live_backup_age_is_still_writing(sandbox, paths):
    """A live backup is written under a .partial name until age exits; a sweep meanwhile,
    with its transcript not yet written, leaves it for live redaction to name."""
    sandbox.backups_on()
    path = (paths / f"{SID}.jsonl").resolve()
    backups = sandbox.backups_dir
    backups.mkdir(parents=True)
    name = hashlib.sha256(str(path).encode()).hexdigest()[:16]
    (backups / f"{name}.path").write_text(f"{path}\n")
    writing = backups / f"{name}.live.{time.time_ns()}.age.partial"
    writing.write_bytes(b"age is writing this")
    result = sandbox.run("--sweep")
    assert writing.exists() and (backups / f"{name}.path").exists(), \
        f"the sweep spares a live backup still being written: {sorted(p.name for p in backups.iterdir())} {result}"


def test_the_sweep_removes_the_live_backups_of_a_transcript_that_is_gone(sandbox, paths):
    sandbox.backups_on()
    path = paths / f"{SID}.jsonl"
    live(path, f"filler GITHUB_TOKEN={fresh_token()} filler\n")
    backups = sandbox.backups_dir
    assert list(backups.glob("*.live.*.age"))
    # Past the hour a live backup waits for a transcript that has not appeared yet.
    old = time.time() - 7200
    for backup in backups.glob("*.age"):
        os.utime(backup, (old, old))
    result = sandbox.run("--sweep")
    assert not list(backups.iterdir()), \
        f"the sweep removes the live backups of a transcript that is gone: {sorted(p.name for p in backups.iterdir())} {result}"
