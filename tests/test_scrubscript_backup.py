"""The only backup is the encrypted one: a recipients file keeps a backup this machine
cannot read, only the lines a scrub changes, encrypted by age to a public key. Nothing
readable is left beside the redacted file, the secret key puts every line back, another
key does not, a flag that asks for a readable copy is refused, and a file whose backup
cannot be made is not redacted.
"""

import base64
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import REPO, fresh_token
from scrubscript_support import (BEGIN, END, History, every_line_parses, key_lines, keypair,  # noqa: F401
                                 script, session)


def backups(sandbox):
    folder = sandbox.state.parent / "backups"
    return sorted(folder.iterdir()) if folder.is_dir() else []


def shapes(tmp_path):
    """A private key over line breaks, in a plain file and across JSONL records."""
    plain, records = tmp_path / "key.txt", tmp_path / "records.jsonl"
    body = key_lines()
    plain.write_text("$ cat deploy.key\n" + "\n".join([BEGIN, *body, END]) + "\n$ echo done\n")
    records.write_text("".join(json.dumps({"m": part}) + "\n" for part in ["before", BEGIN, *body, END, "after"]))
    return plain, records


def test_every_scrub_keeps_a_backup_and_none_is_readable(sandbox, session, tmp_path):
    plain, records = shapes(tmp_path)
    sandbox.run("--apply", session.sid)
    sandbox.run("--apply", str(plain), str(records))
    kept = backups(sandbox)
    assert kept and not any(session.leaks(path.read_bytes().decode("latin-1")) for path in kept), \
        "every scrub kept a backup, and none is readable"


def test_a_readable_copy_cannot_be_asked_for(sandbox, session, tmp_path):
    result = sandbox.run("--apply", "--backup", str(tmp_path / "backup"), session.sid)
    assert result.code == 2 and not (tmp_path / "backup").exists() and session.unchanged(), \
        f"a readable copy cannot be asked for: {result}"


def test_backup_to_is_refused_as_an_unknown_argument(sandbox, session):
    """The flag that named a key is not an argument, and no key is taken from it."""
    result = sandbox.run("--apply", "--backup-to", "age1notakey", session.sid)
    assert result.code == 2 and "unrecognized arguments: --backup-to" in result.output and session.unchanged(), \
        f"--backup-to is refused as an unknown argument: {result}"


def test_a_backup_to_a_recipient_holds_nothing_readable_and_its_key_restores_it(sandbox, session, tmp_path):
    plain, records = shapes(tmp_path)
    plain_orig, records_orig = plain.read_bytes(), records.read_bytes()
    keypair(tmp_path / "other.key")
    applied = sandbox.run("--apply", session.sid, str(plain), str(records))
    kept = backups(sandbox)
    message = f"a backup to a recipient holds nothing readable: {applied} {[p.name for p in kept]}"
    assert not session.leaks(session.transcript), message
    for path in kept:
        text = path.read_bytes().decode("latin-1")
        assert not session.leaks(text) and "redacted" not in text, message
        assert path.suffix in (".age", ".path"), message
        if path.suffix == ".path":
            # Beside each file's backups is a sidecar that names the file, and holds nothing else.
            lines = path.read_text().splitlines()
            assert len(lines) == 1 and os.path.exists(lines[0]), message
    ages = [path for path in kept if path.suffix == ".age"]
    assert len(ages) >= 4 and oct(ages[0].stat().st_mode & 0o777) == "0o600", message

    files = [str(session.transcript), str(session.tool_result), str(plain), str(records)]
    wrong = sandbox.run("--restore", "--identity", str(tmp_path / "other.key"), *files)
    assert wrong.code != 0 and not session.leaks(session.transcript) and len(backups(sandbox)) >= 4, \
        f"another key restores nothing and keeps the backups: {wrong}"
    restored = sandbox.run("--restore", "--identity", str(sandbox.key), *files)
    assert session.unchanged() and plain.read_bytes() == plain_orig and records.read_bytes() == records_orig \
        and not backups(sandbox), f"the secret key puts every line back, and the backups are used up: {restored}"
    assert not session.leaks(applied.output) and not session.leaks(restored.output), \
        "no key value printed by a backup or a restore"


def test_the_history_is_restored_around_a_prompt_typed_since(sandbox, session):
    """The prompt history gets its lines back where they are now: a prompt typed since stays."""
    history = History(session)
    sandbox.run("--apply", session.sid)
    history.append("typed since")
    result = sandbox.run("--restore", "--identity", str(sandbox.key), str(history.path))
    text = history.path.read_text()
    assert f"GITHUB_TOKEN={session.key1}" in text and "typed since" in text and every_line_parses(history.path) \
        and len(text.splitlines()) == 5 and not history.lock.exists(), \
        f"the history is restored around a prompt typed since: {result}"


def test_a_key_that_cannot_encrypt_redacts_nothing_and_leaves_no_backup(sandbox, session):
    (sandbox.config / "backup-recipients.txt").write_text("age1notakey\n")
    result = sandbox.run("--apply", session.sid)
    assert result.code == 4 and "not redacting: the key in" in result.output and session.unchanged() \
        and not backups(sandbox), \
        f"a key that cannot encrypt: nothing is redacted, no backup is left, and the run says why: {result}"


def test_backups_on_and_age_missing_redacts_nothing(sandbox, session, tmp_path, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(tmp_path / "no-age"))
    result = sandbox.run("--apply", session.sid)
    assert result.code == 4 and "not redacting: age, which encrypts" in result.output and session.unchanged(), \
        f"backups on and age missing: nothing is redacted, and the run says why: {result}"


def test_a_backup_holds_format_2_byte_for_byte_and_restores(sandbox, tmp_path):
    """Backups on users' disks are a contract: a scrub writes format 2 as every version
    since it has, a JSON line per record with the first naming the file, and a restore
    puts its line back from it."""
    sandbox.backups_on()
    token = fresh_token()
    path = tmp_path / "one.txt"
    path.write_text(f"before\ntoken {token} end\n")
    sandbox.run("--apply", str(path))
    value = base64.b64encode(token.encode()).decode()
    records = [{"path": str(path.resolve()), "format": 2},
               {"line": hashlib.sha256(b"token [redacted] end\n").hexdigest(), "occurrence": 0, "start": 6,
                "end": 16, "was": value, "secrets": [{"rule": "github-pat", "value": value}]}]
    [backup] = (sandbox.state.parent / "backups").glob("*.age")
    held = subprocess.run(["age", "--decrypt", "-i", str(sandbox.key), str(backup)], check=True,
                          capture_output=True).stdout
    assert held == "".join(json.dumps(r) + "\n" for r in records).encode(), "a backup holds format 2, byte for byte"
    result = sandbox.run("--restore", "--identity", str(sandbox.key), str(path))
    assert result.code == 0 and path.read_text() == f"before\ntoken {token} end\n", \
        f"a backup in format 2 restores: {result}"


def test_the_sweep_removes_a_backup_left_half_written_once_no_scrub_can_be_writing_it(sandbox, tmp_path):
    """A scrub killed while age wrote its backup leaves it under its .partial name, with no
    sidecar when it was the file's first. A sweep removes it once it is a day old, and
    leaves one that a scrub could still be writing."""
    sandbox.backups_on()
    folder = sandbox.state.parent / "backups"
    folder.mkdir(parents=True)
    old, fresh = folder / f"{'a' * 16}.1.age.partial", folder / f"{'b' * 16}.2.age.partial"
    old.write_bytes(b"left by a killed scrub")
    fresh.write_bytes(b"age is writing this")
    then = time.time() - 86400 - 60
    os.utime(old, (then, then))
    result = sandbox.run("--sweep")
    assert not old.exists() and fresh.exists(), \
        f"an old half-written backup goes and a fresh one stays: {sorted(p.name for p in folder.iterdir())} {result}"


class Started(subprocess.Popen):
    """Popen, keeping every process a test's scrub starts."""

    all = []

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        Started.all.append(self)


@pytest.fixture
def two_tokens(sandbox, tmp_path, monkeypatch):
    """A file with a token on each of two lines, backups on, and every process its scrub starts kept."""
    sandbox.backups_on()
    path = tmp_path / "two.txt"
    path.write_text(f"first {fresh_token()}\nsecond {fresh_token()}\n")
    Started.all = []
    monkeypatch.setattr(subprocess, "Popen", Started)
    return path


def left_behind(sandbox, path, original):
    """What a scrub that skipped the file left: whether the file changed, its backups, any age still running."""
    folder = sandbox.state.parent / "backups"
    return {"changed": path.read_bytes() != original,
            "backups": sorted(p.name for p in folder.iterdir() if p.suffix != ".path") if folder.is_dir() else [],
            "running": [p.args for p in Started.all if p.poll() is None]}


def after_the_first_line(then):
    """A patch that calls then() once the first line's record has gone to age."""
    def patch(module):
        redacted = module.redacted

        def patched(*args):
            for n, line in enumerate(redacted(*args)):
                if n == 1:
                    then(module)
                yield line
        module.redacted = patched
    return patch


def unclean(module):
    raise module.Unclean


def test_a_scrub_that_cannot_redact_cleanly_after_sealing_a_line_leaves_no_backup(sandbox, two_tokens):
    original = two_tokens.read_bytes()
    result = sandbox.run("--apply", str(two_tokens), patch=after_the_first_line(unclean))
    left = left_behind(sandbox, two_tokens, original)
    assert "could not be redacted cleanly" in result.output \
        and left == {"changed": False, "backups": [], "running": []}, \
        f"a scrub given up halfway leaves no backup and no age running: {left} {result}"


def test_a_file_that_changed_while_redacting_leaves_no_backup(sandbox, two_tokens):
    grown = two_tokens.read_bytes() + b"added\n"
    result = sandbox.run("--apply", str(two_tokens),
                         patch=after_the_first_line(lambda _: two_tokens.write_bytes(grown)))
    left = left_behind(sandbox, two_tokens, grown)
    assert "changed while redacting" in result.output and left == {"changed": False, "backups": [], "running": []}, \
        f"a file that changed while redacting is left as it is, with no backup and no age running: {left} {result}"


@pytest.mark.parametrize("reads", ["everything", "one line"])
def test_an_age_that_fails_on_the_records_leaves_the_file_and_no_backup(sandbox, two_tokens, tmp_path, monkeypatch,
                                                                         reads):
    """An age that passes the key check, then fails, having read all its input or stopped early."""
    take = "cat > /dev/null" if reads == "everything" else "IFS= read -r line"
    fake = script(tmp_path / "failing-age", "#!/bin/sh\nIFS= read -r first\n"
                  f'[ "$first" = probe ] && exit 0\n{take}\necho "no space left" >&2\nexit 1\n')
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(fake))
    original = two_tokens.read_bytes()
    result = sandbox.run("--apply", str(two_tokens))
    left = left_behind(sandbox, two_tokens, original)
    assert "its original could not be kept (age: no space left)" in result.output \
        and left == {"changed": False, "backups": [], "running": []}, \
        f"an age that fails leaves the file as it is, no backup and no age running: {left} {result}"


def test_a_scrub_killed_while_age_writes_leaves_no_backup_under_a_backup_name(sandbox, two_tokens, tmp_path,
                                                                             monkeypatch):
    """A scrub the memory cap kills while age runs must leave no empty file that a restore
    or the sweep takes for a backup: only the .partial name the sweep clears later."""
    started = tmp_path / "age-started"
    fake = script(tmp_path / "stalling-age", "#!/bin/sh\nIFS= read -r first\n"
                  f'[ "$first" = probe ] && exit 0\ntouch {started}\nexec sleep 60\n')
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(fake))
    original = two_tokens.read_bytes()
    scrub = subprocess.Popen([sys.executable, str(REPO / "scrubscript.py"), "--apply", str(two_tokens)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        deadline = time.monotonic() + 30
        while not started.exists() and scrub.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert started.exists(), "the scrub reached age"
    finally:
        os.killpg(scrub.pid, signal.SIGKILL)
        scrub.wait()
    folder = sandbox.state.parent / "backups"
    named = sorted(p.name for p in folder.iterdir() if p.suffix == ".age")
    assert two_tokens.read_bytes() == original and not named, \
        f"a killed scrub leaves the file as it was and nothing under a backup's name: {named}"
