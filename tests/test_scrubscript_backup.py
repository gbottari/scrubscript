"""The only backup is the encrypted one: a recipients file keeps a backup this machine
cannot read, only the lines a scrub changes, encrypted by age to a public key. Nothing
readable is left beside the redacted file, the secret key puts every line back, another
key does not, a flag that asks for a readable copy is refused, and a file whose backup
cannot be made is not redacted.
"""

import json
import os

from scrubscript_support import BEGIN, END, History, every_line_parses, key_lines, keypair, session  # noqa: F401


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
