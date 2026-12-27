"""Every change a scrub makes to a file can be undone.

For each kind of file scrubscript rewrites and each shape of secret it redacts, a
scrub followed by a restore gives back the original bytes, around lines added since and
across two scrubs of one file. A backup holds only the redacted stretches, encrypted; it
lasts as long as its file; it opens with the recovery code of the setup it was made
under and no other; and a restore asks for the code only at a terminal, outside Claude
Code.

The recovery code of a set-up install is the secret half of its key, so the tests read
it from the key file backups_on made; the setup itself is the backup suite's to test.
"""

import base64
import collections
import getpass
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import REPO, at_terminal, fresh_token, session_id
from live_support import live, store

SID = session_id("11111111")


def restore_with(code, *files):
    """Restore the files with the recovery code, at a terminal, keeping none of the restored values."""
    return at_terminal("--answer", "Recovery code: ", code, "--answer", "Keep which?", "",
                       "--", sys.executable, str(REPO / "scrubscript.py"), "--restore", *map(str, files))


def recovery_code(key):
    return next(line for line in key.read_text().splitlines() if line.startswith("AGE-SECRET-KEY-"))


def new_key(sandbox, name):
    """Another age key, and its public half."""
    key = sandbox.root / name
    subprocess.run(["age-keygen", "-pq", "-o", str(key)], check=True, capture_output=True)
    public = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True)
    return key, public.stdout


def bits(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in collections.Counter(text).values())


def token():
    """A fresh GitHub token, redrawn until its entropy clears every rule's floor, so gitleaks always finds it."""
    while True:
        value = fresh_token()
        if bits(value[4:]) > 3.3:
            return value


def aws_key():
    """An AWS access key id of random characters, redrawn the same way."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    while True:
        body = "".join(alphabet[b % 32] for b in os.urandom(16))
        if bits(body) > 3.3:
            return "AK" "IA" + body


def sweep(sandbox):
    """Run --sweep in-process."""
    return sandbox.run("--sweep")


def b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def plant(root, sid):
    """One session's files of every kind scrubscript rewrites, each holding secrets of every shape it redacts.

    The planted values are returned, to check none is left.
    """
    aws = aws_key()
    jwt = ".".join([b64url({"alg": "HS256", "typ": "JWT"}), b64url({"sub": "user-3f9a2c", "iat": 1700000000}),
                    base64.urlsafe_b64encode(b"CurbedSignatureTestOnly123456").rstrip(b"=").decode()])
    body = [base64.b64encode(bytes(range(i, i + 48))).decode() for i in (7, 60, 120)]
    dashes = "-" * 5
    begin, end = dashes + "BEGIN RSA PRIVATE " + "KEY" + dashes, dashes + "END RSA PRIVATE " + "KEY" + dashes
    pem = "\n".join([begin, *body, end])
    blob = base64.b64encode(("export AWS_ACCESS_KEY_ID=" + aws + "\nexport REGION=us-west-2\n").encode()).decode()
    t = [token() for _ in range(10)]
    ticket = "ACME-" + "".join("ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[b % 32] for b in os.urandom(12))
    paste = hashlib.sha256(os.urandom(8)).hexdigest()[:16]
    project = root / "projects/-x"
    (project / sid / "tool-results").mkdir(parents=True)
    (project / sid / "subagents").mkdir()
    records = [
        {"m": "token " + t[0]},
        {"m": "token [redacted]"},                                          # already reads as a redaction
        {"m": "token " + t[1]},                                             # redacts to the line above
        {"m": "curl -H \"Authorization: Bearer " + jwt + "\" https://x"},   # ends on an escaped quote
        {"m": json.dumps({"stdout": pem})},                                 # a key escaped twice
        {"a": begin, "b": body[0] + end},                                   # a match across two strings
        {"m": "base64 of deploy.env: " + blob + " end"},                    # found only by decoding
        {"m": "first " + t[2] + " " + "filler " * 400 + "second " + t[3]},  # two secrets far apart
        *({"m": part} for part in [begin, *body, end]),                     # a key over many records
        {"m": "token " + t[9] + " and ticket " + ticket},                   # a second scrub's rule finds more
        {"m": "after"},
    ]
    (project / f"{sid}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    (project / sid / "tool-results/out.txt").write_text(f"$ cat deploy.key\n{pem}\n$ env\nGITHUB_TOKEN={t[4]}\n")
    (project / sid / "subagents/agent-1.jsonl").write_text(json.dumps({"m": "token " + t[5]}) + "\n")
    (root / "history.jsonl").write_text(
        json.dumps({"display": "my token " + t[6], "pastedContents": {"1": {"contentHash": paste}}, "sessionId": sid}) + "\n"
        + json.dumps({"display": "someone else's prompt", "pastedContents": {}, "sessionId": "other"}) + "\n")
    (root / "paste-cache").mkdir()
    (root / "paste-cache" / f"{paste}.txt").write_text(f"AWS_ACCESS_KEY_ID={aws}\n")
    (root / "debug").mkdir()
    (root / "debug" / f"{sid}.txt").write_text(f"[DEBUG] header Authorization: token {t[7]}\n")
    (root / "telemetry").mkdir()
    (root / "telemetry" / f"1p_failed_events.{sid}.x.json").write_text(json.dumps({"event": "GITHUB_TOKEN=" + t[8]}) + "\n")
    (root / "file-history" / sid).mkdir(parents=True)
    (root / "file-history" / sid / "0a1b2c3d@v1").write_text(f"# .env\nGITHUB_TOKEN={t[0]}\n")
    return t + [aws, jwt[:24], body[1]]


ACME_RULE = """[[rules]]
id = "acme-ticket"
regex = '''ACME-[A-Z0-9]{12}'''
"""


class Install:
    """A set-up install holding one session's planted files, before and after its scrubs."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.claude = sandbox.claude
        self.backups = sandbox.state.parent / "backups"
        self.key = sandbox.backups_on()
        self.code = recovery_code(self.key)
        self.transcript = self.claude / "projects/-x" / f"{SID}.jsonl"
        self.files = sandbox.root / "files"
        self.files.mkdir()

    def leftover(self):
        return [path for path in self.claude.rglob("*")
                if path.is_file() and any(p.encode() in path.read_bytes() for p in self.planted)]

    def paths(self):
        return [Path(p.read_text().strip()) for p in sorted(self.backups.glob("*.path"))]

    def ages(self):
        return sorted(self.backups.glob("*.age"))

    def secret_file(self, name, text=None):
        """A file holding a fresh token, and its original text."""
        path = self.files / name
        path.write_text(text or f"GITHUB_TOKEN={token()}\n")
        return path, path.read_text()

    def restore(self, *files, identity=None):
        return self.sandbox.run("--restore", "--identity", str(identity or self.key), *map(str, files))


@pytest.fixture
def install(sandbox):
    return Install(sandbox)


@pytest.fixture
def planted(install, sandbox):
    """The install after its first scrub, with a copy of everything as it was before."""
    install.planted = plant(sandbox.claude, SID)
    install.orig = sandbox.root / "orig"
    shutil.copytree(sandbox.claude, install.orig, symlinks=True)
    install.scrub = sandbox.run("--apply", "--ended", SID)
    return install


@pytest.fixture
def grown(planted, sandbox):
    """The same after the session is resumed and scrubbed again with a rule added, and grows once more."""
    rules = sandbox.root / "acme.toml"
    rules.write_text(ACME_RULE)
    planted.added = token()
    for tree in (planted.claude, planted.orig):
        with open(tree / "projects/-x" / f"{SID}.jsonl", "a") as out:
            out.write(f'{{"m":"an added turn"}}\n{{"m":"token {planted.added}"}}\n')
    planted.scrub2 = sandbox.run("--apply", "--ended", "--rules", str(rules), SID)
    for tree in (planted.claude, planted.orig):
        with open(tree / "projects/-x" / f"{SID}.jsonl", "a") as out:
            out.write('{"m":"typed after the last scrub"}\n')
    return planted


def same_tree(a, b):
    """The files under a and b that differ or are missing from one."""
    names = {p.relative_to(a) for p in a.rglob("*") if p.is_file()} | {p.relative_to(b) for p in b.rglob("*") if p.is_file()}
    return sorted(str(n) for n in names
                  if not (a / n).is_file() or not (b / n).is_file() or (a / n).read_bytes() != (b / n).read_bytes())


def test_a_scrub_redacts_every_planted_secret_in_every_kind_of_file(planted):
    redacted = [line for line in planted.scrub.output.splitlines() if line.startswith("redacted")]
    assert not planted.leftover() and len(redacted) >= 8, \
        f"a scrub redacts every planted secret, in every kind of file: {planted.leftover()} {planted.scrub}"


def test_a_second_scrub_of_a_grown_file_makes_a_second_backup(grown):
    # The transcript has two backups and both changed one line.
    key = [p for p in grown.backups.glob("*.path") if p.read_text().strip() == str(grown.transcript)]
    assert len(key) == 1, f"the transcript has one backup key: {key}"
    count = len(list(grown.backups.glob(f"{key[0].stem}.*.age")))
    text = grown.transcript.read_text()
    assert count == 2 and grown.added not in text and "ACME-" not in text, \
        f"a second scrub of a grown file makes a second backup: {count} {grown.scrub2}"


def test_nothing_in_the_backup_folder_can_be_read(grown):
    # A backup holds stretches, not lines: the line with two distant secrets keeps its
    # filler out. Nothing in the backup folder holds a secret or any of its text.
    for path in grown.backups.iterdir():
        data = path.read_bytes()
        assert b"[redacted]" not in data and b"filler" not in data, f"{path.name} holds readable text"
        if path.suffix == ".age":
            assert data.startswith(b"age-encryption.org/v1"), f"{path.name} is not an age file"
        if path.suffix == ".path":
            assert Path(path.read_text().strip()).exists(), f"{path.name} names a file that is not there"
        for secret in grown.planted:
            assert secret.encode() not in data, f"{path.name} holds a planted secret"


def test_a_restore_without_a_terminal_refuses_to_ask_for_the_code(sandbox, grown):
    changed = grown.paths()
    result = sandbox.run("--restore", *map(str, changed))
    assert result.code != 0 and "in a terminal and outside Claude Code" in result.output and not grown.leftover(), \
        f"a restore without a terminal refuses to ask for the code: {result}"
    assert f"{REPO}/scrubscript.py --restore {changed[0]}" in result.output, \
        f"a refused restore prints the command to run in a terminal: {result}"
    assert result.err.startswith("scrubscript: run --restore without --identity yourself, in a terminal and outside "
                                 "Claude Code: the recovery code it asks for would otherwise be written to a "
                                 "session's transcript and sent to the model. The command to run there:\n"), \
        f"a refused restore says why: {result}"


def test_a_restore_inside_claude_code_refuses_to_ask_for_the_code(grown, monkeypatch):
    changed = grown.paths()
    monkeypatch.setenv("CLAUDECODE", "1")
    result = restore_with(grown.code, *changed)
    assert result.code != 0 and "outside Claude Code" in result.output and not grown.leftover(), \
        f"a restore inside Claude Code refuses to ask for the code: {result}"
    assert f"{REPO}/scrubscript.py --restore {changed[0]}" in result.output, \
        f"a refused restore prints the command to run in a terminal: {result}"


def test_a_wrong_code_restores_nothing_and_keeps_the_backups(grown):
    wrong = recovery_code_of_new_key(grown)
    count = len(list(grown.backups.iterdir()))
    result = restore_with(wrong, *grown.paths())
    assert result.code != 0 and "the recovery code does not open" in result.output and not grown.leftover() \
        and len(list(grown.backups.iterdir())) == count, f"a wrong code restores nothing and keeps the backups: {result}"


def recovery_code_of_new_key(install):
    return recovery_code(new_key(install.sandbox, "other.key")[0])


def test_the_right_code_gives_back_every_original_byte_around_lines_added_since(grown):
    result = restore_with(grown.code, *grown.paths())
    assert result.code == 0 and not same_tree(grown.claude, grown.orig) and not list(grown.backups.iterdir()), \
        f"a restore gives back the original bytes of every file, around lines added since: {result} {same_tree(grown.claude, grown.orig)}"
    assert grown.code not in result.output, "the restore does not echo the code"


def test_a_restore_with_an_identity_file_gives_back_every_original_byte(grown):
    # The same round trip with the key in a file, which runs in this process.
    result = grown.restore(*grown.paths())
    assert result.code == 0 and not same_tree(grown.claude, grown.orig) and not list(grown.backups.iterdir()), \
        f"a restore gives back the original bytes of every file, around lines added since: {result} {same_tree(grown.claude, grown.orig)}"
    assert grown.code not in result.output, "the restore does not echo the code"


def test_a_backup_of_a_one_megabyte_line_holds_only_its_secret(sandbox, install):
    path = install.files / "long.txt"
    path.write_text("x" * 500000 + " GITHUB_TOKEN=" + token() + " " + "y" * 500000 + "\n")
    sandbox.run("--apply", str(path))
    size = sum(p.stat().st_size for p in install.ages())
    assert 0 < size < 4096, f"a backup of a one-megabyte line holds only its secret ({size} bytes)"


def test_the_sweep_removes_a_deleted_files_backups_and_keeps_a_month_old_one_of_a_file_still_there(sandbox, install):
    long = install.files / "long.txt"
    long.write_text("x" * 500000 + " GITHUB_TOKEN=" + token() + "\n")
    sandbox.run("--apply", str(long))
    kept, _ = install.secret_file("kept.txt")
    sandbox.run("--apply", str(kept))
    month_ago = time.time() - 30 * 86400
    for age in install.ages():
        os.utime(age, (month_ago, month_ago))
    long.unlink()
    sweep(sandbox)
    assert len(install.ages()) == 1 and install.paths() == [kept], \
        f"the sweep removes a deleted file's backups and keeps a month-old one of a file still there: {sorted(install.backups.iterdir())}"


def test_a_partial_restore_keeps_what_it_could_not_place_and_the_sweep_removes_it_with_the_file(sandbox, install):
    # A redacted line changed since: the restore puts back what it can and keeps the
    # rest of the backup for as long as the file exists.
    path, _ = install.secret_file("edited.txt", f"GITHUB_TOKEN={token()}\nGITHUB_TOKEN={token()}\n")
    first = path.read_text().splitlines()[0]
    sandbox.run("--apply", str(path))
    path.write_text("GITHUB_TOKEN=[redacted]\nGITHUB_TOKEN=[redacted] edited\n")
    result = install.restore(path)
    key = next(p.stem for p in install.backups.glob("*.path") if p.read_text().strip() == str(path))
    assert path.read_text().splitlines()[0] == first and "1 no longer there" in result.output \
        and list(install.backups.glob(f"{key}.*.unplaced")), f"a partial restore keeps what it could not place: {result}"
    path.unlink()
    shutil.rmtree(sandbox.state.parent / "restored", ignore_errors=True)
    sweep(sandbox)
    assert not list(install.backups.glob(f"{key}.*")), \
        f"and the sweep removes it with the file: {sorted(install.backups.iterdir())}"


def test_an_old_format_backup_goes_after_14_days(sandbox, install):
    # It names no file and is not read: it goes once it is as old as that format kept
    # one, and a newer one stays.
    install.backups.mkdir(parents=True)
    old, new = install.backups / "00000000000000aa.1.age", install.backups / "00000000000000bb.2.age"
    old.touch()
    new.touch()
    then = time.time() - 15 * 86400
    os.utime(old, (then, then))
    sweep(sandbox)
    assert not old.exists() and new.exists(), f"an old-format backup goes after 14 days: {sorted(install.backups.iterdir())}"


def setup_at_terminal():
    """Run --setup at a terminal, as a person would; the recovery code it showed, or None."""
    shown = at_terminal("--answer", "Press Enter", "", "--", sys.executable, str(REPO / "scrubscript.py"), "--setup")
    found = re.search(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+", shown.output)
    return found.group(0) if found else None


def test_a_second_setups_code_opens_the_later_backups_only(sandbox, install):
    # A second setup on an install that has one starts a new code: it opens the backups
    # made after it, and only the first code opens those made before.
    kept, kept_original = install.secret_file("kept.txt")
    sandbox.run("--apply", str(kept))
    second = setup_at_terminal()
    assert second and second != install.code, f"a second setup shows a new code: {second}"
    later, later_original = install.secret_file("later.txt")
    sandbox.run("--apply", str(later))
    result = restore_with(second, kept, later)
    assert f"FAILED {kept}: the recovery code does not open" in result.output \
        and later.read_text() == later_original and "[redacted]" in kept.read_text(), \
        f"a second setup's code opens the later backups only: {result}"
    result = restore_with(install.code, kept)
    assert kept.read_text() == kept_original, f"and the first code still opens the earlier ones: {result}"
    third = setup_at_terminal()
    assert third and third not in (second, install.code), f"a third setup shows a code of its own: {third}"


def test_a_deleted_transcripts_backups_go_and_the_prompt_historys_stay(sandbox, planted):
    shutil.copytree(planted.orig, sandbox.claude, dirs_exist_ok=True)  # as it was before the first scrub
    sandbox.run("--apply", "--ended", SID)
    planted.transcript.unlink()
    sweep(sandbox)
    paths = planted.paths()
    assert planted.transcript not in paths and sandbox.claude / "history.jsonl" in paths, \
        f"a deleted transcript's backups go, and the prompt history's stay: {paths}"


def test_a_key_of_the_users_own_backs_up_and_restores_with_identity(sandbox, install):
    own, public = new_key(sandbox, "own.key")
    (sandbox.config / "backup-recipients.txt").write_text(public)
    path, original = install.secret_file("own.txt")
    sandbox.run("--apply", str(path))
    assert "[redacted]" in path.read_text(), "a key of the user's own backs up"
    result = install.restore(path, identity=own)
    assert path.read_text() == original, f"and restores with --identity: {result}"


def test_a_restored_file_of_a_session_in_use_stays_queued_until_a_sweep_redacts_it(sandbox, install, holder):
    """A restore keeps the file's time, so only the queue leads a sweep back to it."""
    install.transcript.parent.mkdir(parents=True)
    value = token()
    install.transcript.write_text(json.dumps({"m": f"token {value}"}) + "\n")
    sandbox.run("--apply", "--ended", SID)
    result = install.restore(install.transcript)
    queue = sandbox.state.parent / "restored"
    assert value in install.transcript.read_text() and len(list(queue.iterdir())) == 1, \
        f"a restore puts the value back and queues the file: {result}"
    proc = holder(SID)
    held = sweep(sandbox)
    assert value in install.transcript.read_text() and len(list(queue.iterdir())) == 1, \
        f"a sweep while a process names the session leaves the file queued: {held}"
    proc.kill()
    proc.wait()
    again = sweep(sandbox)
    assert value not in install.transcript.read_text() and not list(queue.iterdir()), \
        f"and the next sweep redacts it and empties the queue: {again}"


def at_own_terminal(module):
    module.at_own_terminal = lambda: True


def restore_typing(sandbox, monkeypatch, code, *files):
    """Restore in-process at a stand-in terminal, typing the code and keeping nothing; (result, prompts shown).

    The in-process twin of restore_with, which mutation testing can see. The code is
    typed with spaces around it, as a paste can bring.
    """
    prompts = []

    def typed(prompt):
        prompts.append(prompt)
        return f" {code}  "

    monkeypatch.setattr(getpass, "getpass", typed)
    result = sandbox.run("--restore", *map(str, files), stdin=b"\n", patch=at_own_terminal)
    return result, prompts


def test_in_process_the_typed_code_gives_back_every_original_byte(sandbox, grown, monkeypatch):
    result, prompts = restore_typing(sandbox, monkeypatch, grown.code, *grown.paths())
    assert result.code == 0 and not same_tree(grown.claude, grown.orig) and not list(grown.backups.iterdir()), \
        f"the typed code gives back every original byte: {result} {same_tree(grown.claude, grown.orig)}"
    assert prompts == ["Recovery code: "], f"the code is asked for once: {prompts}"
    assert result.output.endswith("Enter keeps none: None kept.\n") and grown.code not in result.output, \
        f"the values put back are offered to keep, and the code is not echoed: {result}"


def test_in_process_a_wrong_typed_code_restores_nothing_and_keeps_every_backup(sandbox, grown, monkeypatch):
    wrong = recovery_code_of_new_key(grown)
    before = sorted(grown.backups.iterdir())
    result, _ = restore_typing(sandbox, monkeypatch, wrong, *grown.paths())
    assert result.code == 1 and not grown.leftover() and sorted(grown.backups.iterdir()) == before, \
        f"a wrong typed code restores nothing and keeps every backup: {result}"
    assert re.search(r"^FAILED .*: the recovery code does not open [0-9a-f]{16}\.[^ ]*\.age$", result.output, re.M) \
        and "could not open" not in result.output, f"each file says the code does not open its backup: {result}"


def test_in_process_the_typed_code_puts_back_a_scrub_and_live_redaction_and_lists_their_values(
        sandbox, install, monkeypatch):
    install.transcript.parent.mkdir(parents=True)
    marked, scrubbed = sorted([token(), token()])
    store(install.transcript, live(install.transcript, f"export GITHUB_TOKEN={marked} and the rest\n"))
    with open(install.transcript, "a") as f:
        f.write(json.dumps({"m": f"token {scrubbed}"}) + "\n")
    sandbox.run("--apply", "--ended", SID)
    assert marked not in install.transcript.read_text() and scrubbed not in install.transcript.read_text()
    result, _ = restore_typing(sandbox, monkeypatch, install.code, install.transcript)
    text = install.transcript.read_text()
    assert result.code == 0 and marked in text and scrubbed in text and not install.ages(), \
        f"the typed code puts back both backups and removes them: {result}"
    assert "\nThe next sweep redacts these restored values again, unless you keep them:\n" \
           "    1  github-pat               ghp_...\n    2  github-pat               ghp_...\n" in result.output, \
        f"both values are offered to keep, under their rule: {result}"


def test_in_process_live_backups_the_typed_code_does_not_open_are_counted_and_kept(sandbox, install, monkeypatch):
    install.transcript.parent.mkdir(parents=True)
    for _ in range(2):
        store(install.transcript, live(install.transcript, f"export GITHUB_TOKEN={token()} and the rest\n"))
    before = install.ages()
    result, _ = restore_typing(sandbox, monkeypatch, recovery_code_of_new_key(install), install.transcript)
    assert result.code == 1 and len(before) == 2 and install.ages() == before \
        and "  2 live backup(s) cannot be opened with this key, and their markers stay\n" in result.output, \
        f"live backups a wrong code does not open are counted and kept: {result}"


def test_a_file_with_no_backup_a_restore_finds_nothing_to_put_back(sandbox, install):
    path, _ = install.secret_file("none.txt", "GITHUB_TOKEN=[redacted]\n")
    result = sandbox.run("--restore", str(path))
    assert result.code != 0 and "nothing to put back" in result.output, \
        f"a file with no backup: a restore finds nothing to put back: {result}"


def rekey_world(sandbox, install):
    """A backup made under the first key, one under a key the first does not open, and a new key in place."""
    recipients = sandbox.config / "backup-recipients.txt"
    first, first_original = install.secret_file("first.txt")
    sandbox.run("--apply", str(first))
    other_key, other_public = new_key(sandbox, "other.key")
    recipients.write_text(other_public)
    other, _ = install.secret_file("other.txt")
    sandbox.run("--apply", str(other))
    new, new_public = new_key(sandbox, "new.key")
    recipients.write_text(new_public)
    backups = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in install.backups.glob("*.age")}
    assert len(backups) == 2, f"one backup of each file: {backups}"
    return first, first_original, new, backups


def test_rekey_moves_the_backups_the_old_key_opens_onto_the_new_key(sandbox, install):
    first, first_original, new, before = rekey_world(sandbox, install)
    result = sandbox.run("--rekey", "--identity", str(install.key))
    assert result.code == 0 and "re-encrypted 1 backup(s)" in result.output and "left 1" in result.output, \
        f"--rekey re-encrypts the backup the old key opens and leaves the other: {result}"
    changed = [path for path, (data, _) in before.items() if path.read_bytes() != data]
    assert len(changed) == 1 and all(path.stat().st_mtime_ns == mtime for path, (_, mtime) in before.items()), \
        "one backup changed, and each keeps its time"
    assert not list(install.backups.glob(".*")), "no partial file is left"
    assert install.restore(first).code == 1, "the old key no longer opens it"
    result = install.restore(first, identity=new)
    assert result.code == 0 and first.read_text() == first_original, f"the new key opens it: {result}"


def test_rekey_at_a_terminal_asks_for_the_old_code(sandbox, install):
    first, first_original, new, _ = rekey_world(sandbox, install)
    result = at_terminal("--answer", "Old recovery code: ", install.code,
                         "--", sys.executable, str(REPO / "scrubscript.py"), "--rekey")
    assert result.code == 0 and "re-encrypted 1 backup(s)" in result.output and install.code not in result.output, \
        f"--rekey at a terminal asks for the old code and does not show it: {result}"
    assert install.restore(first, identity=new).code == 0, "the new key opens the moved backup"


def test_rekey_refuses_without_a_post_quantum_key_and_outside_a_terminal(sandbox, install):
    first, _ = install.secret_file("first.txt")
    sandbox.run("--apply", str(first))
    before = {path: path.read_bytes() for path in install.backups.glob("*.age")}
    no_code = sandbox.run("--rekey")
    classic = sandbox.root / "classic.key"
    subprocess.run(["age-keygen", "-pq=false", "-o", str(classic)], check=True, capture_output=True)
    (sandbox.config / "backup-recipients.txt").write_text(
        subprocess.run(["age-keygen", "-y", str(classic)], check=True, capture_output=True, text=True).stdout)
    no_key = sandbox.run("--rekey", "--identity", str(install.key))
    assert no_code.code != 0 and "run --rekey without --identity yourself, in a terminal" in no_code.output, \
        f"--rekey asks for the code only at a terminal: {no_code}"
    assert no_key.code != 0 and "--setup` first" in no_key.output, f"--rekey needs a post-quantum key: {no_key}"
    assert {path: path.read_bytes() for path in install.backups.glob("*.age")} == before, "and changes no backup"
