"""Keeping a restored value.

A restore lists the restored values by rule and first four characters and keeps only
those picked. The next sweep redacts a restored value that was not kept, with a new
backup, and leaves a kept one; --filter passes a kept value too. The kept list holds no
value, and removing an entry has the value redacted again.
"""

import collections
import hashlib
import json
import math
import os
import re
import stat
import sys

import pytest

from conftest import REPO, at_terminal, fresh_token, session_id

SID = session_id("11111111")
SCRIPT = str(REPO / "scrubscript.py")


def bits(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in collections.Counter(text).values())


def token():
    """A fresh GitHub token, redrawn until its entropy clears every rule's floor, so gitleaks always finds it."""
    while True:
        value = fresh_token()
        if bits(value[4:]) > 3.3:
            return value


def hex40():
    """A random hex value, redrawn until it and its first 32 characters clear the entropy
    gitleaks' generic rule asks for (3.5 bits a character), so every run finds them."""
    while True:
        value = hashlib.sha1(os.urandom(8)).hexdigest()
        if min(bits(value), bits(value[:32])) > 3.7:
            return value


def recovery_code(key):
    return next(line for line in key.read_text().splitlines() if line.startswith("AGE-SECRET-KEY-"))


def sweep(sandbox, *argv):
    """Run --sweep in-process."""
    return sandbox.run("--sweep", *argv)


def entry_for(value):
    return json.dumps({"rule": "generic-api-key", "starts": value[:4],
                       "sha256": hashlib.sha256(value.encode()).hexdigest()}) + "\n"


class Keep:
    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.key = sandbox.backups_on()
        self.code = recovery_code(self.key)
        self.state = sandbox.state.parent
        self.kept = sandbox.config / "kept.jsonl"
        self.token, self.hash = token(), hex40()
        self.transcript = sandbox.projects / "-x" / f"{SID}.jsonl"
        self.transcript.parent.mkdir()

    def entries(self):
        return [json.loads(line) for line in self.kept.read_text().splitlines() if not line.startswith("#")]

    def queued(self):
        folder = self.state / "restored"
        return list(folder.iterdir()) if folder.exists() else []

    def ages(self):
        return sorted((self.state / "backups").glob("*.age"))


@pytest.fixture
def keep(sandbox):
    return Keep(sandbox)


@pytest.fixture
def scrubbed(keep, sandbox):
    """A transcript holding a token and a build hash that the generic rule reads as a key, scrubbed."""
    keep.transcript.write_text(f'{{"m":"token {keep.token}"}}\n{{"m":"build_hash_key = {keep.hash}"}}\n')
    keep.scrub = sandbox.run("--apply", "--ended", SID)
    return keep


@pytest.fixture
def restored(scrubbed, sandbox):
    """The transcript restored at a terminal with the hash kept, while a sweep and a scrub of the session run.

    They run as one started by a session start could, and the way a sweep reaches a
    session that just ended: neither may redact the restored values before the choice
    is made.
    """
    during = sandbox.root / "during.out"
    scrubbed.during = during
    scrubbed.restore = at_terminal(
        "--answer", "Recovery code: ", scrubbed.code,
        "--run", "Keep which?", f"'{sys.executable}' '{SCRIPT}' --sweep",
        "--run", "Keep which?", f"'{sys.executable}' '{SCRIPT}' --apply --ended {SID} > '{during}' 2>&1",
        "--answer", "Keep which?", "1",
        "--", sys.executable, SCRIPT, "--restore", str(scrubbed.transcript))
    return scrubbed


def test_the_scrub_redacts_the_token_and_the_hash(scrubbed):
    text = scrubbed.transcript.read_text()
    assert scrubbed.token not in text and scrubbed.hash not in text, \
        f"the scrub redacts the token and the hash: {scrubbed.scrub}"


def test_a_restore_lists_each_value_by_rule_and_first_four_characters(restored):
    text = restored.transcript.read_text()
    assert re.search(rf"1  generic-api-key +{restored.hash[:4]}\.\.\.", restored.restore.output) \
        and re.search(r"2  github-pat +ghp_\.\.\.", restored.restore.output) \
        and restored.token in text and restored.hash in text, \
        f"a restore lists each value by rule and first four characters: {restored.restore}"
    assert re.search(r"SKIP .*a restore of it is in progress", restored.during.read_text()), \
        f"a scrub during the keep prompt leaves the file alone: {restored.during.read_text()}"
    assert restored.token not in restored.restore.output, "the restore prints no value"


def test_the_kept_list_holds_the_rule_four_characters_and_a_digest_and_is_private(restored):
    assert restored.entries() == [json.loads(entry_for(restored.hash))], \
        f"the kept list holds the rule, four characters and a digest: {restored.kept.read_text()}"
    assert restored.hash not in restored.kept.read_text(), "the kept list holds no value"
    assert stat.S_IMODE(restored.kept.stat().st_mode) == 0o600, "only the user can read the kept list"


def test_a_failed_scrub_keeps_the_restored_file_queued_and_the_next_sweep_redacts_the_token_again(restored, sandbox, monkeypatch):
    with monkeypatch.context() as patched:
        patched.setenv("SCRUBSCRIPT_GITLEAKS", str(sandbox.root / "no-gitleaks"))
        failed = sweep(sandbox)
    assert restored.token in restored.transcript.read_text() and restored.queued(), \
        f"a failed scrub of a restored file keeps it queued: {failed}"
    made = len(restored.ages())
    result = sweep(sandbox)
    text = restored.transcript.read_text()
    assert restored.token not in text and restored.hash in text and len(restored.ages()) > made \
        and not restored.queued(), \
        f"the next sweep redacts a restored token that was not kept, and leaves the kept hash: {result}"


def test_filter_passes_a_kept_value_and_redacts_it_once_its_entry_is_removed(restored, sandbox):
    result = sandbox.run("--filter", stdin=f"build_hash_key = {restored.hash}".encode())
    assert result.output.rstrip("\n") == f"build_hash_key = {restored.hash}", f"--filter passes a kept value: {result}"
    restored.kept.write_text("".join(l for l in restored.kept.read_text().splitlines(True) if l.startswith("#")))
    result = sandbox.run("--filter", stdin=f"build_hash_key = {restored.hash}".encode())
    assert result.output.rstrip("\n") == "build_hash_key = [redacted]", f"--filter redacts it once its entry is removed: {result}"
    sandbox.run("--apply", "--ended", SID)
    assert restored.hash not in restored.transcript.read_text(), "and so does the next scan of a file holding it"


def test_a_restore_without_a_terminal_keeps_nothing_and_says_the_values_go_at_the_next_sweep(keep, sandbox):
    path = sandbox.root / "own.txt"
    path.write_text(f"build_hash_key = {keep.hash}\n")
    sandbox.run("--apply", str(path))
    result = sandbox.run("--restore", "--identity", str(keep.key), str(path))
    assert "redacted again at the next sweep" in result.output \
        and (not keep.kept.exists() or not keep.entries()), \
        f"a restore without a terminal keeps nothing, and says the values go at the next sweep: {result}"


def test_a_kept_value_is_not_cut_into_by_a_shorter_finding_inside_it(keep, sandbox):
    # gitleaks also reports its first 32 characters, found in another field, which is
    # redacted there and only there.
    value = hex40()
    keep.kept.write_text(entry_for(value))
    line = f'{{"m":"build_hash_key = {value}", "n":"api_key={value[:32]}"}}'
    want = f'{{"m":"build_hash_key = {value}", "n":"api_key=[redacted]"}}'
    result = sandbox.run("--filter", stdin=line.encode())
    assert result.output.rstrip("\n") == want, \
        f"--filter leaves a kept value whole when a shorter finding lies inside it: {result}"
    path = sandbox.root / "inside.jsonl"
    path.write_text(line + "\n")
    result = sandbox.run("--apply", str(path))
    assert path.read_text().rstrip("\n") == want, f"and so does a scrub of a file: {path.read_text()} {result}"


def test_a_bare_copy_of_a_kept_value_is_left_whole_too(keep, sandbox):
    # gitleaks does not report a bare copy.
    value = hex40()
    keep.kept.write_text(entry_for(value))
    result = sandbox.run("--filter", stdin=f"commit {value} built\napi_key={value[:32]}".encode())
    assert result.output.rstrip("\n") == f"commit {value} built\napi_key=[redacted]", \
        f"a bare copy of a kept value is left whole too: {result}"


def test_a_kept_value_in_escaped_quotes_is_left_whole(keep, sandbox):
    # In double quotes inside a JSON string, where gitleaks reads it only once the
    # escapes are undone.
    value = hex40()
    keep.kept.write_text(entry_for(value))
    line = f'{{"m":"build_hash_key = \\"{value}\\""}}'
    result = sandbox.run("--filter", stdin=line.encode())
    path = sandbox.root / "quoted.jsonl"
    path.write_text(line + "\n")
    scrub = sandbox.run("--apply", str(path))
    assert result.output.rstrip("\n") == line and path.read_text().rstrip("\n") == line, \
        f"a kept value in escaped quotes is left whole: {result} {scrub}"


def test_a_restore_stopped_at_the_keep_prompt_clears_its_mark_and_queues_the_file(scrubbed, sandbox):
    path = sandbox.root / "stopped.jsonl"
    path.write_text(f'{{"m":"token {scrubbed.token}"}}\n')
    sandbox.run("--apply", str(path))
    at_terminal("--answer", "Recovery code: ", scrubbed.code, "--answer", "Keep which?", "\x03",
                "--", sys.executable, SCRIPT, "--restore", str(path))
    restoring = scrubbed.state / "restoring"
    assert scrubbed.token in path.read_text() and not (restoring.exists() and list(restoring.iterdir())) \
        and scrubbed.queued(), \
        f"a restore stopped at the keep prompt clears its mark and queues the file: {sorted(scrubbed.state.iterdir())}"
