"""The marker live redaction leaves, [redacted:<id>].

A marker already in text is not a secret: filtering or scrubbing that text again leaves
it byte for byte, even when a rule's match runs through it, across a line break, or lands
on its id, and what stands around it in such a match is still redacted. Live redaction
writes one random marker per replaced span, and a restore replaces only a record's own
marker: never text that merely looks like its place, and never another value's marker.
"""

import base64
import hashlib
import importlib
import json
import os
import random
import re
import subprocess
from pathlib import Path

import pytest

import scrubscript
from conftest import fresh_token, session_id
from live_support import live, split, store

MARK = re.compile(r"\[redacted:[0-9a-f]{12}\]")


def hexed(n):
    return os.urandom(n).hex()


@pytest.fixture
def marker():
    return f"[redacted:{hexed(6)}]"


def filtered(sandbox, text):
    return sandbox.run("--filter", stdin=text.encode()).output


def test_a_marker_beside_a_new_secret_stays(sandbox, marker):
    out = filtered(sandbox, f"old {marker} new {fresh_token()}\n")
    assert out == f"old {marker} new [redacted]\n", f"a marker beside a new secret stays: {out}"


def test_a_marker_alone_as_a_keys_value_stays(sandbox, marker):
    out = filtered(sandbox, f"GITHUB_TOKEN={marker}\n")
    assert out == f"GITHUB_TOKEN={marker}\n", f"a marker alone as a key's value stays: {out}"


@pytest.fixture
def through_rules(sandbox):
    """Rules of the user's that match through a marker, or only its id."""
    (sandbox.config / "rules.toml").write_text(
        "[[rules]]\nid = \"fake-through\"\nregex = '''FAKEVALUE=(\\S{20,})'''\nsecretGroup = 1\n\n"
        "[[rules]]\nid = \"fake-id\"\nregex = '''redacted:([0-9a-f]{12})'''\nsecretGroup = 1\n")


def test_a_match_through_a_marker_redacts_each_side_and_keeps_it(sandbox, marker, through_rules):
    out = filtered(sandbox, f"FAKEVALUE={hexed(8)}{marker}{hexed(8)} end\n")
    assert out == f"FAKEVALUE=[redacted]{marker}[redacted] end\n", \
        f"a match through a marker redacts each side and keeps it: {out}"


def test_a_rule_that_matches_a_markers_id_leaves_it(sandbox, marker, through_rules):
    out = filtered(sandbox, f"only {marker} here\n")
    assert out == f"only {marker} here\n", f"a rule that matches a marker's id leaves it: {out}"


def test_a_key_spread_over_a_markers_line_is_redacted_and_the_marker_stays(sandbox, marker):
    def line():
        return base64.b64encode(os.urandom(48)).decode()

    lines = ["-----BEGIN " + "RSA PRIVATE KEY-----", line(), line(), marker, line(), line(),
             "-----END " + "RSA PRIVATE KEY-----"]
    result = sandbox.run("--filter", stdin=("\n".join(lines) + "\n").encode())
    out = result.output.splitlines()
    # A key line counts as left inside a longer output line too.
    left = [k for k in (lines[1], lines[2], lines[4], lines[5]) if any(k in printed for printed in out)]
    assert result.code == 0 and not left and marker in out, \
        f"a key spread over a marker's line is redacted, and the marker stays: exit {result.code}, {len(left)} lines left"


def test_a_scrub_redacts_the_token_and_leaves_the_marker(sandbox, marker):
    sid = session_id("55555555")
    project = sandbox.projects / "-x"
    project.mkdir()
    transcript = project / f"{sid}.jsonl"
    sandbox.backups_on()
    token = fresh_token()
    transcript.write_text(json.dumps({"type": "user", "message": {"content": f"GITHUB_TOKEN={marker} then {token}"}}) + "\n")
    result = sandbox.run("--apply", "--ended", sid)
    text = transcript.read_text()
    assert marker in text and token not in text, f"a scrub redacts the token and leaves the marker: {result}"


@pytest.fixture
def box(sandbox):
    """Backups on and a project folder; each case makes a session of its own, with its own backups."""
    sandbox.backups_on()
    sandbox.project = sandbox.projects / "-x"
    sandbox.project.mkdir()
    sandbox.backups = sandbox.state.parent / "backups"

    def new_session(n):
        sandbox.sid = session_id(f"{n:08d}")
        sandbox.transcript = sandbox.project / f"{sandbox.sid}.jsonl"
        sandbox.transcript.write_text("")

    def piece(text):
        """Filter the text as live redaction does, and store it as a message's text."""
        store(sandbox.transcript, live(sandbox.transcript, text))

    def said(text):
        """A line of the transcript as literal text, as a model's reply would hold it."""
        line = {"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}
        with open(sandbox.transcript, "a") as f:
            f.write(json.dumps(line, separators=(",", ":")) + "\n")

    def restored(key=None):
        return sandbox.run("--restore", "--identity", str(key or sandbox.key), str(sandbox.transcript))

    def line_has(n, text):
        return text in sandbox.transcript.read_text().splitlines()[n - 1]

    def no_unplaced():
        return not list(sandbox.backups.glob("*.unplaced"))

    sandbox.new_session, sandbox.piece, sandbox.said = new_session, piece, said
    sandbox.restored, sandbox.line_has, sandbox.no_unplaced = restored, line_has, no_unplaced
    return sandbox


def markers_in(path):
    return len(MARK.findall(path.read_text()))


def test_each_replaced_span_gets_a_marker_of_its_own(box):
    box.new_session(60)
    v = fresh_token()
    out = live(box.transcript, f"a {v} b {v} c\n")
    ids = set(MARK.findall(out))
    assert len(ids) == 2 and v not in out, f"each replaced span gets a marker of its own: {len(ids)}"


def test_two_values_in_identical_text_each_come_back_in_their_own_place(box):
    box.new_session(61)
    a, b = fresh_token(), fresh_token()
    box.piece(f"GITHUB_TOKEN={a}")
    box.piece(f"GITHUB_TOKEN={b}")
    result = box.restored()
    assert result.code == 0 and box.line_has(1, a) and box.line_has(2, b) and not box.line_has(1, b) \
        and not box.line_has(2, a) and box.no_unplaced(), \
        f"two values in identical text each come back in their own place: {result}"


def test_a_value_redacted_twice_comes_back_twice_exits_0_and_leaves_no_backup(box):
    box.new_session(62)
    v = fresh_token()
    box.piece(f"export GITHUB_TOKEN={v} and more")
    box.piece(f"export GITHUB_TOKEN={v} and more")
    result = box.restored()
    name = hashlib.sha256(str(box.transcript).encode()).hexdigest()[:16]
    assert result.code == 0 and box.line_has(1, v) and box.line_has(2, v) and box.no_unplaced() \
        and "SKIP" not in result.output and not list(box.backups.glob(f"{name}.live.*")), \
        f"a value redacted twice comes back twice, exits 0 and leaves no backup: {result}"


def test_text_that_only_looks_like_the_redacted_place_is_left_alone(box):
    # In the transcript and beside it.
    box.new_session(63)
    v = fresh_token()
    box.piece(f"export GITHUB_TOKEN={v}")
    box.said("I ran export GITHUB_TOKEN=[redacted] for you")
    other = box.transcript.with_suffix("") / "tool-results" / "other.txt"
    other.parent.mkdir(parents=True)
    other.write_text("export GITHUB_TOKEN=[redacted]\n")
    result = box.restored()
    assert result.code == 0 and box.line_has(1, v) and not box.line_has(2, v) \
        and box.line_has(2, "GITHUB_TOKEN=[redacted]") and v not in other.read_text(), \
        f"text that only looks like the place is left alone: {result}"


def test_a_literal_redacted_in_the_same_words_keeps_every_value_in_its_place(box):
    box.new_session(64)
    a, b, c = fresh_token(), fresh_token(), fresh_token()
    box.piece(f"GITHUB_TOKEN_A={a} GITHUB_TOKEN_B={b}")
    box.piece(f"GITHUB_TOKEN_A=[redacted] GITHUB_TOKEN_B={c}")
    result = box.restored()
    assert result.code == 0 and box.line_has(1, a) and box.line_has(1, b) \
        and box.line_has(2, "GITHUB_TOKEN_A=[redacted]") and box.line_has(2, c) \
        and not box.line_has(1, c) and not box.line_has(2, a) and not box.line_has(2, b) and box.no_unplaced(), \
        f"a literal [redacted] in the same words keeps every value in its place: {result}"


def test_after_a_second_setup_the_newer_key_puts_back_only_its_own_and_the_older_the_rest(box):
    box.new_session(65)
    recipients = box.config / "backup-recipients.txt"
    old_recipient = recipients.read_text()
    a, b = fresh_token(), fresh_token()
    box.piece(f"GITHUB_TOKEN={a}")
    newer = box.root / "newer.key"
    subprocess.run(["age-keygen", "-pq", "-o", str(newer)], check=True, capture_output=True)
    recipients.write_text(subprocess.run(["age-keygen", "-y", str(newer)], check=True, capture_output=True,
                                         text=True).stdout)
    box.piece(f"GITHUB_TOKEN={b}")
    recipients.write_text(old_recipient)
    result = box.restored(newer)
    assert result.code == 1 and not box.line_has(1, a) and not box.line_has(1, b) and box.line_has(2, b) \
        and markers_in(box.transcript) == 1, f"a key that opens one backup leaves the other's marker: {result}"
    result = box.restored()
    assert result.code == 0 and box.line_has(1, a) and box.line_has(2, b) and markers_in(box.transcript) == 0 \
        and box.no_unplaced(), f"and the older key then puts back the rest: {result}"


def test_two_records_with_one_id_and_different_values_are_refused_and_the_others_placed(box):
    box.new_session(66)
    shared, other = hexed(6), hexed(6)
    box.transcript.write_text(f'{{"m":"one [redacted:{shared}] two [redacted:{other}]"}}\n')
    importlib.reload(scrubscript)  # under this test's environment, as a run loads it

    def record(mark, was):
        return {"id": mark, "was": was, "secrets": [{"rule": "fake", "value": base64.b64encode(was.encode()).decode()}]}

    s = scrubscript
    s.seal(Path(box.transcript), [record(shared, "first-value-" + hexed(4))], s.LIVE)
    s.seal(Path(box.transcript), [record(shared, "second-value-" + hexed(4)), record(other, "third-value-" + hexed(4))], s.LIVE)
    result = box.restored()
    text = box.transcript.read_text()
    assert result.code == 1 and f"[redacted:{shared}]" in text and "first-value" not in text and "second-value" not in text \
        and "third-value" in text and "share an id" in result.output, \
        f"two records with one id and different values are refused, and the others placed: {result}"


def test_a_blob_holding_a_secret_becomes_one_marker_and_comes_back_whole(box):
    # A secret gitleaks finds only inside base64: the whole blob becomes one marker.
    box.new_session(67)
    blob = base64.b64encode(f"some words GITHUB_TOKEN={fresh_token()} more words here".encode()).decode()
    box.piece(f"before {blob} after")
    assert blob not in box.transcript.read_text() and markers_in(box.transcript) == 1, \
        f"a blob holding a secret becomes one marker: {markers_in(box.transcript)}"
    result = box.restored()
    assert result.code == 0 and box.line_has(1, f"before {blob} after"), f"and comes back whole: {result}"


def aws_key():
    return "AK" "IA" + "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))


def test_the_live_filter_names_each_marker_it_issued_with_its_own_rule(box):
    # For the hook's note to the model: a line per marker, the rule behind it alone, never the value.
    box.new_session(68)
    v, aws = fresh_token(), aws_key()
    result = split("--filter", "--live", str(box.transcript), stdin=f"GITHUB_TOKEN={v} AWS_ACCESS_KEY_ID={aws}\n".encode())
    first, second = [m[len("[redacted:"):-1] for m in MARK.findall(result.out.decode())]
    lines = result.err.splitlines()
    issued = {}
    for line in lines:
        issued.update(json.loads(line)["issued"])
    assert issued == {first: ["github-pat"], second: ["aws-access-token"]} and len(lines) == 2 \
        and v not in result.err and aws not in result.err, \
        f"the live filter names each marker it issued with its own rule: {result.err}"
    none = split("--filter", "--live", str(box.transcript), stdin=b"nothing to replace in this text\n")
    assert not none.err, f"and says nothing when it issued none: {none.err}"


def test_a_base64_run_beside_a_literal_secret_names_its_own_rule(box):
    box.new_session(68)
    blob = base64.b64encode(f"some words AWS_ACCESS_KEY_ID={aws_key()} more words here".encode()).decode()
    result = split("--filter", "--live", str(box.transcript), stdin=f"GITHUB_TOKEN={fresh_token()} then {blob}\n".encode())
    rules = sorted(tuple(r) for line in result.err.splitlines() for r in json.loads(line)["issued"].values())
    assert rules == [("aws-access-token",), ("github-pat",)], \
        f"a base64 run beside a literal secret names its own rule: {result.err}"


def test_a_marker_sent_out_in_a_tool_call_is_logged_without_the_marker(box):
    box.new_session(68)
    result = split("--filter", "--live", str(box.transcript), stdin=f"GITHUB_TOKEN={fresh_token()}\n".encode())
    ident = MARK.findall(result.out.decode())[0][len("[redacted:"):-1]
    box.hook_log.write_text("")
    sent = box.run("--marker-sent", "Bash", "--live", str(box.transcript), ident)
    log = box.hook_log.read_text()
    assert f"MarkerSent Bash session={box.sid}: 1 issued marker ({ident})" in log and "[redacted:" not in log, \
        f"a marker sent out in a tool call is logged: {log} {sent}"
