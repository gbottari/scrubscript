"""Secrets found only once something is decoded. What the scan of decoded JSON strings
finds is redacted on its raw line in the form the line stores it; what it makes up, by
matching across lines no file holds together, is no finding at all. The keys are built
at run time, for the reason the tokens are.
"""

import json
import os

import pytest
from conftest import session_id
from scrubscript_support import BEGIN, END, OLD, key_lines

DASHES = "-" * 5
PK_BEGIN = DASHES + "BEGIN PRIVATE " + "KEY" + DASHES
PK_END = DASHES + "END PRIVATE " + "KEY" + DASHES


def tool_record(text):
    return {"type": "user", "message": {"content": [{"type": "tool_result", "content": text}]}}


def service_account(body):
    """A service-account file of the kind a test suite keeps, its key's body given."""
    return json.dumps({"type": "service_account", "project_id": "demo",
                       "private_key": PK_BEGIN + "\n" + body + "\n" + PK_END + "\n",
                       "client_email": "svc@demo.test"})


def two_placeholder_accounts():
    """Two fixtures whose keys are too short for the private-key rule, printed by a tool.

    Its lazy match, from the first BEGIN marker to the first KEY----- 64 characters on,
    runs past the first fixture's END to the second fixture's BEGIN. In the decoded view
    the lines between, which hold no quote, are a separator, so the view's match takes it
    in. gitleaks' global allowlist, (?i)^true|false|null$, drops a match holding "false"
    anywhere, so the raw scan, whose match holds the line with it, reports nothing.
    """
    return ("$ cat fixtures/one.json\n" + service_account("MIIEfakeBODY123") + "\n"
            "fixtures for the loader tests\n"
            "loaded with strict=false\n"
            "and with retries off\n"
            "$ cat fixtures/two.json\n" + service_account("MIIEotherBODY45") + "\n")


def test_a_view_match_that_runs_over_a_separator_is_no_finding(sandbox):
    """It is in no file, so it is not reported, counted, or left to pin its session."""
    sandbox.backups_on()
    sid = session_id("33333333")
    project = sandbox.projects / "-home-someone"
    project.mkdir()
    transcript = project / f"{sid}.jsonl"
    transcript.write_text(json.dumps(tool_record(two_placeholder_accounts())) + "\n")
    was = transcript.read_bytes()
    for path in (sandbox.projects, project, transcript):
        os.utime(path, (OLD, OLD))

    dry = sandbox.run(str(transcript))
    assert dry.code == 0 and dry.output == "no secrets found\n", f"a view match over a separator is no finding: {dry}"
    full = sandbox.run("--all", "--apply")
    state = json.loads(sandbox.state.read_text())
    message = f"--all --apply finds nothing and pins nothing: {full} {state}"
    assert full.code == 0 and "found only after decoding" not in full.output, message
    assert "0 left unfinished" in full.output and "no secrets found in 1 session" in full.output, message
    assert state["rescan"] == [] and transcript.read_bytes() == was, message


def test_a_key_in_the_same_kinds_of_string_is_still_redacted(sandbox, tmp_path):
    """A full key in a service-account file a tool printed, and one printed over line
    breaks beside a quote, each on a line of its own beside the placeholders."""
    sandbox.backups_on()
    body = key_lines()
    printed = '$ cat "deploy.key"\n' + "\n".join([BEGIN, *body, END]) + "\n$ echo done\n"
    path = tmp_path / "t.jsonl"
    path.write_text("".join(json.dumps(tool_record(text)) + "\n" for text in
                            [two_placeholder_accounts(), service_account("\n".join(body)), printed]))
    result = sandbox.run("--apply", str(path))
    again = sandbox.run(str(path))
    raw = path.read_text()
    message = f"a real key beside the placeholders is still redacted: {result} {again}"
    assert result.code == 0 and "redacted 2 secret(s)" in result.output, message
    assert "found only after decoding" not in result.output and again.output == "no secrets found\n", message
    assert not any(part in raw for part in body), message
    docs = [json.loads(line) for line in raw.splitlines()]
    assert docs[0] == tool_record(two_placeholder_accounts()), message
    assert json.loads(docs[1]["message"]["content"][0]["content"])["private_key"] == "[redacted]\n", message


@pytest.mark.xfail(strict=True, reason="the private-key rule's lazy match runs from a BEGIN marker named earlier "
                   "on the line to the real key's BEGIN marker, so it ends before the key's body, and nothing "
                   "matches the body and END marker left behind")
def test_a_key_after_its_begin_marker_is_named_on_the_same_line_is_redacted(sandbox, tmp_path):
    sandbox.backups_on()
    body = key_lines()
    text = ("A key file starts with `" + BEGIN + "` on a line of its own, and the one this service "
            "reads is below:\n" + "\n".join([BEGIN, *body, END]) + "\n")
    path = tmp_path / "t.jsonl"
    path.write_text(json.dumps(tool_record(text)) + "\n")
    sandbox.run("--apply", str(path))
    assert not any(part in path.read_text() for part in body), "a key is redacted after its marker is named"
