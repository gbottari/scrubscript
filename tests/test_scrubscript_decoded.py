"""Private keys on one JSONL line, where gitleaks' private-key rule matches between
markers that do not belong together. The keys are built at run time, for the reason the
tokens are.
"""

import json

import pytest
from scrubscript_support import BEGIN, END, key_lines


def tool_record(text):
    return {"type": "user", "message": {"content": [{"type": "tool_result", "content": text}]}}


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
