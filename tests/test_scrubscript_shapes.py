"""Secrets whose byte-level replace would break the JSON or that no one line holds: each
is redacted, every line, record or document still parses, and nothing else changes.
The JWT and the private keys are built at run time, for the reason the tokens are.
"""

import base64
import json
import os
import random
import re
import shutil
import string

import conftest
from conftest import fresh_token
from scrubscript_support import AWS, BEGIN, END, key_lines, run_split, script


def b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def test_escape_splitting_straddling_and_base64_secrets_are_redacted(sandbox, tmp_path):
    sandbox.backups_on()
    token = fresh_token()
    signature = base64.urlsafe_b64encode(b"CurbedSignatureTestOnly123456").rstrip(b"=").decode()
    jwt = ".".join([b64url({"alg": "HS256", "typ": "JWT"}), b64url({"sub": "user-3f9a2c", "iat": 1700000000}),
                    signature])
    body = base64.b64encode(bytes(range(7, 70))).decode()
    pem = BEGIN + "\n" + body + "\n" + END
    blob = base64.b64encode(("# deploy env\nexport AWS_ACCESS_KEY_ID=" + AWS
                             + "\nexport REGION=us-west-2\n").encode()).decode()
    lines = [
        {"m": "curl -H \"Authorization: Bearer " + jwt + "\" https://x"},  # jwt swallows the \ of \"
        {"m": json.dumps({"stdout": pem})},                                 # key escaped twice
        {"a": BEGIN, "b": body + END},                                      # match spans two strings
        {"m": "base64 of deploy.env: " + blob + " end"},                    # found only by decoding
        {"m": "token " + token},
    ]
    path = tmp_path / "shapes" / "t.jsonl"
    path.parent.mkdir()
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))
    result = sandbox.run("--apply", str(path))
    raw = path.read_text()
    message = f"escape-splitting, straddling and base64 secrets redacted, JSON intact: {result}"
    docs = [json.loads(line) for line in raw.splitlines()]
    for leak in (jwt[:20], body[:20], AWS, token):
        assert leak not in raw, message
    assert docs[0]["m"] == 'curl -H "Authorization: Bearer [redacted]" https://x', message
    assert set(docs[2]) == {"a", "b"}, message
    found = re.search(r"[A-Za-z0-9+/=]{24,}", docs[3]["m"]).group(0)
    assert b"AWS_ACCESS_KEY_ID=[redacted]\nexport REGION" in base64.b64decode(found), f"base64 not re-encoded: {message}"
    assert docs[4]["m"] == "token [redacted]", message


def test_a_key_over_line_breaks_is_redacted_in_a_plain_file_and_across_jsonl_records(sandbox, tmp_path):
    """A private key printed the way it is written runs over line breaks, so no one line
    holds the match. In a plain file the match is replaced as one piece; in JSONL each
    record's part is cut where it lies, and every record still parses."""
    sandbox.backups_on()
    body = key_lines()
    plain, records = tmp_path / "key.txt", tmp_path / "records.jsonl"
    plain.write_text("$ cat deploy.key\n" + "\n".join([BEGIN, *body, END]) + "\n$ echo done\n")
    records.write_text("".join(json.dumps({"m": part}) + "\n" for part in ["before", BEGIN, *body, END, "after"]))
    applied = sandbox.run("--apply", str(plain), str(records))
    again = sandbox.run(str(plain), str(records))
    message = ("a key that runs over line breaks is redacted, in a plain file and across JSONL records: "
               f"{applied} {again}")
    assert "no secrets found" in again.output, message
    for part in body:
        assert part not in plain.read_text() and part not in records.read_text(), f"a line of the key is left: {message}"
    assert plain.read_text() == "$ cat deploy.key\n[redacted]\n$ echo done\n", message
    docs = [json.loads(line) for line in records.read_text().splitlines()]
    assert docs[0] == {"m": "before"} and docs[-1] == {"m": "after"} and len(docs) == 7, message


def test_a_json_document_over_many_lines_is_redacted_and_still_parses(sandbox, tmp_path):
    """A JSON file can be one document over many lines, as Gemini CLI writes its chats, so
    no line parses alone. Its secrets are redacted, one in a string value and a key whose
    lines are entries of an array."""
    sandbox.backups_on()
    token = fresh_token()
    doc = {"sessionId": "x", "messages": [{"type": "user", "content": "export GITHUB_TOKEN=" + token},
                                          {"type": "gemini", "content": "ok", "lines": [BEGIN, *key_lines(), END]}]}
    path = tmp_path / "chat.json"
    path.write_text(json.dumps(doc, indent=2))
    result = sandbox.run("--apply", str(path))
    message = f"a JSON document over many lines is redacted and still parses: {result}"
    assert token not in path.read_text(), message
    doc = json.loads(path.read_text())
    assert doc["messages"][0]["content"] == "export GITHUB_TOKEN=[redacted]", message
    assert doc["messages"][1]["content"] == "ok" and len(doc["messages"][1]["lines"]) == 5, message
    assert not any("BEGIN RSA" in line or len(line) > 40 for line in doc["messages"][1]["lines"][1:-1]), message


def test_lines_that_no_longer_hold_a_reported_match_are_left_alone():
    """The lines are cut by the line number gitleaks gave, so they must still hold the match."""
    pieces = [b"BEGIN", b"body", b"END"]
    redact_spanning = conftest.scrubscript.redact_spanning
    assert redact_spanning([b"x BEGIN\n", b"body\n", b"END y\n"], pieces, False) == [b"x [redacted] y\n"]
    assert redact_spanning([b"x BEGIN\n", b"other\n", b"END y\n"], pieces, False) is None, \
        "lines that no longer hold a reported match are left alone"


def record(text):
    return {"type": "user", "message": {"content": [{"type": "tool_result", "content": text}]}}


# A double-quoted value that only generic-api-key finds: in a transcript its quotes are
# stored as \", once for text a tool printed and twice for a transcript quoted inside
# another, as a subagent's is.
FORMS = [lambda v: 'DEPLOY_API_KEY = "%s"' % v, lambda v: 'export DEPLOY_API_KEY="%s"' % v,
         lambda v: 'deploy_api_key: "%s"' % v, lambda v: json.dumps({"deploy_api_key": v})]


def test_a_double_quoted_generic_secret_inside_json_strings_is_redacted(sandbox, tmp_path, monkeypatch):
    """Escaped once or twice, by a scrub of a .jsonl and of a .json file and by --filter
    with and without --json, and nothing else on its line changes; and by a gitleaks with
    no --max-decode-depth."""
    sandbox.backups_on()
    pick = random.Random(os.urandom(8))
    values = []

    # Letters and digits by turns: generic-api-key passes over a value holding a stopword
    # such as "info", which one random value in a hundred does.
    def value():
        values.append("".join(pick.choice(string.ascii_letters) + pick.choice(string.digits) for _ in range(20)))
        return values[-1]

    lines = [record("$ cat deploy.conf\n" + form(value()) + "\nok\n") for form in FORMS]
    lines += [record(json.dumps(record(form(value())))) for form in FORMS[:2]]
    jsonl, doc = tmp_path / "t.jsonl", tmp_path / "doc.json"
    jsonl.write_text("".join(json.dumps(line) + "\n" for line in lines))
    doc.write_text(json.dumps({"messages": [record(FORMS[0](value())),
                                            record(json.dumps(record(FORMS[2](value()))))]}, indent=2))
    filters = [json.dumps(record(form(value()))) + "\n" for form in FORMS]
    was = {path: path.read_text() for path in (jsonl, doc)}

    def expected(text):
        for v in values:
            text = text.replace(v, "[redacted]")
        return text

    dry = sandbox.run(str(jsonl), str(doc))
    assert "would redact 6 secret(s)" in dry.output and "would redact 2 secret(s)" in dry.output, f"dry run: {dry}"
    applied = sandbox.run("--apply", str(jsonl), str(doc))
    for path in (jsonl, doc):
        now = path.read_text()
        assert now != was[path] and now == expected(was[path]), f"{path.name} not redacted to the byte: {applied}"
    for line in jsonl.read_text().splitlines():
        json.loads(line)
    json.loads(doc.read_text())
    for given in filters:
        for flags in (["--filter"], ["--filter", "--json"]):
            result = sandbox.run(*flags, stdin=given.encode())
            assert result.output != given and result.output == expected(given), f"{' '.join(flags)}: {result}"

    # gitleaks 8.19.1, the oldest that scans a folder, has no --max-decode-depth.
    old = script(tmp_path / "gitleaks-8.19.1",
                 '#!/bin/sh\nfor a in "$@"; do [ "$a" = --max-decode-depth ] && '
                 '{ echo "Error: unknown flag: --max-decode-depth" >&2; exit 1; }; done\n'
                 f'exec "{shutil.which("gitleaks")}" "$@"\n')
    new = sandbox.run("--filter", stdin=filters[0].encode())
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(old))
    result = sandbox.run("--filter", stdin=filters[0].encode())
    assert result.output == new.output, f"and by a gitleaks with no --max-decode-depth: {result}"


def test_inside_json_a_value_is_found_across_lines_only_where_a_plain_scan_finds_it(sandbox):
    """generic-api-key matches over a line break, between a name at the end of one line
    and a quoted value at the start of the next. Decoded strings are scanned as the plain
    text they stand for, so a value is found inside JSON exactly where a plain scan of each
    string finds it: not between lines another line stands between, nor across two
    strings, and still from a name on a line of its own with no quote."""
    pick = random.Random(os.urandom(8))
    w = "".join(pick.choice(string.ascii_letters) + pick.choice(string.digits) for _ in range(10))

    def found(text):
        result = run_split("--filter", stdin=text.encode())
        assert result.code == 0, result
        return w not in result.out

    def records(*texts):
        return json.dumps({"type": "user", "message": {"content": [
            {"type": "tool_result", "content": t} for t in texts]}}) + "\n"

    asks = 'the "admin" console asks for the password:'
    cases = [  # (the strings, whether a plain scan of them finds w)
        (['see "docs" for the api_key:\nthis line has no quote and stands between the two\n"%s" is the widget\n' % w],
         False),
        # The middle line is too far from a quote to be scanned decoded.
        (['"a" opens it\nthe api_key:\nno quote stands here\n%s is next\n"b" closes it\n' % w], False),
        ([asks, '"%s" was created in the registry\n' % w], False),
        ([asks, 'the registry answered\n"%s" was created\n' % w], False),
        ([asks + '\n"%s" was created in the registry\n' % w], True),
        (['api_key:\n "%s"\n' % w], True),
    ]
    wrong = []
    for texts, plain in cases:
        if any(found(t) for t in texts if w in t) != plain:
            wrong.append("plain scan changed: %r" % texts)
        if found(records(*texts)) != plain:
            wrong.append("inside JSON %s: %r" % ("missed" if plain else "found", texts))
    assert not wrong, "inside JSON a value is found across lines only where a plain scan finds it:\n" \
        + "\n".join(wrong).replace(w, "<w>")
