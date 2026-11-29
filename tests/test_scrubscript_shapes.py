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
from live_support import live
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


def scrub_one_record(sandbox, tmp_path, text):
    """Scrub a JSONL file holding one record with text as its message; the message after."""
    if sandbox.key is None:
        sandbox.backups_on()
    path = tmp_path / "blob" / "t.jsonl"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"m": text}) + "\n")
    result = sandbox.run("--apply", str(path))
    assert result.code == 0, str(result)
    return json.loads(path.read_text())["m"]


def wrapped(encoded, width=76):
    return "\n".join(encoded[i:i + width] for i in range(0, len(encoded), width))


def test_a_wrapped_base64_blob_is_redacted_at_its_wrap_width_and_a_live_restore_gives_it_back(sandbox, tmp_path):
    """Inside a JSON string a wrapped blob's line breaks are \\n escapes, so the run is one
    piece of the raw line. gitleaks decodes the first chunk alone, so the token is in it.
    Where a word stands before the first break it reads as a chunk too, and gitleaks finds
    the token in a flat copy further on."""
    sandbox.backups_on()
    token = fresh_token()
    # gitleaks reads a decoded run only when it is printable text. A length divisible by
    # three leaves no padding, so the run goes on to take the \n after its last chunk.
    # Six chunks and two, so a wrong step through them or a wrong count of them shows,
    # and six that end in padding, which the blob keeps.
    head = f"t={token}\n".encode()
    payloads = [head + b"export REGION=us-west-2\n" * n + tail for n, tail in ((11, b"# "), (2, b"# "), (11, b""))]
    for payload in payloads:
        encoded = base64.b64encode(payload).decode()
        redacted = payload.replace(token.encode(), b"[redacted]")
        for before, after in (("", "\nend"), ("begin\n", "\nend, flat: " + encoded)):
            now = scrub_one_record(sandbox, tmp_path, before + wrapped(encoded) + after)
            lines = now.split("\n")
            chunks = lines[1:-1] if before else lines[:-1]
            assert "\n".join(chunks) == wrapped(base64.b64encode(redacted).decode()), \
                f"a wrapped blob is decoded, redacted and encoded again at its wrap width: {[len(c) for c in chunks]}"
            assert lines[0] == before.strip() or not before, f"the word before the blob stays: {now!r}"

    # Live, the run is one span: its marker stands for the whole wrapped run.
    transcript = sandbox.projects / "-x" / f"{conftest.session_id('12121212')}.jsonl"
    transcript.parent.mkdir()
    encoded = base64.b64encode(payloads[0]).decode()
    marker = r"\[redacted:[0-9a-f]{12}\]"
    for text, shape in ((wrapped(encoded) + "\nend", f"{marker}\nend"),
                        ("begin\n" + wrapped(encoded) + "\nend, flat: " + encoded, f"begin\n{marker}\nend, flat: {marker}")):
        record = {"stdout": text}
        piece = live(transcript, json.dumps(record, separators=(",", ":")), as_json=True)
        assert re.fullmatch(shape, json.loads(piece)["stdout"]), f"live redaction replaces the wrapped run: {piece}"
        transcript.write_text(json.dumps({"type": "user", "toolUseResult": json.loads(piece)},
                                         separators=(",", ":")) + "\n")
        result = sandbox.run("--restore", "--identity", str(sandbox.key), str(transcript))
        assert json.loads(transcript.read_text())["toolUseResult"] == record, \
            f"and a live restore gives back the original bytes: {result}"


def test_a_urlsafe_base64_blob_is_redacted_in_its_own_alphabet(sandbox, tmp_path):
    token = fresh_token()
    # Printable, as gitleaks wants a decoded run, and encoding to _ or - in the urlsafe
    # alphabet, / or + in the standard one: the prefix is 63 bytes, so "ab?" and "ab>"
    # are groups of three whose last six bits are 63 and 62. Either one alone says urlsafe.
    for tail, shows in ((b"ab?ab>", "-_"), (b"ab>", "-"), (b"ab?", "_")):
        payload = f"export GITHUB_TOKEN={token}\n# ".encode() + tail
        encoded = base64.urlsafe_b64encode(payload).decode()
        assert {c for c in "-_" if c in encoded} == set(shows)
        now = scrub_one_record(sandbox, tmp_path, "blob " + encoded + " end")
        blob = now[len("blob "):-len(" end")]
        assert "+" not in blob and "/" not in blob and \
            base64.urlsafe_b64decode(blob + "=" * (-len(blob) % 4)) == payload.replace(token.encode(), b"[redacted]"), \
            f"a urlsafe blob is decoded and encoded again urlsafe: {now!r}"


def test_an_unpadded_base64_blob_is_redacted_and_stays_unpadded(sandbox, tmp_path):
    token = fresh_token()
    for extra in (b"", b"a"):  # 61 and 62 bytes: an encoding of length 2 and 3 modulo 4, without its =
        payload = f"export GITHUB_TOKEN={token}\n".encode() + extra
        encoded = base64.b64encode(payload).decode().rstrip("=")
        assert len(encoded) % 4 in (2, 3)
        now = scrub_one_record(sandbox, tmp_path, "blob " + encoded + " end")
        blob = now[len("blob "):-len(" end")]
        assert "=" not in blob and \
            base64.b64decode(blob + "=" * (-len(blob) % 4)) == payload.replace(token.encode(), b"[redacted]"), \
            f"an unpadded blob is redacted and stays unpadded: {now!r}"


def test_of_two_secrets_in_a_blob_one_inside_the_other_the_longer_goes_whole(sandbox, tmp_path):
    """The longer starts with a byte that sorts before the shorter, so only an order by length replaces it first."""
    (sandbox.config / "rules.toml").write_text("[[rules]]\nid = \"auth-pair\"\nregex = '''AUTH=ghp_[A-Za-z0-9]{36}'''\n")
    token = fresh_token()
    payload = f"export AUTH={token}\nexport REGION=us-west-2\n".encode()
    now = scrub_one_record(sandbox, tmp_path, "blob " + base64.b64encode(payload).decode() + " end")
    decoded = base64.b64decode(now[len("blob "):-len(" end")])
    assert decoded == b"export [redacted]\nexport REGION=us-west-2\n", \
        f"of two secrets one inside the other, the longer goes whole: {decoded!r}"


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


def test_a_key_over_jsonl_records_leaves_each_record_its_own_text_and_no_byte_of_the_key(sandbox, tmp_path):
    sandbox.backups_on()
    records = tmp_path / "records.jsonl"
    records.write_text("".join(json.dumps({"m": part}) + "\n" for part in ["$ cat key " + BEGIN, *key_lines(), END]))
    result = sandbox.run("--apply", str(records))
    docs = [json.loads(line) for line in records.read_text().splitlines()]
    assert docs == [{"m": "$ cat key [redacted]"}] + [{"m": "[redacted]"}] * 4, \
        f"each record keeps its own text and loses every byte of the key: {docs} {result}"


def test_a_key_straddling_two_strings_far_into_a_line_leaves_the_keys_alone(sandbox, tmp_path):
    """An object key is told by the colon after it, wherever in the line it ends."""
    sandbox.backups_on()
    body = base64.b64encode(bytes(range(7, 70))).decode()
    path = tmp_path / "t.jsonl"
    path.write_text(json.dumps({"pad": "x" * 80, "a": BEGIN, "b": body + END}) + "\n")
    result = sandbox.run("--apply", str(path))
    doc = json.loads(path.read_text())
    assert set(doc) == {"pad", "a", "b"} and body[:20] not in path.read_text(), \
        f"a key past byte 64 of a line is still left alone: {doc} {result}"


def test_a_key_with_crlf_or_lf_line_ends_is_redacted_in_a_plain_file(sandbox, tmp_path):
    """With CRLF each line of the match holds its \\r. A body line may end in any base64 letter."""
    sandbox.backups_on()
    body = key_lines()
    body[1] = body[1][:-1] + "X"
    for eol in ("\r\n", "\n"):
        path = tmp_path / "key.txt"
        path.write_bytes(("$ cat deploy.key" + eol + eol.join([BEGIN, *body, END]) + eol + "$ echo done" + eol).encode())
        result = sandbox.run("--apply", str(path))
        text = path.read_bytes().decode()
        assert text == f"$ cat deploy.key{eol}[redacted]{eol}$ echo done{eol}", \
            f"a key with {eol!r} line ends is redacted: {text!r} {result}"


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
    assert redact_spanning([b"x OTHER\n", b"body\n", b"END y\n"], pieces, False) is None, \
        "a first line that no longer holds the match's start is left alone"
    # One line holds both ends of a two-line match: it is not the block the match was in.
    assert redact_spanning([b"KEY\n"], [b"KEY", b"KEY"], False) is None, \
        "a block with fewer lines than the match is left alone"


def test_a_cut_is_widened_so_no_json_escape_is_split():
    """A cut from the n of one \\n to the backslash of the next takes both escapes whole."""
    scrubscript = conftest.scrubscript
    line = b'{"m": "ab\\ncd\\nef"}'
    first_n, second_backslash = line.index(b"n", line.index(b"\\")), line.rindex(b"\\")
    assert scrubscript.cut_spans(line, [(first_n, second_backslash + 1)]) == b'{"m": "ab[redacted]ef"}'
    escaped_at = scrubscript.escaped_at
    cases = [(b"a\\nb", 2, True), (b"a\\\\nb", 3, False), (b"\\\\\\n", 3, True), (b"\\n", 0, False),
             (b"a]nb", 2, False), (b"abnb", 2, False)]
    assert [escaped_at(text, i) for text, i, _ in cases] == [want for _, _, want in cases], \
        "escaped_at counts the backslashes right before the byte"


def test_cuts_in_one_value_merge_and_a_span_that_only_touches_a_string_cuts_nothing_there():
    cut_spans = conftest.scrubscript.cut_spans
    line = b'{"m": "0123456789ABCDEF"}'
    v = line.index(b"0")
    assert cut_spans(line, [(v + 2, v + 6), (v + 4, v + 9)]) == b'{"m": "01[redacted]9ABCDEF"}', "overlapping cuts merge"
    assert cut_spans(line, [(v + 2, v + 5), (v + 5, v + 8)]) == b'{"m": "01[redacted]89ABCDEF"}', "touching cuts merge"
    two = b'{"a": "xxxx", "b": "yyyy"}'
    x, y = two.index(b"x"), two.index(b"y")
    assert cut_spans(two, [(x, y)]) == b'{"a": "[redacted]", "b": "yyyy"}', \
        "a span that ends where the next string's text begins cuts nothing from it"
    assert cut_spans(two, [(0, 1), (x, x + 4)]) == b'{"a": "[redacted]", "b": "yyyy"}', \
        "a span that misses a string does not stop the next span from cutting it"


def test_crosses_strings_reads_an_unescaped_quote():
    crosses_strings = conftest.scrubscript.crosses_strings
    cases = [(b'ab\\"cd', False), (b'ab\\\\"cd', True), (b'"ab', True), (b'a"b', True), (b"abcd", False)]
    assert [crosses_strings(text) for text, _ in cases] == [want for _, want in cases], \
        "a quote crosses strings unless an odd run of backslashes escapes it"


def test_the_decoded_view_finds_its_lines_strings_and_forms():
    scrubscript = conftest.scrubscript
    assert scrubscript.near_quotes([b"a", b'"q"', b"", b"", b"c", b"d"]) == [0, 1, 2, 3, 4], \
        "a quoted line is scanned with its neighbours out to the nearest line that is not blank"
    line = json.dumps({"a": "plain", "b": json.dumps({"c": json.dumps({"d": 'x "y"'})})}).encode()
    assert [depth for depth, _ in scrubscript.unescaped(line)] == [1, 2, 3] \
        and list(scrubscript.unescaped(line))[-1] == (3, b'x "y"'), \
        "each string holding an escaped quote is decoded, past one that holds none, a level at a time"
    assert list(scrubscript.unescaped(b'["bad \\q \\"x\\"", "ok \\"y\\""]')) == [(1, b'ok "y"')], \
        "a string that does not decode is passed over, and the rest of the line still read"
    assert scrubscript.stored_forms('é"x', 1) == ['é\\"x'.encode(), b'\\u00e9\\"x'], \
        "a secret is looked for as Claude Code stores it, and ASCII-escaped"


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
    # Letters and digits by turns, so no stopword forms, and none twice: with repeats a
    # value this short falls under the rule's entropy floor in about one draw in fifty.
    w = "".join(a + d for a, d in zip(pick.sample(string.ascii_letters, 10), pick.sample(string.digits, 10)))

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
