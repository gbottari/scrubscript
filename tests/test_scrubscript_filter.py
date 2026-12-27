"""--filter redacts text on its way into a transcript: standard input comes out with each
secret replaced and every other byte as it was, a line that is JSON stays JSON, a key
over several lines goes as one piece, and text with no secret comes out untouched. Also
which shapes the stock rules leave alone: Airtable's ids and PostHog's project key; and the
secrets they miss: a post-quantum age key.
"""

import base64
import json
import re
import secrets
import string
import subprocess

from conftest import fresh_token
from scrubscript_support import BEGIN, END, key_lines, run_split, script


def b62(n):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def test_filter_redacts_standard_input_and_changes_nothing_else(sandbox):
    key1, key3 = fresh_token(), fresh_token()
    plain = "$ cat deploy.key\n" + "\n".join([BEGIN, *key_lines(), END]) + "\n$ echo done\n"
    cases = [
        (f"export GITHUB_TOKEN={key1}\nnext line", "export GITHUB_TOKEN=[redacted]\nnext line"),
        (f'{{"stdout":"token {key3}\\n","stderr":""}}\n', '{"stdout":"token [redacted]\\n","stderr":""}\n'),
        ("nothing to see\r\n\n  here\n", "nothing to see\r\n\n  here\n"),
        (plain, "$ cat deploy.key\n[redacted]\n$ echo done\n"),
    ]
    for given, expected in cases:
        result = run_split("--filter", stdin=given.encode())
        assert result.out == expected, f"--filter redacts standard input and changes nothing else: {result}"


def test_filter_redacts_a_secret_only_base64_holds_on_a_later_line(sandbox):
    """gitleaks numbers the line it found the secret on, so the text must be cut into lines as it numbers them."""
    token = fresh_token()
    blob = base64.b64encode(f"export GITHUB_TOKEN={token}\nexport REGION=us-west-2\n".encode()).decode()
    result = run_split("--filter", stdin=f"first line\nbase64 of deploy.env: {blob} end\n".encode())
    found = re.search(r"[A-Za-z0-9+/=]{24,}", result.out)
    decoded = base64.b64decode(found.group(0)) if found else b""
    assert result.code == 0 and result.out.startswith("first line\nbase64 of deploy.env: ") \
        and b"GITHUB_TOKEN=[redacted]\nexport REGION" in decoded and token.encode() not in decoded, \
        f"--filter redacts a secret only base64 holds, on a later line: {result}"


def test_filter_fails_and_prints_nothing_when_a_secret_cannot_be_cut_cleanly(sandbox):
    """A token that is an object key stays when a key across two strings makes the line be cut per string value."""
    body = base64.b64encode(bytes(range(7, 70))).decode()
    given = json.dumps({fresh_token(): 1, "a": BEGIN, "b": body + END}) + "\n"
    result = run_split("--filter", stdin=given.encode())
    assert result.code != 0 and result.out == "" and "could not be redacted cleanly" in result.err, \
        f"--filter fails, and prints nothing, when a secret cannot be cut cleanly: {result}"


def test_filter_prints_nothing_when_it_cannot_scan(sandbox, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(sandbox.root / "no-gitleaks"))
    result = run_split("--filter", stdin=f"token {fresh_token()}".encode())
    assert result.code != 0 and result.out == "", f"--filter prints nothing when it cannot scan: {result}"


def test_filter_says_a_gitleaks_is_too_old_and_prints_nothing(sandbox, monkeypatch):
    """A gitleaks older than 8.19 has neither the dir nor the stdin command; this stands for one."""
    old = script(sandbox.root / "old-gitleaks",
                 '#!/bin/sh\necho "Error: unknown command \\"$1\\" for \\"gitleaks\\"" >&2\nexit 1\n')
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(old))
    result = run_split("--filter", stdin=f"token {fresh_token()}".encode())
    assert result.code == 4 and result.out == "" and "is older than 8.19.1" in result.err, \
        f"--filter says a gitleaks is too old, and prints nothing: {result}"


def test_airtable_ids_are_left_alone_and_its_key_still_redacted(sandbox):
    """Airtable's object ids are names, not keys, and its legacy API key has the same shape."""
    body = "Q7rTz2KpW9mXaB"
    given = f'{{"key": "fld{body}"}}\nAIRTABLE_BASE=app{body}\nairtable key: key{body}\n'
    result = run_split("--filter", stdin=given.encode())
    assert f'"key": "fld{body}"' in result.out and f"AIRTABLE_BASE=app{body}" in result.out \
        and "airtable key: [redacted]" in result.out, f"Airtable ids left alone, its key still redacted: {result}"


def test_a_word_as_long_as_an_airtable_key_is_left_alone_after_airtable(sandbox):
    """Any 17 letters or digits after "airtable" read as a key when the rule does not ask for the "key" prefix.
    Each word is split because the stock gitleaks rule, which CI runs over this file, takes it for a key."""
    for given in ('"dataSourceType":"airtableSharedView","external' 'SourceKey":"abc123"\n',
                  "airtable: misunder" "standings\n"):
        result = run_split("--filter", stdin=given.encode())
        assert result.out == given, f"a 17-letter word after airtable is left alone: {result}"


def test_a_legacy_airtable_key_is_redacted_with_and_without_digits(sandbox):
    """Each in a text of its own, since a value found once is replaced everywhere. No other
    rule takes the key with no digit: generic-api-key passes over a value of letters only."""
    for key in ("keyQ7rTz2KpW9mXaB", "keyQvrTzNKpWdmXaB"):
        for before, after in (("airtable key: ", "\n"), ('{"airtableApiKey":"', '"}\n')):
            result = run_split("--filter", stdin=f"{before}{key}{after}".encode())
            assert result.out == f"{before}[redacted]{after}", f"a legacy Airtable key is redacted: {result}"


def test_a_posthog_personal_key_is_redacted_and_a_project_key_left_alone(sandbox):
    """A PostHog personal key as an MCP server's config holds it: behind "Bearer ", and
    alone inside a transcript's JSON. Each in a text of its own, since a value found once
    is replaced everywhere. PostHog issues a personal key with 48 or 49 characters after
    the prefix; a shorter one must match too. A project key of the same shape is public."""
    bearer, alone, older = "ph" "x_" + b62(48), "ph" "x_" + b62(49), "ph" "x_" + b62(43)
    project = "ph" "c_" + b62(44)
    config = (f'[mcp_servers.posthog.env]\nPOSTHOG_AUTH_HEADER = "Bearer {bearer}"\n'
              f'POSTHOG_OLD_HEADER = "Bearer {older}"\nPOSTHOG_PROJECT_KEY = "{project}"\n')
    result = run_split("--filter", stdin=config.encode())
    in_json = run_split("--filter", stdin=(json.dumps(
        {"content": f'[env]\nPOSTHOG_PERSONAL_KEY = "{alone}"\n'}) + "\n").encode())
    message = "a PostHog personal key redacted behind Bearer and in JSON, a project key left alone"
    assert 'POSTHOG_AUTH_HEADER = "Bearer [redacted]"' in result.out, f"{message}: behind Bearer"
    assert alone not in in_json.out and in_json.out, f"{message}: in JSON"
    assert 'POSTHOG_OLD_HEADER = "Bearer [redacted]"' in result.out, f"{message}: older"
    assert f'POSTHOG_PROJECT_KEY = "{project}"' in result.out, f"{message}: project key kept"


def test_a_post_quantum_age_secret_key_is_redacted(sandbox):
    """The recovery code --setup shows; the stock rule knows only the classic shape."""
    made = subprocess.run(["age-keygen", "-pq"], check=True, capture_output=True, text=True).stdout
    code = next(line for line in made.splitlines() if line.startswith("AGE-SECRET-KEY-PQ-1"))
    result = run_split("--filter", stdin=f"my recovery code is {code}\n".encode())
    assert result.out == "my recovery code is [redacted]\n", f"a post-quantum age secret key is redacted: {result}"
