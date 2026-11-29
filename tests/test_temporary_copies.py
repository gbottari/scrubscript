"""The copy a scrub or restore writes beside a file before it replaces it: named with a
mark no other tool uses, kept out of every scan, and, once a kill has left it an hour, removed
by the sweep. A file without the mark is never removed, however much it looks like one.
"""

import os
import re
import tempfile
from pathlib import Path

from conftest import fresh_token
from scrubscript_support import aged, session  # noqa: F401  (a fixture)

HOUR_MINUTES = 60


def marked(beside):
    """The name a scrub gives the copy of the file at beside."""
    return beside.with_name(f".{beside.name}.k3q_8z0w.scrubscript-tmp")


def test_a_scrub_writes_its_copy_under_a_marked_name(sandbox, session, monkeypatch):
    replaced, real = [], os.replace
    monkeypatch.setattr(os, "replace", lambda src, dst: (replaced.append((Path(src), Path(dst))), real(src, dst))[1])
    result = sandbox.run("--apply", "--ended", session.sid)
    copies = [src.name for src, dst in replaced if dst == session.transcript]
    assert copies and all(re.fullmatch(re.escape(f".{session.transcript.name}.") + r"[a-z0-9_]{8}\.scrubscript-tmp",
                                       name) for name in copies), \
        f"the transcript is replaced from a copy whose name carries the mark: {copies} {result}"


def test_a_sweep_removes_only_marked_copies_an_hour_old(sandbox, session):
    subagent = session.proj / session.sid / "subagents" / "agent-a.jsonl"
    subagent.parent.mkdir()
    subagent.write_text("{}\n")
    edited = sandbox.claude / "file-history" / session.sid / "notes.md@v1"
    edited.parent.mkdir(parents=True)
    edited.write_text("notes\n")
    old = [marked(session.transcript), marked(subagent), marked(edited)]
    fresh = marked(session.tool_result)
    hour_less_five_minutes = fresh.with_name(f".{session.tool_result.name}.a1b2c3d4.scrubscript-tmp")
    # What a scrub before the mark left, and what an editor or another tool leaves.
    unmarked = [subagent.with_name(f".{subagent.name}.k3q_8z0w"), subagent.with_name(f".{subagent.name}.swp"),
                subagent.with_name(f".{subagent.name}.k3q_8z0w.scrubscript-tmp.bak"),
                subagent.with_name(f"{subagent.name}.k3q_8z0w.scrubscript-tmp")]
    for path in old + [fresh, hour_less_five_minutes] + unmarked:
        path.write_text("{}\n")
    outside = sandbox.root / "elsewhere.txt"
    outside.write_text("kept\n")
    link = marked(session.proj / "linked.jsonl")
    link.symlink_to(outside)
    aged(2 * HOUR_MINUTES, *old, *unmarked, link)
    aged(1, fresh)
    aged(HOUR_MINUTES - 5, hour_less_five_minutes)
    result = sandbox.run("--sweep")
    assert not any(path.exists() for path in old), f"a marked copy an hour old is removed: {result}"
    assert fresh.exists() and hour_less_five_minutes.exists(), f"a marked copy younger than an hour stays: {result}"
    assert all(path.exists() for path in unmarked), f"no file without the mark is touched: {result}"
    assert link.is_symlink() and outside.read_text() == "kept\n", f"a link is not a copy of ours: {result}"


def test_a_marked_copy_is_not_scanned(sandbox, session):
    token = fresh_token()
    copy = marked(session.tool_result)
    copy.write_text(f'{{"c":"GITHUB_TOKEN={token}"}}\n')
    before = copy.read_bytes()
    result = sandbox.run("--apply", "--ended", session.sid)
    assert copy.read_bytes() == before and copy.name not in result.output, \
        f"a scrub neither reads nor rewrites a marked copy: {result}"
    assert "redacted 3 secret" in result.output, f"the session's own files are scrubbed: {result}"


def test_gitleaks_is_told_to_pass_over_a_marked_copy(sandbox, session):
    """Apart from the guard in main: the allowlist keeps gitleaks from reading the copy at all."""
    copy = marked(session.tool_result)
    copy.write_text(f"GITHUB_TOKEN={fresh_token()}\n")
    found = []

    def scan_folder(module):
        with tempfile.TemporaryDirectory() as work:
            found.extend(module.scan([session.tool_result.parent], Path(work)))

    sandbox.run("--status", patch=scan_folder)
    files = {Path(f["File"]).name for f in found}
    assert files == {session.tool_result.name}, f"gitleaks reports the file and not its marked copy: {files}"


def test_doctor_lists_an_unmarked_copy_and_leaves_it(sandbox, session):
    left = session.transcript.with_name(f".{session.transcript.name}.k3q_8z0w")
    left.write_text("{}\n")
    aged(2 * HOUR_MINUTES, left)
    sandbox.run("--sweep")
    result = sandbox.run("--doctor")
    assert left.exists() and re.search(r"^WARN +1 file\(s\) named like the temporary copy .*" + re.escape(str(left)),
                                       result.output, re.M), \
        f"--doctor names a copy an older version left, and nothing removes it: {result}"
