"""--all and --status: --all --apply records the scrub, so the next --all skips untouched
sessions but rescans one written, skipped or in use since. Its closing line counts the
distinct secrets, the sessions holding one and a count per rule, and never reads as an
all-clear for a session it did not read.
"""

from scrubscript_support import aged, run_split, session  # noqa: F401  (a fixture)


def last_line(result):
    return result.output.rstrip("\n").splitlines()[-1]


def test_status_with_no_record_exits_3(sandbox, session):
    result = sandbox.run("--status")
    assert result.code == 3 and "no full scrub" in result.output, f"--status with no record exits 3: {result}"


def test_a_full_scrub_is_recorded_and_a_session_written_since_is_rescanned(sandbox, session, monkeypatch):
    # Quiet period 0, so a write right after the scrub counts as newer than it.
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    first = sandbox.run("--all", "--apply")
    second = sandbox.run("--all")
    assert sandbox.state.is_file() and "1 unchanged since the last full scrub" in second.output \
        and "would redact" not in second.output, \
        f"full scrub recorded, untouched session skipped next time: {second}"
    assert last_line(first) == "redacted 4 secrets in 1 session: 2 github-pat, 1 aws-access-token, 1 gitlab-pat", \
        f"--all --apply ends with the count of what it redacted: {first}"
    status = sandbox.run("--status")
    assert "0 session(s) to scan" in status.output, f"--status after a full scrub: {status}"
    with open(session.transcript, "a") as f:
        f.write(f'{{"c":"token {session.key1}"}}\n')
    third = sandbox.run("--all")
    assert "would redact 1 secret" in third.output, f"session written since the scrub is rescanned: {third}"
    assert not any(session.leaks(r.output) for r in (first, second, third)), "--all prints no key value"


def test_a_full_scrub_looks_back_a_quiet_period_for_the_next_one(sandbox, session, monkeypatch):
    """The record's start is a quiet period before the scrub began, so a session written
    within the hour after it is still newer than the record."""
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "60")
    sandbox.run("--all", "--apply")
    with open(session.transcript, "a") as f:
        f.write(f'{{"c":"token {session.key1}"}}\n')
    result = sandbox.run("--all")
    assert "would redact 1 secret" in result.output, f"a session written just after a full scrub is read: {result}"


def test_a_session_skipped_as_recent_is_rescanned(sandbox, session, monkeypatch):
    aged(30, session.transcript)
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "60")
    first = sandbox.run("--all", "--apply")
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    second = sandbox.run("--all")
    assert "SKIP session" in first.output and "would redact 3 secret" in second.output, \
        f"session skipped as recent is rescanned: {first} {second}"


def test_the_count_of_a_dry_run_and_of_the_sessions_it_did_not_read(sandbox, session, monkeypatch):
    """A second session repeats key1, which counts once."""
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    other = session.proj / f"{session.sid.replace('11111111', '22222222')}.jsonl"
    other.write_text(f'{{"c":"again {session.key1}"}}\n')
    result = sandbox.run("--all")
    other.unlink()
    assert last_line(result) == "found 4 secrets in 2 sessions: 2 github-pat, 1 aws-access-token, 1 gitlab-pat" \
        and not session.leaks(result.output) and session.unchanged(), \
        f"a dry run over every session ends with the count, and changes nothing: {result}"
    sandbox.run("--all", "--apply")
    result = sandbox.run("--all")
    assert last_line(result) == ("no secrets found in 0 sessions; the 1 unchanged since the last full scrub "
                                 "were not read, --full reads them"), \
        f"the count says which sessions it did not read: {result}"


def test_the_count_takes_each_file_outside_a_session_as_one(sandbox, session, monkeypatch):
    """Two pastes no prompt names are two other files, though one run reads the whole paste cache."""
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    pastes = sandbox.claude / "paste-cache"
    pastes.mkdir()
    (pastes / "aaaaaaaaaaaaaaaa.txt").write_text(f"token {session.key1}\n")
    (pastes / "bbbbbbbbbbbbbbbb.txt").write_text(f"token {session.key3}\n")
    result = sandbox.run("--all", "--full")
    assert last_line(result) == ("found 4 secrets in 1 session and 2 other files (prompt history, pastes, "
                                 "debug logs): 2 github-pat, 1 aws-access-token, 1 gitlab-pat"), \
        f"the count takes each file outside a session as one: {result}"


def test_a_cut_off_line_in_a_runs_list_of_secrets_does_not_stop_the_count(sandbox):
    """A run killed while it lists its secrets leaves a cut-off last line. The count is
    made from the whole lines, so the full scrub is still recorded after it."""
    import conftest
    tally = sandbox.root / "tally"
    tally.mkdir()
    (tally / "0.jsonl").write_text('{"rule": "github-pat", "sha256": "aa"}\n{"rule": "gitl')
    line = conftest.scrubscript.closing_count(str(tally), 1, True, 0, 0)
    assert line == "redacted 1 secret in 1 session: 1 github-pat", \
        f"a cut-off line in a run's list of secrets does not stop the count: {line}"


def test_a_session_in_use_during_a_full_scrub_is_rescanned(sandbox, session, holder, monkeypatch):
    """A session in use during a full scrub is pinned, however old its files are."""
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    proc = holder(session.sid)
    first = sandbox.run("--all", "--apply")
    proc.kill()
    proc.wait()
    second = sandbox.run("--all")
    assert "a process still names it" in first.output and "would redact 3 secret" in second.output, \
        f"session in use during a full scrub is rescanned: {first} {second}"
    # The closing count must not read as an all-clear for a session that was never read.
    assert last_line(first) == "no secrets found in 0 sessions; 1 session skipped or failed", \
        f"the count leaves out a session skipped as in use, and says so: {first}"


def test_all_runs_without_a_systemd_user_manager(sandbox, session, monkeypatch):
    """The sandbox's systemd-run fails its probe: --all still runs each session, with no
    memory cap, and says so."""
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    result = run_split("--all", "--apply")
    assert not session.leaks(session.transcript) and "without a memory cap" in result.err, \
        f"--all runs without a systemd user manager: {result}"


def dying_scope(sandbox, how):
    """A stand-in for the memory-capped scope each run of --all starts in: the run dies on a signal."""
    scope = sandbox.root / "scope"
    scope.write_text(f"#!/bin/sh\nkill -{how} $$\n")
    scope.chmod(0o755)
    return lambda module: setattr(module, "scope_prefix", lambda: [str(scope)])


def test_a_run_killed_in_its_scope_is_put_down_to_the_memory_cap(sandbox, session, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    monkeypatch.setenv("SCRUBSCRIPT_MEMORY_MAX", "1G")
    result = sandbox.run("--all", "--apply", patch=dying_scope(sandbox, "KILL"))
    assert result.code == 1 and f"FAILED {session.sid}: exit -9" in result.output, f"the run failed: {result}"
    assert last_line(result) == (
        f"the run of {session.sid} was ended by SIGKILL (signal 9), which under systemd is most likely the memory "
        "cap on each run, SCRUBSCRIPT_MEMORY_MAX (1G here): unless something else killed it, raise that and run "
        "--all again"), f"the closing lines say what a kill by signal 9 most likely was: {result}"


def test_a_run_ended_by_another_signal_is_named_without_a_cause(sandbox, session, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    result = sandbox.run("--all", "--apply", patch=dying_scope(sandbox, "TERM"))
    assert last_line(result) == f"the run of {session.sid} was ended by SIGTERM (signal 15)", \
        f"the closing lines name the signal and claim no cause: {result}"


def test_a_kill_with_no_memory_cap_is_not_put_down_to_one(sandbox):
    """With no systemd user manager the runs have no cap, so a SIGKILL is only named."""
    import conftest
    lines = conftest.scrubscript.ended_by_signal({"a": -9, "b": 1}, capped=False)
    assert lines == ["the run of a was ended by SIGKILL (signal 9)"], \
        f"an uncapped kill names no cap, and a plain failure no signal: {lines}"
