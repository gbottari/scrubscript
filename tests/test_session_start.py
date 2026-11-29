"""The SessionStart hook, `scrubscript --session-start`, and the `--sweep` it starts.

The hook notes the session as started, prints nothing, always exits 0, and starts at
most one sweep per interval however many sessions start together. A sweep scrubs a
session that ended with no hook run: at once when the process the hook saw running it
is gone, and otherwise once it is no longer too recent to tell from a live one. It
leaves at once when another sweep is running.
"""

import fcntl
import importlib
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import scrubscript
from conftest import REPO, fresh_token, many_processes, session_id


def sid(prefix):
    return session_id(prefix)


def aged(minutes, *paths):
    then = time.time() - 60 * minutes
    for path in paths:
        os.utime(path, (then, then))


class World:
    """A projects folder, a log, and the hook's payloads for sessions named by a prefix."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.projects = sandbox.projects
        (self.projects / "-x").mkdir()
        self.started = sandbox.state.parent / "started"
        self.args_file = sandbox.root / "args"
        self.token = fresh_token()

    def file(self, prefix):
        return self.projects / "-x" / f"{sid(prefix)}.jsonl"

    def session(self, prefix, minutes):
        """A session's transcript holding the token, last written that many minutes ago."""
        self.file(prefix).write_text(json.dumps({"m": f"token {self.token}"}) + "\n")
        aged(minutes, self.file(prefix))

    def leaks(self, prefix):
        return self.token in self.file(prefix).read_text()

    def payload(self, prefix, source):
        return json.dumps({"session_id": sid(prefix), "source": source, "transcript_path": str(self.file(prefix))})

    def hook(self, payload):
        """Run the hook on a payload; what it printed."""
        self.args_file.unlink(missing_ok=True)
        result = self.sandbox.run("--session-start", stdin=payload.encode())
        assert result.code == 0, f"the hook always exits 0: {result}"
        self.printed = result.out  # standard output alone, which Claude Code reads
        return result.output

    def args(self):
        return self.args_file.read_text().splitlines() if self.args_file.exists() else None

    def logged(self):
        log = self.sandbox.hook_log
        return log.read_text() if log.exists() else ""


@pytest.fixture
def world(sandbox, monkeypatch):
    """Backups on, the projects folder named, and a systemd-run that records its arguments."""
    sandbox.backups_on()
    monkeypatch.setenv("SCRUBSCRIPT_PROJECTS", str(sandbox.projects))
    box = World(sandbox)
    # The probe for a user manager is the --scope call; every other call starts a unit.
    sandbox.tool("systemd-run", f"""#!/bin/sh
case " $* " in *" --scope "*) exit ${{FAKE_PROBE_EXIT:-0}} ;; esac
printf '%s\\n' "$@" > "{box.args_file}"
exit ${{FAKE_EXIT:-0}}
""")
    return box


@pytest.fixture
def no_manager(sandbox, monkeypatch):
    """No user manager: scrubs run in the foreground, a sweep from the hook runs detached."""
    monkeypatch.setenv("FAKE_PROBE_EXIT", "1")


def test_the_hook_prints_nothing_notes_the_session_and_starts_a_capped_sweep(world):
    said = world.hook(world.payload("aaaaaaaa", "startup"))
    assert said == "", "prints nothing, exits 0"
    assert (world.started / sid("aaaaaaaa")).exists(), "notes the session as started"
    args = world.args()
    assert args is not None, "a sweep is started"
    assert "--unit=scrubscript-sweep" in args and "MemoryMax=2G" in args \
        and f"--setenv=SCRUBSCRIPT_PROJECTS={world.projects}" in args \
        and not any("--on-active" in a for a in args) \
        and args[-2:] == [str(REPO / "scrubscript.py"), "--sweep"], \
        f"starts a capped sweep, with no delay: {args}"
    assert f"SessionStart source=startup session={sid('aaaaaaaa')}: sweep started" in world.logged(), "logs the sweep"


def test_the_registry_follows_claude_config_dir(world, monkeypatch):
    monkeypatch.delenv("SCRUBSCRIPT_REGISTRY")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(world.sandbox.root / "cfg"))
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    world.hook(world.payload("aaaaaaaa", "startup"))
    assert f"--setenv=SCRUBSCRIPT_REGISTRY={world.sandbox.root / 'cfg' / 'sessions'}" in (world.args() or []), \
        f"the registry follows CLAUDE_CONFIG_DIR: {world.args()}"


def test_a_start_inside_the_interval_starts_no_sweep_and_is_still_noted(world):
    world.hook(world.payload("aaaaaaaa", "startup"))
    world.sandbox.hook_log.write_text("")
    said = world.hook(world.payload("bbbbbbbb", "resume"))
    assert world.printed == b"" and world.args() is None and world.logged() == "" \
        and (world.started / sid("bbbbbbbb")).exists(), \
        f"a start inside the interval prints nothing, starts no sweep, and is still noted: {said}"


@pytest.mark.parametrize("payload", ['{"session_id":"../../etc"}', "{}", "[]", "not json", ""],
                         ids=["traversal id", "empty object", "array", "not json", "empty input"])
def test_bad_or_missing_input_is_quiet(world, monkeypatch, payload):
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    assert world.hook(payload) == "" and not (world.started / "etc").exists(), \
        f"quiet and exit 0 for: {payload or 'empty input'}"


def test_a_session_id_that_is_a_path_writes_nothing_outside_the_start_notes(world):
    payload = json.dumps({"session_id": "../../escape", "source": "startup",
                          "transcript_path": str(world.file("aaaaaaaa"))})
    world.hook(payload)
    assert not (world.started / "../../escape").exists() and not list(world.started.glob("*")), \
        "an id that is a path is not noted as a session"


def test_a_systemd_run_failure_is_logged(world, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    monkeypatch.setenv("FAKE_EXIT", "1")
    said = world.hook(world.payload("cccccccc", "startup"))
    assert world.printed == b"" and f"session={sid('cccccccc')}: no sweep (systemd-run failed" in world.logged(), \
        f"systemd-run failure logged, nothing printed, exit 0: {said}"


def test_no_gitleaks_means_no_sweep_and_the_reason_is_logged(world, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(world.sandbox.root / "no-gitleaks"))
    world.hook(world.payload("cccccccc", "startup"))
    assert world.args() is None and "not redacting (gitleaks is not installed)" in world.logged(), \
        "no gitleaks: no sweep, the reason logged, exit 0"


def test_a_gitleaks_older_than_8_19_1_is_named_and_the_wait_marked(world, monkeypatch):
    # Stands for a gitleaks older than 8.19, which has neither the dir nor the stdin command.
    old = world.sandbox.root / "old-gitleaks"
    old.write_text('#!/bin/sh\necho "Error: unknown command \\"$1\\" for \\"gitleaks\\"" >&2\nexit 1\n')
    old.chmod(0o755)
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(old))
    said = world.hook(world.payload("cccccccc", "startup"))
    assert f"{old} is older than 8.19.1" in said, f"named at session start: {said}"
    assert json.loads(said)["systemMessage"], "said as a system message"
    assert world.args() is None and "not redacting (gitleaks is older than 8.19.1)" in world.logged(), "no sweep"
    assert (world.sandbox.state.parent / "waiting-since").exists(), "the wait marked"


def test_the_hook_records_the_claude_code_process_that_runs_the_session(world):
    """Claude Code lists itself in the registry under its pid; it is the hook's parent."""
    parent = os.getppid()
    (world.sandbox.registry / f"{parent}.json").write_text(json.dumps({"pid": parent, "sessionId": sid("22222222")}))
    world.hook(world.payload("22222222", "startup"))
    assert (world.started / sid("22222222")).read_text() == str(parent), \
        "records the Claude Code process that runs the session"
    world.hook(world.payload("66666666", "startup"))
    assert (world.started / sid("66666666")).read_text() == "", "a session the registry does not list has no process"


def test_a_hook_run_by_a_real_parent_records_it_and_the_sweep_reads_it_back(world, no_manager):
    """End to end, with no os.getppid stand-in: a hook process started by a parent that
    the registry lists records that parent, and the sweep leaves the session while the
    parent lives and scrubs it at once when it is gone."""
    import subprocess
    import sys
    world.session("77777777", 0)
    (world.sandbox.state.parent).mkdir(parents=True, exist_ok=True)
    (world.sandbox.state.parent / "sweep-started").write_text("1")  # no sweep due: the hook starts none
    payload = world.sandbox.root / "payload.json"
    payload.write_text(world.payload("77777777", "startup"))
    # The parent waits to be listed in the registry, as Claude Code lists itself, then runs
    # the hook, says so, and stays alive in its place.
    parent = subprocess.Popen(["sh", "-c", f'read go; "{sys.executable}" "{REPO}/scrubscript.py" --session-start '
                               f'< "{payload}"; echo ran; exec sleep 600'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        (world.sandbox.registry / f"{parent.pid}.json").write_text(
            json.dumps({"pid": parent.pid, "sessionId": sid("77777777")}))
        parent.stdin.write(b"go\n")
        parent.stdin.close()
        assert parent.stdout.readline() == b"ran\n", "the hook ran"
        assert (world.started / sid("77777777")).read_text() == str(parent.pid), \
            "a hook records its real parent, the Claude Code process"
        world.sandbox.run("--sweep")
        assert world.leaks("77777777"), "the sweep leaves the session while that process lives"
    finally:
        parent.kill()
        parent.wait()
    result = world.sandbox.run("--sweep")
    assert not world.leaks("77777777") and '"token [redacted]"' in world.file("77777777").read_text(), \
        f"and scrubs it at once once the process is gone: {result}"


@many_processes
def test_sessions_starting_together_start_one_sweep(world, no_manager, monkeypatch):
    """Eight hooks at once, in processes of their own: the race is between processes."""
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "10")
    world.session("11111111", 120)
    prefixes = [f"0000000{n}" for n in range(1, 9)]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(
            lambda p: world.sandbox.cli("--session-start", stdin=world.payload(p, "startup").encode()), prefixes))
    deadline = time.monotonic() + 120
    while not list(world.sandbox.state.parent.glob("sweep-*.json")):
        assert time.monotonic() < deadline, f"no sweep ran: {world.logged()}"
        time.sleep(0.2)
    log = world.logged()
    assert log.count("sweep started (detached process)") == 1 and "no sweep" not in log \
        and all(r.output == "" and r.code == 0 for r in results) \
        and len(list(world.started.glob("0000000*"))) == 8, \
        f"eight sessions starting together start one sweep, and all are noted: {log}"
    assert not world.leaks("11111111") and '"token [redacted]"' in world.file("11111111").read_text(), \
        f"the detached sweep scrubs a session that ended with no hook run: {log}"


def test_with_no_user_manager_an_in_process_session_start_runs_the_sweep_detached_at_once(world, no_manager):
    """The in-process twin of the test above, so mutation testing sees the hook's side."""
    world.session("11111111", 120)
    world.hook(world.payload("00000001", "startup"))
    assert "sweep started (detached process)" in world.logged(), f"the hook starts a detached sweep: {world.logged()}"
    deadline = time.monotonic() + 120
    while world.leaks("11111111") or not list(world.sandbox.state.parent.glob("sweep-*.json")):
        assert time.monotonic() < deadline, f"no sweep ran: {world.logged()}"
        time.sleep(0.2)
    assert '"token [redacted]"' in world.file("11111111").read_text(), "the detached sweep scrubs the session"


def test_the_sweep_is_due_for_one_of_many_hooks_at_once(sandbox, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "10")
    importlib.reload(scrubscript)
    scrubscript.STATE.parent.mkdir(parents=True, exist_ok=True)
    barrier = threading.Barrier(8)
    due = []

    def decide():
        barrier.wait()
        due.append(scrubscript.sweep_is_due())

    threads = [threading.Thread(target=decide) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert due.count(True) == 1, f"of hooks running at once exactly one finds the sweep due: {due}"
    assert not scrubscript.sweep_is_due(), "and none finds it due again inside the interval"


def test_a_sweep_scrubs_what_ended_unseen_and_leaves_what_may_be_live(world, no_manager, claude_process):
    """Which sessions a sweep scrubs, and the next sweep coming back to the ones it left.

    Session 1 ended two hours ago with no hook run. Session 2 was written a minute ago by
    a process that is still there. Session 3 is as old as session 1 and was resumed just
    now. Session 4 ended before the day the first sweep looks back over. Session 6 was
    written a minute ago, and its process is gone. Asking whether session 2's process is
    still there must not signal it: that process is the user's Claude Code.
    """
    for prefix, minutes in (("11111111", 120), ("22222222", 1), ("33333333", 120), ("44444444", 4320),
                            ("66666666", 1)):
        world.session(prefix, minutes)
    world.started.mkdir(parents=True)
    (world.started / sid("33333333")).touch()
    parent = os.getppid()
    registry = world.sandbox.registry / f"{parent}.json"
    registry.write_text(json.dumps({"pid": parent, "sessionId": sid("22222222")}))
    # A sweep just started, so this hook starts none to race the sweeps the test runs.
    (world.sandbox.state.parent / "sweep-started").write_text("1")
    world.hook(world.payload("22222222", "startup"))
    assert "sweep started" not in world.logged(), f"the hook starts no sweep of its own: {world.logged()}"
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    (world.started / sid("66666666")).write_text(str(dead.pid))

    result = world.sandbox.run("--sweep")
    assert result.code == 0, str(result)
    assert not world.leaks("11111111") and '"token [redacted]"' in world.file("11111111").read_text(), \
        f"the sweep scrubs a session that ended with no hook run: {result}"
    assert world.leaks("22222222"), "a session written a minute ago is left alone"
    assert os.waitpid(claude_process, os.WNOHANG) == (0, 0), \
        "the sweep leaves the Claude Code process it asked about running"
    assert not world.leaks("66666666"), "a session whose process is gone is scrubbed at once, however recent"
    assert world.leaks("33333333"), "an old session resumed a moment ago is left alone"
    assert world.leaks("44444444"), "the first sweep looks back a day, not further"

    # Outside a sweep too, a session counts as written when it starts; --ended overrides.
    by_hand = world.sandbox.run("--apply", sid("33333333"))
    assert f"SKIP session {sid('33333333')}: written or started in the last 60 min" in by_hand.output \
        and world.leaks("33333333"), f"a scrub by hand skips a session that just started: {by_hand}"

    # An hour later both sessions are quiet and the registry no longer lists session 2,
    # and the next sweep comes back to them.
    registry.unlink()
    aged(120, world.file("22222222"), world.started / sid("22222222"), world.started / sid("33333333"))
    again = world.sandbox.run("--sweep")
    assert again.code == 0 and not world.leaks("22222222") and not world.leaks("33333333") \
        and not (world.started / sid("33333333")).exists() \
        and "sweep: 2 session(s) scanned, 0 failed, 0 to look at again" in again.output, \
        f"the next sweep comes back to the sessions it left, and drops old start notes: {again}"


def test_a_session_a_process_names_is_kept_for_the_next_sweep(world, no_manager, holder):
    """Too old for the next sweep to find by its time, it is found by the sweep's record."""
    world.session("88888888", 120)
    proc = holder(sid("88888888"))
    first = world.sandbox.run("--sweep")
    records = list(world.sandbox.state.parent.glob("sweep-*.json"))
    assert world.leaks("88888888") and len(records) == 1 \
        and json.loads(records[0].read_text())["rescan"] == [sid("88888888")], \
        f"a sweep keeps a session a process names for the next sweep: {first}"
    proc.kill()
    proc.wait()
    again = world.sandbox.run("--sweep")
    assert not world.leaks("88888888"), f"and the next sweep redacts it: {again}"


def test_a_second_sweep_leaves_at_once_and_the_one_after_it_does_the_work(world, no_manager, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    world.session("55555555", 0)
    lock = world.sandbox.state.parent / "sweep.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    with open(lock, "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        second = world.sandbox.run("--sweep")
        assert second.code == 0 and second.output == "" and world.leaks("55555555"), \
            f"a second sweep leaves at once: {second}"
    third = world.sandbox.run("--sweep")
    assert not world.leaks("55555555"), f"and the sweep after it does the work: {third}"
