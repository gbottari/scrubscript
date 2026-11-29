"""The SessionEnd hook, `scrubscript --session-end`.

With a systemd user manager (a fake systemd-run here) a session end schedules a
delayed, memory-capped --apply --ended for that id; bad or missing input schedules
nothing; a systemd-run failure is logged. Without one, a detached process waits out the
delay and scrubs the session, and a second end of the same session does not start a
second one. The hook always exits 0.
"""

import fcntl
import importlib
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import scrubscript
from conftest import REPO, fresh_token, session_id

SID = session_id("11111111")


def mode_of(path):
    return stat.filemode(os.stat(path).st_mode)


def wait_until(check, what, seconds=120):
    """Poll until check() is true; a deadline, never a fixed sleep."""
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.1)


def running(pid):
    """Whether the process is there and not a zombie: ps works the same on Linux and macOS."""
    ps = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], stdout=subprocess.PIPE, text=True)
    return bool(ps.stdout.strip()) and not ps.stdout.strip().startswith("Z")


class Ended:
    """A session's end: its transcript, the hook's payload, and the fake systemd-run."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.transcript = sandbox.projects / "-x" / f"{SID}.jsonl"
        self.transcript.parent.mkdir()
        self.transcript.touch()
        self.args_file = sandbox.root / "args"
        self.mode_file = sandbox.root / "mode-at-run"
        self.log = sandbox.hook_log

    def payload(self, reason):
        return json.dumps({"session_id": SID, "reason": reason, "transcript_path": str(self.transcript)})

    def end(self, payload):
        """Run the hook on a payload; the systemd-run arguments it was given, or None."""
        self.args_file.unlink(missing_ok=True)
        result = self.sandbox.run("--session-end", stdin=payload.encode())
        # Claude Code reads a hook's standard output, so the hook prints nothing there.
        assert result.code == 0 and result.out == b"", f"the hook exits 0 and prints nothing: {result}"
        return self.args()

    def args(self):
        return self.args_file.read_text().splitlines() if self.args_file.exists() else None

    def logged(self):
        return self.log.read_text() if self.log.exists() else ""


@pytest.fixture
def ended(sandbox):
    """A session with a transcript, backups on, and a systemd-run that records its arguments."""
    sandbox.backups_on()
    box = Ended(sandbox)
    # The probe for a user manager is the --scope call; every other call is a schedule.
    sandbox.tool("systemd-run", f"""#!/bin/sh
case " $* " in *" --scope "*) exit ${{FAKE_PROBE_EXIT:-0}} ;; esac
printf '%s\\n' "$@" > "{box.args_file}"
ls -l "{box.log}" 2> /dev/null | cut -c1-10 > "{box.mode_file}"
exit ${{FAKE_EXIT:-0}}
""")
    return box


@pytest.fixture
def no_manager(sandbox):
    """Pending detached scrubs started by a test are stopped when it ends."""
    yield sandbox
    for lock in (sandbox.state.parent / "pending").glob("*"):
        try:
            os.kill(int(lock.read_text()), signal.SIGKILL)
        except (OSError, ValueError):
            pass


def test_a_session_end_schedules_a_delayed_capped_scrub(ended):
    args = ended.end(ended.payload("prompt_input_exit"))
    assert args is not None, "exits 0 and schedules"
    for want in ("--on-active=5s", "--timer-property=AccuracySec=1s", "MemoryMax=2G",
                 "--setenv=HOME", "--setenv=XDG_CONFIG_HOME",
                 f"--setenv=SCRUBSCRIPT_PROJECTS={ended.sandbox.projects}", f"--unit=scrubscript-{SID}"):
        assert want in args, f"schedules a delayed, capped --apply --ended for the session: {want} in {args}"
    assert args[-4:] == [str(REPO / "scrubscript.py"), "--apply", "--ended", SID], \
        f"schedules a delayed, capped --apply --ended for the session: {args}"
    assert f"reason=prompt_input_exit session={SID}: scrub scheduled in 5 s" in ended.logged(), "logs the end"


def test_the_log_is_owner_only(ended):
    ended.end(ended.payload("prompt_input_exit"))
    assert mode_of(ended.log) == "-rw-------", "the log is created owner-only"
    assert ended.mode_file.read_text().strip() == "-rw-------", \
        "the log is created owner-only, before the unit that appends to it"
    ended.log.chmod(0o644)
    ended.end(ended.payload("prompt_input_exit"))
    assert mode_of(ended.log) == "-rw-------", "a log readable by others is made owner-only"


def test_a_log_whose_mode_cannot_be_changed_still_takes_its_lines(sandbox, monkeypatch):
    """The detached scrub opens the log before it starts, and would never start if this failed."""
    importlib.reload(scrubscript)

    def refused(fd, mode):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchmod", refused)
    fd = scrubscript.open_hook_log()
    os.write(fd, b"a line past a refused chmod\n")
    os.close(fd)
    assert "a line past a refused chmod\n" in sandbox.hook_log.read_text(), \
        "a log whose mode cannot be changed still takes its lines"


@pytest.mark.parametrize("payload", [
    '{"session_id":"../../etc"}', "{}", "[]", "not json", "",
    "NO_TRANSCRIPT"], ids=["traversal id", "empty object", "array", "not json", "empty input", "no transcript"])
def test_bad_or_missing_input_schedules_nothing(ended, payload):
    if payload == "NO_TRANSCRIPT":
        payload = json.dumps({"session_id": SID, "transcript_path": str(ended.sandbox.root / "none.jsonl")})
    assert ended.end(payload) is None, f"nothing scheduled for: {payload or 'empty input'}"


def test_a_session_id_that_is_a_path_schedules_nothing_beside_a_real_transcript(ended):
    """The id names the unit and the pending lock, so a path in it would lead out of the state folder."""
    payload = json.dumps({"session_id": "../../escape", "transcript_path": str(ended.transcript)})
    assert ended.end(payload) is None, "an id that is a path: nothing scheduled"
    assert not (ended.sandbox.state.parent / "pending" / "../../escape").exists() \
        and "no session id" in ended.logged(), f"an id that is a path is refused: {ended.logged()}"


def test_a_systemd_run_failure_is_logged_and_the_hook_exits_0(ended, monkeypatch):
    monkeypatch.setenv("FAKE_EXIT", "1")
    ended.end(ended.payload("clear"))
    assert f"reason=clear session={SID}: not scheduled" in ended.logged(), "systemd-run failure logged, exit 0"


def test_no_gitleaks_schedules_nothing_and_says_why(ended, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(ended.sandbox.root / "no-gitleaks"))
    assert ended.end(ended.payload("other")) is None, "no gitleaks: nothing scheduled"
    assert f"reason=other session={SID}: not scheduled (gitleaks is not installed)" in ended.logged(), \
        "no gitleaks: logged, exit 0"


def test_a_gitleaks_older_than_8_19_1_is_asked_once(ended, monkeypatch):
    """The hook has about a second and a half, so it asks the question once."""
    runs = ended.sandbox.root / "old-runs"
    old = ended.sandbox.root / "old-gitleaks"
    # Stands for a gitleaks older than 8.19, which has no dir command.
    old.write_text(f'#!/bin/sh\necho run >> "{runs}"\n'
                   'echo "Error: unknown command \\"$1\\" for \\"gitleaks\\"" >&2\nexit 1\n')
    old.chmod(0o755)
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(old))
    assert ended.end(ended.payload("other")) is None, "a gitleaks older than 8.19.1: nothing scheduled"
    assert f"reason=other session={SID}: not scheduled (gitleaks is older than 8.19.1)" in ended.logged(), \
        "a gitleaks older than 8.19.1: logged"
    assert len(runs.read_text().splitlines()) == 1, "a gitleaks older than 8.19.1: asked once"


def test_with_no_user_manager_one_detached_scrub_runs_per_session(ended, no_manager, monkeypatch):
    """A second end inside the delay finds the first one pending and starts nothing."""
    monkeypatch.setenv("FAKE_PROBE_EXIT", "1")
    # The delay must outlast the second hook however slowly it starts, because the
    # pending lock is gone once the delay is over.
    monkeypatch.setenv("SCRUBSCRIPT_DELAY_SECONDS", "600")
    ended.end(ended.payload("logout"))
    ended.end(ended.payload("logout"))
    log = ended.logged()
    assert ended.args() is None, "no user manager: nothing handed to systemd-run"
    pending = int((ended.sandbox.state.parent / "pending" / SID).read_text())
    assert running(pending), "the second end leaves the pending scrub running"
    assert log.count("scrub scheduled in 600 s (detached process)") == 1 and \
        "not scheduled (one is already pending)" in log, f"no user manager: one detached scrub per session: {log}"


def test_a_detached_scrub_waits_out_the_delay_then_redacts_and_clears_its_lock(ended, no_manager, monkeypatch):
    """The scrub runs in a process of its own, which is the point of detaching it."""
    monkeypatch.setenv("FAKE_PROBE_EXIT", "1")
    monkeypatch.setenv("SCRUBSCRIPT_DELAY_SECONDS", "2")
    token = fresh_token()
    ended.transcript.write_text(json.dumps({"m": f"token {token}"}) + "\n")
    began = time.monotonic()
    ended.end(ended.payload("logout"))
    assert "scrub scheduled in 2 s (detached process)" in ended.logged(), "a session end starts a detached scrub"
    # Polled: a fast machine leaves as soon as the scrub is done and a slow one has time.
    wait_until(lambda: token not in ended.transcript.read_text(), "the detached scrub")
    assert time.monotonic() - began >= 2, "the scrub waits out the delay"
    assert '"token [redacted]"' in ended.transcript.read_text(), "the detached scrub redacts the session"
    # The scrub must run in the hook's environment, or it reads the user's own config and state.
    assert list((ended.sandbox.state.parent / "backups").glob("*.age")), \
        "the detached scrub backs up into the hook's state folder"
    wait_until(lambda: not (ended.sandbox.state.parent / "pending" / SID).exists(), "the lock to clear")


def fill(path, label):
    with open(path, "a") as f:
        for n in range(1, 12001):
            f.write(f"{label} {n:05d} {'x' * 80}\n")


def test_a_full_log_moves_aside_once_losing_no_line_of_any_writer(sandbox, monkeypatch):
    """Writers race the move: many hooks at once, and a unit that opened the log before it.

    The writers are held at the lock that decides the move until all of them have found
    the log full, so each one that moved a log already moved would show as old lines gone.
    """
    big = sandbox.root / "big.log"
    monkeypatch.setenv("SCRUBSCRIPT_HOOK_LOG", str(big))
    importlib.reload(scrubscript)
    fill(big, "first")
    with open(big, "a") as unit:  # a unit that opened the log before the move
        real_flock = fcntl.flock
        holder = os.open(big, os.O_WRONLY | os.O_APPEND)
        real_flock(holder, fcntl.LOCK_EX)
        waiting = []

        def counting(fd, how):
            if how == fcntl.LOCK_EX:
                waiting.append(fd)
            return real_flock(fd, how)

        monkeypatch.setattr(fcntl, "flock", counting)
        threads = [threading.Thread(target=scrubscript.log_hook, args=("SessionEnd", "reason=?", "?", "no session id"))
                   for _ in range(20)]
        for thread in threads:
            thread.start()
        wait_until(lambda: len(waiting) == 20, "every writer to find the log full")
        os.close(holder)
        for thread in threads:
            thread.join(timeout=60)
        unit.write("held writer line\n")
    moved = big.with_name("big.log.1")
    ends = sum(path.read_text().count("SessionEnd reason=? session=?: no session id") for path in (big, moved))
    assert moved.stat().st_size and big.stat().st_size < 100000, "a full log moves aside"
    assert moved.read_text().startswith("first 00001") and "\nfirst 12000 " in moved.read_text(), \
        "the moved log holds the old lines, none lost"
    assert ends == 20 and "held writer line\n" in moved.read_text(), \
        f"a full log moves aside once, losing no line of any writer: {ends} of 20 hook lines"
    assert mode_of(big) == "-rw-------" and mode_of(moved) == "-rw-------", "both logs are owner-only"

    fill(big, "second")
    assert sandbox.run("--session-end", stdin=b"{}").code == 0
    old = moved.read_text()
    assert "second 00001 " in old and "first " not in old and not big.with_name("big.log.2").exists() \
        and len(big.read_text().splitlines()) == 1, "the next move replaces the old lines: two files at most"


def blocked_on(path):
    """How many processes wait for a lock on path, from the kernel's lock table; Linux only."""
    inode = os.stat(path).st_ino
    return sum(1 for line in Path("/proc/locks").read_text().splitlines()
               if "->" in line and line.split()[-3].endswith(f":{inode}"))


# Under mutmut every process that runs scrubscript loads all of its mutants and mutmut
# itself, several times a plain process's memory, and twenty at once need gigabytes. mutmut
# credits a test only with what runs in the test's own process, so it loses nothing here:
# the threaded test above is the one it sees.
@pytest.mark.skipif(bool(os.environ.get("MUTANT_UNDER_TEST")), reason="twenty processes at once, each several times its size under mutmut")
def test_hook_processes_racing_the_move_lose_no_line(sandbox, monkeypatch):
    """The same race between twenty hook processes, as Claude Code runs them, not threads."""
    big = sandbox.root / "big.log"
    monkeypatch.setenv("SCRUBSCRIPT_HOOK_LOG", str(big))
    fill(big, "first")
    holder = os.open(big, os.O_WRONLY | os.O_APPEND)
    fcntl.flock(holder, fcntl.LOCK_EX)
    payload = sandbox.root / "payload.json"
    payload.write_text("{}")
    hooks = []
    for _ in range(20):
        with open(payload, "rb") as stdin:
            hooks.append(subprocess.Popen([sys.executable, str(REPO / "scrubscript.py"), "--session-end"],
                                          stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT))
    if Path("/proc/locks").exists():
        wait_until(lambda: blocked_on(big) == 20, "every hook to wait at the lock", seconds=30)
    else:
        time.sleep(3)  # no lock table to read: give the hooks time to reach the lock
    os.close(holder)
    outputs = [hook.communicate(timeout=60)[0] for hook in hooks]
    moved = big.with_name("big.log.1")
    ends = sum(path.read_text().count("SessionEnd reason=? session=?: no session id") for path in (big, moved))
    assert all(hook.returncode == 0 for hook in hooks) and not any(outputs), f"every hook exits 0 quietly: {outputs}"
    assert moved.read_text().startswith("first 00001") and "\nfirst 12000 " in moved.read_text() \
        and big.stat().st_size < 100000 and ends == 20, \
        f"a full log moves aside once, losing no line of any hook process: {ends} of 20 hook lines"


def test_doctor_finds_the_last_session_end_line_in_the_moved_log(sandbox, monkeypatch):
    """The newest SessionEnd line may be in the moved file."""
    log = sandbox.hook_log
    log.with_name("log.1").write_text("2026-01-02T03:04:05+0000 SessionEnd reason=other session=?: no session id\n")
    log.write_text("2026-01-02T03:04:06+0000 SessionStart source=startup session=?: sweep started\n")
    result = sandbox.run("--doctor")
    assert "last SessionEnd hook: 2026-01-02T03:04:05+0000" in result.output, \
        f"--doctor finds the last SessionEnd line in the moved log: {result}"
