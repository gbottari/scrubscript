"""Shared fixtures: a scratch home for scrubscript, and two ways to run it there.

A test runs scrubscript in-process with sandbox.run(...), which calls main(argv) on a
freshly loaded module, as a new process would load it. That is what mutation testing
needs: mutmut credits a mutant's death only to code a test calls in its own process,
and a test that starts scrubscript.py as a separate process counts for nothing.
sandbox.cli(...) runs the script by path, for the few checks that are about the
command line itself.
"""

import atexit
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
# Found before any test puts a fake gitleaks first on PATH.
GITLEAKS = shutil.which("gitleaks")
SESSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# A temp folder whose path holds a session id belongs to that session as far as
# scrubscript can tell, so when that session is live every file under it counts as in
# use. An agent's scratch folder is such a path: run the tests from the system's.
if SESSION_ID.search(tempfile.gettempdir()):
    os.environ["TMPDIR"] = "/tmp"
    tempfile.tempdir = None

import scrubscript  # noqa: E402  (after the temp folder is settled)

# Outside a sandbox the module is loaded with every path in an empty folder no one may
# write to: a test that calls a function directly without loading the module under its
# sandbox fails on a permission error instead of writing the developer's own hook log,
# state or backups.
# One quarantine for the process, whichever copy of this file asks: pytest run twice in one
# process, as mutmut runs it, loads this file again while the scrubscript module it
# quarantined stays loaded, and two folders would each call the other's paths outside.
QUARANTINE_NAMED_IN = "_SCRUBSCRIPT_TESTS_QUARANTINE"
FIRST_LOAD = QUARANTINE_NAMED_IN not in os.environ
QUARANTINE = Path(os.environ.get(QUARANTINE_NAMED_IN) or tempfile.mkdtemp(prefix="scrubscript-quarantine-")).resolve()
QUARANTINED = {"CLAUDE_CONFIG_DIR": "claude", "SCRUBSCRIPT_STATE": "state/last-full-scrub.json",
               "SCRUBSCRIPT_HOOK_LOG": "state/hooks.log", "SCRUBSCRIPT_REGISTRY": "registry",
               "SCRUBSCRIPT_PROJECTS": "claude/projects", "XDG_CONFIG_HOME": "config", "XDG_STATE_HOME": "state"}


def remove_quarantine():
    try:
        QUARANTINE.chmod(0o700)
    except OSError:
        pass
    shutil.rmtree(QUARANTINE, ignore_errors=True)


if FIRST_LOAD:
    os.environ[QUARANTINE_NAMED_IN] = str(QUARANTINE)
    QUARANTINE.chmod(0o500)
    atexit.register(remove_quarantine)


def load_quarantined():
    """Load scrubscript with its paths in the quarantine, leaving the environment as it was."""
    saved = dict(os.environ)
    os.environ.update({name: str(QUARANTINE / place) for name, place in QUARANTINED.items()})
    try:
        importlib.reload(scrubscript)
    finally:
        os.environ.clear()
        os.environ.update(saved)


load_quarantined()



# For a test that starts many scrubscript processes at once. mutmut runs the tests against
# a copy of scrubscript.py that holds every mutant, about a hundred times its size, and
# Python compiles a script anew in each process that runs it: about 1 GB and two seconds
# each, where a plain process takes 34 MB. Eight at once passed a 5 GB memory cap. mutmut
# credits a test only with code run in the test's own process, so it loses nothing.
many_processes = pytest.mark.skipif(bool(os.environ.get("MUTANT_UNDER_TEST")),
                                    reason="many processes at once, each about 1 GB under mutmut")


def fresh_token():
    """A GitHub token made at run time, so the tree holds no credential-shaped literal."""
    return "gh" "p_" + hashlib.sha256(os.urandom(16)).hexdigest()[:36]


def session_id(prefix):
    """A session id unique to this run: a suite running beside this one names none of it."""
    return f"{prefix}-2222-4333-8444-{os.getpid():012d}"


def guard(root=None):
    """Stop the test if scrubscript would find its config or state outside root.

    root defaults to the temp folder every sandbox lies in. A test that undoes the
    fixture's environment, as monkeypatch.undo() does, would otherwise run scrubscript
    against the developer's own sessions and state.
    """
    root = Path(root or tempfile.gettempdir()).resolve()

    def inside(name):
        value = os.environ.get(name)
        return bool(value) and Path(value).resolve().is_relative_to(root)

    needed = ["CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME",
              "SCRUBSCRIPT_STATE" if os.environ.get("SCRUBSCRIPT_STATE") else "XDG_STATE_HOME"]
    named = [n for n in ("SCRUBSCRIPT_REGISTRY", "SCRUBSCRIPT_HOOK_LOG", "SCRUBSCRIPT_PROJECTS") if n in os.environ]
    for name in needed + named:
        if not inside(name):
            pytest.fail(f"{name} is {os.environ.get(name)!r}, outside {root}: refusing to run scrubscript",
                        pytrace=False)


@dataclass
class Result:
    code: int
    output: str  # standard output and standard error, in the order written
    out: bytes = b""  # standard output alone, byte for byte
    err: str = ""  # standard error alone

    def __str__(self):
        return f"exit {self.code}: {self.output}"


class _Sink(io.BytesIO):
    """One stream's bytes, also written to the record of both streams in order."""

    def __init__(self, both):
        super().__init__()
        self.both = both

    def write(self, data):
        self.both.write(data)
        return super().write(data)


def run_main(argv, stdin=b"", patch=None):
    """Run main(argv) in-process on a fresh load of scrubscript, as a new process would load it.

    patch, if given, is called with the freshly loaded module before main runs. The
    environment, argv and the standard streams are put back afterwards.
    """
    guard()
    saved_env, saved_argv = dict(os.environ), sys.argv
    saved = sys.stdin, sys.stdout, sys.stderr
    both = io.BytesIO()
    out_sink, err_sink = _Sink(both), _Sink(both)
    # Held here until the end: a wrapper closes its buffer when it is collected.
    out = io.TextIOWrapper(out_sink, encoding="utf-8", write_through=True)
    err = io.TextIOWrapper(err_sink, encoding="utf-8", write_through=True)
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
    sys.stdout, sys.stderr = out, err
    sys.argv = [str(REPO / "scrubscript.py"), *argv]
    code = 0
    try:
        module = importlib.reload(scrubscript)
        if patch:
            patch(module)
        module.main(list(argv))
    except SystemExit as stop:
        code = stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 1)
        if not isinstance(stop.code, (int, type(None))):
            print(stop.code, file=sys.stderr)
    finally:
        sys.stdin, sys.stdout, sys.stderr = saved
        sys.argv = saved_argv
        os.environ.clear()
        os.environ.update(saved_env)
    return Result(code, both.getvalue().decode("utf-8", "replace"), out_sink.getvalue(),
                  err_sink.getvalue().decode("utf-8", "replace"))


def at_terminal(*args):
    """Run a command on a terminal of its own, answering as tests/at-terminal.py is told.

    For what only a person at a terminal can reach, such as typing the recovery code. It
    runs in a process of its own, so mutation testing gives it no credit.
    """
    guard()
    proc = subprocess.run([sys.executable, str(REPO / "tests" / "at-terminal.py"), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return Result(proc.returncode, proc.stdout.decode("utf-8", "replace"))


class Sandbox:
    def __init__(self, root):
        self.root = root
        self.claude = root / "claude"
        self.projects = self.claude / "projects"
        self.state = root / "state" / "last-full-scrub.json"
        self.hook_log = root / "log"
        self.registry = root / "registry"
        self.config = root / "config" / "scrubscript"
        self.bin = root / "bin"
        self.key = None
        for folder in (self.bin, self.registry, self.config, self.projects):
            folder.mkdir(parents=True)

    def tool(self, name, script):
        """Put a command on PATH ahead of the real one."""
        path = self.bin / name
        path.write_text(script)
        path.chmod(0o755)

    def backups_on(self):
        """Make an age key and turn backups on with its public half; the key's path."""
        self.key = self.root / "backup.key"
        subprocess.run(["age-keygen", "-pq", "-o", str(self.key)], check=True, capture_output=True)
        public = subprocess.run(["age-keygen", "-y", str(self.key)], check=True, capture_output=True, text=True)
        (self.config / "backup-recipients.txt").write_text(public.stdout)
        return self.key

    def run(self, *argv, stdin=b"", patch=None):
        """Run main(argv) in-process: run_main, checked against this sandbox."""
        self.guard()
        return run_main(argv, stdin, patch)

    def guard(self):
        guard(self.root)

    def cli(self, *argv, stdin=b""):
        """Run scrubscript.py by path in a process of its own."""
        self.guard()
        proc = subprocess.run([sys.executable, str(REPO / "scrubscript.py"), *argv], input=stdin,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return Result(proc.returncode, proc.stdout.decode("utf-8", "replace"))


@pytest.fixture(autouse=True)
def claude_process(monkeypatch):
    """A process of the test's own that stands in for Claude Code, the hooks' parent.

    The SessionStart hook records its parent's pid, and later checks run os.kill(pid, 0)
    on it. In-process, that parent would be whatever started pytest: under mutmut, a
    mutant that makes the check os.kill(pid, 1) sent SIGHUP to mutmut itself and ended
    the run. The pid of this stand-in is what os.getppid() gives during a test.
    """
    proc = subprocess.Popen(["sleep", "600"])
    monkeypatch.setattr(os, "getppid", lambda: proc.pid)
    yield proc.pid
    proc.kill()
    proc.wait()


@pytest.fixture(autouse=True)
def stays_in_pytest(monkeypatch):
    """Fail the test if the test's own process calls os.setsid or os._exit.

    detach() calls both, but only in the processes it forks. Called in the process
    running the tests, they would end it with exit status 0 and pass for a whole run, as
    under mutmut a mutant that skips the fork did. The pid is taken per test: mutmut runs
    the tests in a process it forked after loading this file.
    """
    me = os.getpid()
    real_setsid, real_exit = os.setsid, os._exit

    def setsid():
        if os.getpid() == me:
            pytest.fail("os.setsid() was called in the process running the tests", pytrace=False)
        return real_setsid()

    def exit_now(status):
        if os.getpid() == me:
            pytest.fail(f"os._exit({status}) was called in the process running the tests", pytrace=False)
        real_exit(status)

    monkeypatch.setattr(os, "setsid", setsid)
    monkeypatch.setattr(os, "_exit", exit_now)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """A scratch config, state and registry, and an environment that names them."""
    box = Sandbox(tmp_path.resolve())
    # No systemd user manager: work that would go to a unit runs as a detached process.
    box.tool("systemd-run", "#!/bin/sh\nexit 1\n")
    monkeypatch.setenv("PATH", f"{box.bin}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(box.claude))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(box.config.parent))
    # Nothing of the developer's own setup or session: its settings, or the CLAUDECODE
    # that makes --apply refuse.
    for name in [n for n in os.environ if n.startswith("SCRUBSCRIPT_")] + ["CLAUDECODE", "XDG_STATE_HOME"]:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SCRUBSCRIPT_HOOK_LOG", str(box.hook_log))
    monkeypatch.setenv("SCRUBSCRIPT_STATE", str(box.state))
    monkeypatch.setenv("SCRUBSCRIPT_REGISTRY", str(box.registry))
    yield box
    stop_left_behind(box.root)
    assert_backups_unreadable(box.root)
    monkeypatch.undo()
    load_quarantined()


def assert_backups_unreadable(root):
    """Fail the test if gitleaks finds a secret in any backups folder in the sandbox.

    A backup is the only copy of what a scrub replaced, and it must be sealed: this holds
    after every scrub any test runs, whatever the test itself checks.
    """
    # scrubscript's own rules, which add to gitleaks' built-in ones, and any rules file the
    # test set up in the sandbox: a secret only those rules know must not be left readable.
    # GITLEAKS_CONFIG is module-level, so mutation testing leaves it alone.
    rules = [Path(os.environ.get("SCRUBSCRIPT_RULES", "")), root / "config" / "scrubscript" / "rules.toml"]
    config = root / "backups-scan.toml"
    config.write_text(scrubscript.GITLEAKS_CONFIG + "".join(
        "\n" + path.read_text() for path in rules if path.is_file() and path.resolve().is_relative_to(root)))
    for folder in root.rglob("backups"):
        if not folder.is_dir() or not any(folder.iterdir()):
            continue
        report = root / "backups-scan.json"
        subprocess.run([GITLEAKS, "dir", str(folder), "--config", str(config), "--no-banner", "--log-level", "error",
                        "--exit-code", "0", "--report-format", "json", "--report-path", str(report)],
                       check=True, capture_output=True)
        found = sorted({f"{f['RuleID']} in {Path(f['File']).name}" for f in json.loads(report.read_text() or "[]")})
        assert not found, f"every backup is unreadable: gitleaks finds {found} in {folder}"


def stop_left_behind(root):
    """Kill every process still running with this sandbox in its environment.

    A test that schedules a detached scrub or sweep leaves a process that outlives it,
    and under mutmut every mutant's run would leave another, until they fill memory.
    Linux only: elsewhere there is no /proc to read another process's environment from.
    """
    mark = f"={root}".encode()
    for proc in Path("/proc").glob("[0-9]*"):
        if int(proc.name) == os.getpid():
            continue
        try:
            if any(mark in entry for entry in (proc / "environ").read_bytes().split(b"\0")):
                os.kill(int(proc.name), signal.SIGKILL)
        except (OSError, ValueError):
            continue


@pytest.fixture
def holder():
    """Start a process whose command line names a session, as a running claude does."""
    procs = []

    def hold(sid):
        # Named python3, not by its path: the path of a virtual environment in a checkout
        # holds "scrubscript", and a command line that does is taken for a scrub run.
        proc = subprocess.Popen(["python3", "-c", "import time; print(flush=True); time.sleep(120)",
                                 "--resume", sid], executable=sys.executable, stdout=subprocess.PIPE)
        proc.stdout.readline()  # it is running
        procs.append(proc)
        return proc

    yield hold
    for proc in procs:
        proc.kill()
        proc.wait()

