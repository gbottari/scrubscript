"""What a run needs and where it keeps things: without gitleaks there is no detection, so
a run stops and says what to install; --doctor proves the detection works and names a
gitleaks too old to use; state follows XDG_STATE_HOME; and the version is the same in
the script, the plugin manifest and the README.
"""

import importlib
import json
import re
import subprocess

import pytest

import conftest
from conftest import REPO
from scrubscript_support import script


def test_a_missing_gitleaks_stops_the_run(sandbox, tmp_path, monkeypatch):
    target = tmp_path / "t.jsonl"
    target.write_text('{"m":"nothing"}\n')
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(tmp_path / "no-gitleaks"))
    result = sandbox.run(str(target))
    assert result.code != 0 and "gitleaks is not installed" in result.output, f"a missing gitleaks stops the run: {result}"


def test_doctor_passes_with_gitleaks(sandbox):
    """--doctor proves the detection works by scanning a token it plants. Backups are on,
    as they are for a user who set them up."""
    sandbox.backups_on()
    result = sandbox.run("--doctor")
    assert result.code == 0 and re.search(r"^ok .*gitleaks", result.output, re.M) \
        and not re.search(r"^FAIL", result.output, re.M), f"--doctor passes with gitleaks: {result}"


def test_doctor_fails_without_gitleaks(sandbox, tmp_path, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(tmp_path / "no-gitleaks"))
    result = sandbox.run("--doctor")
    assert result.code == 1 and re.search(r"^FAIL .*gitleaks, which finds the secrets, is not installed",
                                           result.output, re.M), f"--doctor fails without gitleaks: {result}"


@pytest.mark.parametrize("name, says, what", [
    # A gitleaks older than 8.19 has neither the dir nor the stdin command.
    ("old-gitleaks", 'Error: unknown command \\"$1\\" for \\"gitleaks\\"', "a gitleaks older than 8.19.1"),
    # 8.19.0 has a dir command that fails on a flag of its own.
    ("gitleaks-8.19.0", "FTL flag accessed but not defined: source", "gitleaks 8.19.0, whose folder scan fails"),
])
def test_doctor_names_a_gitleaks_too_old(sandbox, tmp_path, monkeypatch, name, says, what):
    fake = script(tmp_path / name, f'#!/bin/sh\necho "{says}" >&2\nexit 1\n')
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(fake))
    result = sandbox.run("--doctor")
    assert result.code == 1 and re.search(rf"^FAIL .*{re.escape(str(fake))} is older than 8\.19\.1",
                                          result.output, re.M), f"--doctor names {what}: {result}"


def test_doctor_does_not_call_a_gitleaks_old_for_another_failure(sandbox, tmp_path, monkeypatch):
    """A gitleaks that fails some other way is not called old: nobody knows that it is."""
    fake = script(tmp_path / "gitleaks-broken", '#!/bin/sh\necho "FTL some other trouble" >&2\nexit 1\n')
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(fake))
    result = sandbox.run("--doctor")
    assert result.code == 1 and re.search(r"^FAIL .*gitleaks failed on", result.output, re.M) \
        and "older than" not in result.output, f"--doctor does not call a gitleaks old for another failure: {result}"


def test_state_follows_xdg_state_home(sandbox, tmp_path, monkeypatch):
    """With no SCRUBSCRIPT_STATE, the records and the hook log go under XDG_STATE_HOME."""
    monkeypatch.delenv("SCRUBSCRIPT_STATE")
    monkeypatch.delenv("SCRUBSCRIPT_HOOK_LOG")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    module = importlib.reload(conftest.scrubscript)
    found = (module.STATE, module.HOOK_LOG)
    assert found == (tmp_path / "xdg-state/scrubscript/last-full-scrub.json",
                     tmp_path / "xdg-state/scrubscript/hooks.log"), f"state follows XDG_STATE_HOME: {found}"


def manifest_version():
    """The plugin manifest carries the version a second time."""
    return json.loads((REPO / ".claude-plugin" / "plugin.json").read_text())["version"]


def test_version_matches_the_plugin_manifest(sandbox):
    result = sandbox.run("--version")
    assert result.code == 0 and result.output.strip() == f"scrubscript {manifest_version()}", \
        f"--version matches the plugin manifest: {result} against {manifest_version()}"


def test_the_script_runs_by_its_own_path(sandbox):
    """Every install runs scrubscript.py by its path, so its shebang, its executable bit
    and its __main__ guard are what start it. Everything else runs main() in-process."""
    run = subprocess.run([str(REPO / "scrubscript.py"), "--version"], capture_output=True, text=True)
    assert run.returncode == 0 and run.stdout.strip() == f"scrubscript {manifest_version()}", \
        f"scrubscript.py runs by its path: exit {run.returncode} {run.stdout}{run.stderr}"


def test_the_readme_names_the_version():
    """The README's status line names the version a third time."""
    version = manifest_version()
    assert re.search(rf"^Version {re.escape(version)}, ", (REPO / "README.md").read_text(), re.M), \
        f"the README names the version: {version}"
