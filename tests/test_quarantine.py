"""Outside a sandbox, scrubscript's paths point at an empty folder no one may write to.

The tests run in file order: the first runs scrubscript in a sandbox, so the two after it
see the module as a sandbox's teardown leaves it.
"""

from pathlib import Path

import pytest

import conftest
import scrubscript

PATHS = ["CONFIG", "PROJECTS", "REGISTRY", "STATE", "HOOK_LOG", "DEFAULT_RULES", "HISTORY"]


def test_a_sandbox_run_loads_the_module_under_the_sandbox(sandbox):
    assert sandbox.run("--version").code == 0
    assert Path(scrubscript.HOOK_LOG).is_relative_to(sandbox.root), "inside a sandbox, its own paths"


def test_after_a_sandbox_every_path_is_in_the_quarantine():
    for name in PATHS:
        path = Path(getattr(scrubscript, name))
        assert path.is_relative_to(conftest.QUARANTINE), f"{name} is {path}, outside the quarantine"


def test_a_direct_call_outside_a_sandbox_cannot_write():
    with pytest.raises(OSError):
        scrubscript.open_hook_log()
    with pytest.raises(OSError):
        scrubscript.STATE.parent.mkdir(parents=True)
    assert list(conftest.QUARANTINE.iterdir()) == [], "nothing lands in the quarantine"
