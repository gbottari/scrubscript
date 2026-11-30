"""A rules file adds a shape no stock rule knows: named by --rules or found at the
default path it is redacted, without one it is left, and it voids the recorded scrub,
as a change to what the scan finds does. A named rules file that is missing stops the run.
"""

import importlib

import conftest
from scrubscript_support import session  # noqa: F401  (a fixture)

RULES = '''[[rules]]
id = "acme-ticket"
description = "An internal ticket id"
regex = \'\'\'ACME-[A-Z0-9]{12}\'\'\'
'''


def plant(folder):
    path = folder / "t.jsonl"
    path.write_text('{"m":"see ACME-7Q2M4N6P5R3T for details"}\n')
    return path


def test_rules_redacts_a_shape_the_stock_rules_leave(sandbox, tmp_path):
    sandbox.backups_on()
    rules = tmp_path / "extra.toml"
    rules.write_text(RULES)
    path = plant(tmp_path)
    stock = sandbox.run("--apply", str(path))
    extra = sandbox.run("--apply", "--rules", str(rules), str(path))
    assert "no secrets found" in stock.output and '"see [redacted] for details"' in path.read_text(), \
        f"--rules redacts a shape the stock rules leave: {stock} {extra}"


def test_a_rules_file_at_the_default_path_is_read(sandbox, tmp_path):
    sandbox.backups_on()
    (sandbox.config / "rules.toml").write_text(RULES)
    path = plant(tmp_path)
    result = sandbox.run("--apply", str(path))
    assert '"see [redacted] for details"' in path.read_text(), f"rules file at the default path is read: {result}"


def test_a_rules_change_or_a_scan_version_change_voids_the_recorded_scrub(sandbox, session, tmp_path):
    rules = tmp_path / "extra.toml"
    rules.write_text(RULES)
    sandbox.run("--all", "--apply")
    status = sandbox.run("--status")
    changed = sandbox.run("--rules", str(rules), "--status")
    assert status.code == 0 and changed.code == 3, \
        f"a rules change voids the recorded scrub: exit {status.code} then {changed.code}"
    # A scan that finds what an earlier one missed must reach the sessions the earlier one
    # recorded as done, so a record made under another SCAN_VERSION is void.
    module = importlib.reload(conftest.scrubscript)
    recorded = module.last_full_scrub()[0]
    module.SCAN_VERSION += 1
    assert recorded is not None and module.last_full_scrub()[0] is None, \
        f"a change to what the scan finds voids the recorded scrub: {recorded}"


def test_a_named_rules_file_that_is_missing_stops_the_run(sandbox, tmp_path):
    result = sandbox.run("--rules", str(tmp_path / "none.toml"), str(plant(tmp_path)))
    assert result.code != 0 and "no such file" in result.output, \
        f"a named rules file that is missing stops the run: {result}"
