"""A scrub's memory is bounded by its longest line, not by what its backup holds.

A line with secrets near both ends keeps nearly all of itself in the backup, so a file
of many such lines backs up nearly its own size. The scrub runs in a process of its
own, whose peak resident memory is read from inside it: gitleaks and age, which it
starts, are not counted. A dry run of the same file reads and redacts it the same way
and keeps no backup, so what --apply needs beyond it is what the backup costs.
"""

import json
import subprocess
import sys

from conftest import REPO, fresh_token

LINES, LINE_BYTES = 16, 1 << 20

# Runs scrubscript.py as its own command line would, then writes the process's peak
# resident memory, in bytes, to the file named first. ru_maxrss is in kilobytes on
# Linux and in bytes on macOS.
MEASURED = """
import resource, runpy, sys
report, script = sys.argv[1], sys.argv[2]
sys.argv = sys.argv[2:]
try:
    runpy.run_path(script, run_name="__main__")
finally:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    with open(report, "w") as f:
        f.write(str(peak))
"""


def peak_of(sandbox, *argv):
    """Run scrubscript.py with argv in a process of its own; (its exit code, its output, its peak RSS in bytes)."""
    sandbox.guard()
    report = sandbox.root / "peak"
    proc = subprocess.run([sys.executable, "-c", MEASURED, str(report), str(REPO / "scrubscript.py"), *argv],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), int(report.read_text())


def long_lines(path):
    """LINES records of about LINE_BYTES each, every one with a fresh token near each end."""
    filler = "lorem ipsum dolor sit amet "
    body = (filler * (LINE_BYTES // len(filler)))[:LINE_BYTES]
    path.write_text("".join(json.dumps({"m": f"token {fresh_token()} {body} token {fresh_token()}"}) + "\n"
                            for _ in range(LINES)))


def test_a_scrub_holds_about_one_line_of_its_backup_and_restores_every_byte(sandbox, tmp_path):
    sandbox.backups_on()
    big = tmp_path / "long-lines.jsonl"
    long_lines(big)
    original = big.read_bytes()

    code, output, dry = peak_of(sandbox, str(big))
    assert code == 0 and f"would redact {2 * LINES} secret(s)" in output, f"the dry run finds every token: {output}"
    code, output, applied = peak_of(sandbox, "--apply", str(big))
    assert code == 0 and f"redacted {2 * LINES} secret(s)" in output, f"the scrub redacts every token: {output}"
    # The backup holds nearly the whole file: a scrub that held it, even once, needs
    # LINES times this.
    assert applied - dry < 2 * LINE_BYTES, \
        f"a scrub needs about one line more than a dry run, not its whole backup: {(applied - dry) >> 20} MB " \
        f"more ({dry >> 20} MB, then {applied >> 20} MB), for {LINES} lines of {LINE_BYTES >> 20} MB"
    kept = sorted(p.suffix for p in (sandbox.state.parent / "backups").iterdir())
    assert kept == [".age", ".path"], f"one backup, under its own name, and its sidecar: {kept}"

    restored = sandbox.run("--restore", "--identity", str(sandbox.key), str(big))
    assert restored.code == 0 and big.read_bytes() == original, f"a restore gives back every byte: {restored}"
