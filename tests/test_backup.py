"""Backups are mandatory.

Until the user runs --setup, no scrub rewrites a file and each session start says so;
a dry run and --filter still work. An install that chose the removed --no-backups is
treated the same, and told why. --setup keeps only the public key and shows the
recovery code once, on a terminal; it refuses to run without one or inside Claude Code,
and scrubs what ended before it ran. A set-up install whose age is gone redacts nothing.
"""

import json
import os
import re
import subprocess
import sys
import time

import pytest

from conftest import REPO, at_terminal, fresh_token, session_id

ID = {name: session_id(name) for name in ("11111111", "22222222", "33333333", "44444444",
                                          "55555555", "66666666", "88888888")}
NOT_REDACTING = 4


def setup_at_terminal(reply=""):
    """Run --setup on a terminal, answering its Enter prompt with reply."""
    return at_terminal("--answer", "Press Enter", reply, "--", sys.executable, str(REPO / "scrubscript.py"), "--setup")


def sweep(sandbox, *argv):
    """Run --sweep in-process."""
    return sandbox.run("--sweep", *argv)


class World:
    """One scratch install with sessions in it."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.token = fresh_token()
        self.project = sandbox.projects / "-x"
        self.project.mkdir()
        self.state = sandbox.state.parent
        self.recipients = sandbox.config / "backup-recipients.txt"

    def file(self, name):
        return self.project / f"{ID[name]}.jsonl"

    def session(self, name, minutes_ago):
        """A session's transcript holding the token, last written that many minutes ago."""
        path = self.file(name)
        path.write_text(f'{{"m":"token {self.token}"}}\n')
        then = time.time() - 60 * minutes_ago
        os.utime(path, (then, then))
        return path

    def leaks(self, name):
        return self.token in self.file(name).read_text()

    def payload(self, name):
        return json.dumps({"session_id": ID[name], "source": "startup", "reason": "other",
                           "transcript_path": str(self.file(name))}).encode()

    def notice(self, result):
        """The one systemMessage a session start printed."""
        said = json.loads(result.output)
        assert list(said) == ["systemMessage"], said
        return said["systemMessage"]

    def pending(self):
        folder = self.state / "pending"
        return list(folder.iterdir()) if folder.exists() else []

    def hook_log(self):
        return self.sandbox.hook_log.read_text()

    def backups(self):
        folder = self.state / "backups"
        return sorted(folder.glob("*.age")) if folder.exists() else []

    def sweep_not_due(self):
        """Mark a sweep as just started, so a session start does not start one."""
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "sweep-started").write_text("1")


@pytest.fixture
def world(sandbox):
    return World(sandbox)


@pytest.fixture
def unset(world):
    """An install with no backup choice made and one old session holding the token."""
    world.session("11111111", 120)
    world.original = world.file("11111111").read_bytes()
    return world


def test_no_choice_apply_rewrites_nothing_and_names_setup_alone(sandbox, unset):
    result = sandbox.run("--apply", "--ended", ID["11111111"])
    assert result.code == NOT_REDACTING and unset.file("11111111").read_bytes() == unset.original \
        and "--setup" in result.output and "--no-backups" not in result.output, \
        f"no choice: --apply rewrites nothing and names --setup alone: {result}"
    result = sandbox.run("--all", "--apply")
    assert result.code == NOT_REDACTING and unset.file("11111111").read_bytes() == unset.original, \
        f"no choice: --all --apply rewrites nothing: {result}"


def test_no_choice_a_dry_run_and_filter_still_work(sandbox, unset):
    result = sandbox.run("--ended", ID["11111111"])
    assert "would redact 1 secret" in result.output, f"no choice: a dry run still reports: {result}"
    result = sandbox.run("--filter", stdin=f"token {unset.token}".encode())
    assert result.output.rstrip("\n") == "token [redacted]", f"no choice: --filter still redacts: {result}"


def test_a_key_in_the_environment_is_not_a_choice(sandbox, unset, monkeypatch):
    key = sandbox.root / "env.key"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    public = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True)
    monkeypatch.setenv("SCRUBSCRIPT_BACKUP_TO", public.stdout.strip())
    result = sandbox.run("--apply", "--ended", ID["11111111"])
    assert result.code == NOT_REDACTING and unset.file("11111111").read_bytes() == unset.original \
        and not (unset.state / "backups").exists(), \
        f"no choice: a key in SCRUBSCRIPT_BACKUP_TO does not count as one: {result}"


def test_no_choice_a_session_end_schedules_nothing(sandbox, unset):
    sandbox.run("--session-end", stdin=unset.payload("11111111"))
    assert not unset.pending(), f"no choice: a session end schedules nothing: {unset.pending()}"
    assert re.search(r"SessionEnd .*not scheduled \(backups not set up\)", unset.hook_log()), \
        f"no choice: a session end schedules nothing: {unset.hook_log()}"


def test_no_choice_a_session_start_shows_one_notice_and_marks_the_wait(sandbox, unset):
    result = sandbox.run("--session-start", stdin=unset.payload("22222222"))
    text = unset.notice(result)
    assert result.code == 0 and "not redacting" in text and "--setup" in text and "--no-backups" not in text, \
        f"no choice: a session start shows one notice naming --setup alone: {result}"
    assert (unset.state / "waiting-since").exists(), "no choice: the first hook marks when the wait began"


def test_no_gitleaks_a_session_start_names_it_with_the_install_command(sandbox, unset, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(sandbox.root / "no-gitleaks"))
    result = sandbox.run("--session-start", stdin=unset.payload("22222222"))
    text = unset.notice(result)
    assert result.code == 0 and "not redacting" in text and "gitleaks" in text and "--setup" not in text, \
        f"no gitleaks: a session start names it, with the install command: {result}"
    assert re.search(r"Install it \((sudo \S+ (install|-S|add) gitleaks|brew install gitleaks|see https://github.com/gitleaks)",
                     text), f"no gitleaks: a session start names it, with the install command: {text}"
    assert re.search(r"SessionStart .*not redacting \(gitleaks is not installed\)", unset.hook_log()), \
        f"no gitleaks: the hook log says why: {unset.hook_log()}"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the apt hint is Linux's")
def test_no_gitleaks_on_apt_the_hint_warns_of_the_old_package(sandbox, unset, monkeypatch):
    # apt's gitleaks is too old on current Ubuntu and Debian, so its hint names the releases too.
    sandbox.tool("apt-get", "#!/bin/sh\n")
    monkeypatch.setenv("SCRUBSCRIPT_GITLEAKS", str(sandbox.root / "no-gitleaks"))
    said = sandbox.run("--session-start", stdin=unset.payload("22222222")).output
    assert "apt install gitleaks only if your release packages 8.19" in said and "gitleaks/releases" in said, \
        f"no gitleaks on apt: the hint warns of the old package: {said}"


def test_no_choice_a_sweep_by_hand_scrubs_nothing_and_keeps_the_wait(sandbox, unset, monkeypatch):
    sandbox.run("--session-start", stdin=unset.payload("22222222"))
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    result = sweep(sandbox)
    assert result.code == NOT_REDACTING and unset.file("11111111").read_bytes() == unset.original \
        and not list(unset.state.glob("sweep-*.json")) and (unset.state / "waiting-since").exists(), \
        f"no choice: a sweep scrubs nothing and records nothing: {result}"


def listing(folder):
    """Every path under a folder, so a refusal can be shown to have written nothing there."""
    return sorted(str(p.relative_to(folder)) for p in folder.rglob("*"))


def test_setup_refuses_without_a_terminal(sandbox):
    before = listing(sandbox.config)
    result = sandbox.run("--setup")
    assert result.code != 0 and "in a terminal and outside Claude Code" in result.output \
        and listing(sandbox.config) == before, f"--setup refuses without a terminal and writes nothing: {result}"
    # The refusal carries the whole command, so whoever asked an agent for it has one line to paste.
    assert f"{REPO}/scrubscript.py --setup" in result.output, \
        f"a refused --setup prints the command to run in a terminal: {result}"


def test_setup_refuses_inside_claude_code(sandbox, monkeypatch):
    # A real terminal, so that CLAUDECODE alone is the reason.
    monkeypatch.setenv("CLAUDECODE", "1")
    before = listing(sandbox.config)
    result = at_terminal("--", sys.executable, str(REPO / "scrubscript.py"), "--setup")
    assert result.code != 0 and "outside Claude Code" in result.output \
        and listing(sandbox.config) == before, f"--setup refuses inside Claude Code and writes nothing: {result}"
    assert f"{REPO}/scrubscript.py --setup" in result.output, \
        f"a refused --setup prints the command to run in a terminal: {result}"


def test_setup_refuses_when_its_output_is_not_a_terminal(sandbox):
    piped = sandbox.root / "piped.out"
    result = at_terminal("--", "sh", "-c", f"'{sys.executable}' '{REPO}/scrubscript.py' --setup > '{piped}'")
    assert result.code != 0 and "AGE-SECRET" not in piped.read_text() \
        and not (sandbox.config / "backup-recipients.txt").exists(), \
        f"setup refuses when its output is not a terminal: {result}"


def test_setup_refuses_when_its_input_is_not_a_terminal(sandbox):
    result = at_terminal("--", "sh", "-c", f"'{sys.executable}' '{REPO}/scrubscript.py' --setup < /dev/null")
    assert result.code != 0 and "AGE-SECRET" not in result.output \
        and not (sandbox.config / "backup-recipients.txt").exists(), \
        f"setup refuses when its input is not a terminal: {result}"


def test_setup_without_age_fails_says_how_to_install_it_and_records_no_choice(sandbox, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(sandbox.root / "no-age"))
    monkeypatch.setenv("PATH", f"{sandbox.bin}:/usr/bin:/bin")
    result = at_terminal("--", sys.executable, str(REPO / "scrubscript.py"), "--setup")
    assert result.code != 0 and "age is not installed" in result.output \
        and re.search(r"Install it \((sudo|brew|see)", result.output) \
        and not (sandbox.config / "backup-recipients.txt").exists() and not (sandbox.config / "no-backups").exists(), \
        f"setup without age fails, says how to install it, and records no choice: {result}"


def test_setup_whose_test_backup_cannot_be_opened_records_no_choice(sandbox, monkeypatch):
    # An age that seals nothing: setup reports no success until a backup can be made and opened.
    sandbox.tool("broken-age", "#!/bin/sh\ncat > /dev/null\n")
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(sandbox.bin / "broken-age"))
    result = at_terminal("--", sys.executable, str(REPO / "scrubscript.py"), "--setup")
    assert result.code != 0 and "could not make and open a test backup" in result.output \
        and "AGE-SECRET-KEY" not in result.output and not (sandbox.config / "backup-recipients.txt").exists(), \
        f"setup whose test backup cannot be opened records no choice: {result}"


def test_the_code_is_shown_on_the_alternate_screen_and_a_stopped_setup_records_no_choice(sandbox):
    result = setup_at_terminal("\x03")  # Ctrl-C at the prompt that follows the code
    assert result.code != 0 and "\x1b[?1049h" in result.output \
        and not (sandbox.config / "backup-recipients.txt").exists(), \
        f"the code is shown on the alternate screen, and a setup stopped there records no choice: {result}"


def test_no_backups_is_refused_as_an_unknown_argument(sandbox):
    before = listing(sandbox.config)
    result = sandbox.run("--no-backups")
    assert result.code == 2 and "unrecognized arguments: --no-backups" in result.output \
        and listing(sandbox.config) == before, \
        f"--no-backups is refused as an unknown argument and writes nothing: {result}"


def test_opted_out_before_nothing_is_redacted_and_the_notice_says_no_backups_is_gone(sandbox, unset):
    (sandbox.config / "no-backups").touch()
    result = sandbox.run("--apply", "--ended", ID["11111111"])
    text = unset.notice(sandbox.run("--session-start", stdin=unset.payload("22222222")))
    assert result.code == NOT_REDACTING and unset.file("11111111").read_bytes() == unset.original \
        and "not redacting" in text and "no longer offered" in text and "--setup" in text, \
        f"opted out before: nothing is redacted, and the notice says --no-backups is gone: {result} {text}"


def test_setup_keeps_only_the_public_key_and_scrubs_what_ended_meanwhile(sandbox, unset):
    # A session that ended four days ago, after the wait began five days ago, and one
    # last written half a day before the wait began.
    (sandbox.config / "no-backups").touch()
    sandbox.run("--session-start", stdin=unset.payload("22222222"))
    waiting = unset.state / "waiting-since"
    then = time.time() - 5 * 86400
    os.utime(waiting, (then, then))
    unset.session("33333333", 4 * 1440)
    unset.session("44444444", 5 * 1440 + 720)

    result = setup_at_terminal()
    shown = re.search(r"AGE-SECRET-KEY-1[0-9A-Z]*", result.output)
    code = shown.group(0) if shown else None
    recipients = unset.recipients.read_text() if unset.recipients.exists() else ""
    assert result.code == 0 and code and recipients.startswith("# ") and "\nage1" in recipients \
        and "SECRET" not in recipients, f"setup keeps only the public key: {result}"
    # The recovery code is on the screen and nowhere else.
    for path in sandbox.root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            assert code.encode() not in path.read_bytes(), f"the recovery code is in no file: {path}"
    assert "\x1b[?1049l" in result.output.split(code, 1)[1], "the screen that showed the code is left after Enter"
    assert not any(unset.leaks(name) for name in ("11111111", "33333333", "44444444")) and not waiting.exists(), \
        "setup scrubs every session that ended while no choice was made"
    assert not (sandbox.config / "no-backups").exists(), "setup removes the mark --no-backups left"
    assert unset.backups(), "and backs each change up"


@pytest.mark.parametrize("due", [True, False], ids=["a sweep starts", "no sweep due"])
def test_with_a_choice_made_a_session_start_shows_nothing(sandbox, world, monkeypatch, due):
    sandbox.backups_on()
    if due:
        monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    else:
        world.sweep_not_due()
    result = sandbox.run("--session-start", stdin=world.payload("22222222"))
    assert result.out == b"", f"with a choice made, a session start shows nothing: {result}"
    started = (sandbox.state.parent / "sweep-started").exists()
    assert started or not due, f"and a sweep that is due is started: {sandbox.hook_log.read_text()}"


def test_age_removed_after_setup_nothing_is_redacted_and_the_notice_says_why(sandbox, world, monkeypatch):
    sandbox.backups_on()
    world.session("55555555", 0)
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(sandbox.root / "no-age"))
    sandbox.run("--session-end", stdin=world.payload("55555555"))
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    said = world.notice(sandbox.run("--session-start", stdin=world.payload("66666666")))
    assert not world.pending() and world.leaks("55555555") \
        and "not scheduled (age is not installed)" in world.hook_log() \
        and "age, which encrypts the backups, is not installed" in said, \
        f"age removed after setup: nothing is redacted, and the notice says why: {said}"


def test_a_key_that_is_not_a_key_apply_rewrites_nothing_and_names_the_recipients_file(sandbox, world):
    sandbox.backups_on()
    world.recipients.write_text("age1notakey\n")
    world.session("88888888", 0)
    original = world.file("88888888").read_bytes()
    result = sandbox.run("--apply", "--ended", ID["88888888"])
    assert result.code == NOT_REDACTING and world.file("88888888").read_bytes() == original \
        and str(world.recipients) in result.output and not world.backups(), \
        f"a key that is not a key: --apply rewrites nothing, and names the recipients file: {result}"


def test_a_key_that_is_not_a_key_a_session_end_schedules_nothing_and_a_start_says_why(sandbox, world, monkeypatch):
    sandbox.backups_on()
    world.recipients.write_text("age1notakey\n")
    world.session("88888888", 0)
    sandbox.run("--session-end", stdin=world.payload("88888888"))
    monkeypatch.setenv("SCRUBSCRIPT_SWEEP_MINUTES", "0")
    text = world.notice(sandbox.run("--session-start", stdin=world.payload("66666666")))
    assert not world.pending() and world.leaks("88888888") \
        and "not scheduled (the key in the recipients file cannot be used)" in world.hook_log() \
        and "not redacting" in text and "cannot be used" in text and "--setup" in text, \
        f"a key that is not a key: a session end schedules nothing, and a session start says why: {text}"


def test_once_the_key_is_fixed_the_next_sweep_scrubs_the_session_and_backs_it_up(sandbox, world, monkeypatch):
    # A sweep while the key is bad keeps its record; once the file is fixed, the next
    # sweep scrubs what ended meanwhile, with a backup.
    sandbox.backups_on()
    good = world.recipients.read_text()
    world.recipients.write_text("age1notakey\n")
    world.session("88888888", 0)
    monkeypatch.setenv("SCRUBSCRIPT_QUIET_MINUTES", "0")
    early = sweep(sandbox)
    world.recipients.write_text(good)
    result = sweep(sandbox)
    assert early.code == NOT_REDACTING and result.code == 0 and not world.leaks("88888888") and world.backups(), \
        f"once the key is fixed, the next sweep scrubs the session and backs it up: {early} {result}"
