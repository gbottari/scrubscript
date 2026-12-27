"""Backups are mandatory.

Until the user runs --setup, no scrub rewrites a file and each session start says so;
a dry run and --filter still work. An install that chose the removed --no-backups is
treated the same, and told why. --setup keeps only the public key and shows the
recovery code once, on a terminal; it refuses to run without one or inside Claude Code,
and scrubs what ended before it ran. A set-up install whose age is gone redacts nothing.
"""

import base64
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

import pytest

import conftest
from conftest import REPO, at_terminal, fresh_token, session_id

ID = {name: session_id(name) for name in ("11111111", "22222222", "33333333", "44444444",
                                          "55555555", "66666666", "88888888")}
NOT_REDACTING = 4
# A classic age secret key, or a post-quantum one from age 1.3's age-keygen -pq.
RECOVERY_CODE = r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+"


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
    subprocess.run(["age-keygen", "-pq", "-o", str(key)], check=True, capture_output=True)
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


def test_the_first_sweep_after_a_wait_looks_back_a_day_before_the_wait_began(sandbox, world):
    # The wait began five days ago. A session last written five and a half days ago is
    # in the look-back; one written seven days ago is not.
    world.sweep_not_due()
    (world.state / "waiting-since").touch()
    then = time.time() - 5 * 86400
    os.utime(world.state / "waiting-since", (then, then))
    world.session("33333333", 5 * 1440 + 720)
    world.session("44444444", 7 * 1440)
    sandbox.backups_on()
    result = sweep(sandbox)
    assert result.code == 0 and not world.leaks("33333333") and world.leaks("44444444"), \
        f"the first sweep after a wait looks back to a day before it began, and no further: {result}"
    assert not (world.state / "waiting-since").exists(), "and clears the mark of the wait"


class Tty:
    def __init__(self, tty):
        self.tty = tty

    def isatty(self):
        return self.tty


@pytest.mark.parametrize("claudecode, stdin, stdout, own", [
    (None, True, True, True),
    ("1", True, True, False),
    (None, False, True, False),
    (None, True, False, False),
], ids=["a terminal", "inside Claude Code", "input not a terminal", "output not a terminal"])
def test_at_own_terminal_needs_both_streams_on_a_terminal_and_no_claude_code(monkeypatch, claudecode, stdin, stdout, own):
    """The unit twin of the refusal tests run at a real terminal."""
    if claudecode:
        monkeypatch.setenv("CLAUDECODE", claudecode)
    else:
        monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.setattr(sys, "stdin", Tty(stdin))
    monkeypatch.setattr(sys, "stdout", Tty(stdout))
    found = conftest.scrubscript.at_own_terminal()
    monkeypatch.undo()
    assert found is own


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
    assert result.err == ("scrubscript: run --setup yourself, in a terminal and outside Claude Code: the recovery "
                          "code it shows would otherwise be written to a session's transcript and sent to the model. "
                          f"The command to run there:\n  python3 {shlex.quote(str(REPO / 'scrubscript.py'))} --setup\n"), \
        f"a refused --setup says why: {result}"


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
    shown = re.search(RECOVERY_CODE, result.output)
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


# What --setup shows, from the alternate screen to leaving it, around the recovery code.
SCREEN = ("\x1b[?1049h\x1b[H"
          "This is your scrubscript recovery code. It is shown this once and kept nowhere on this machine:\n\n"
          "    {code}\n\n"
          "Save it now, in a password manager. It is the only way to open a backup: --restore asks for it.\n"
          "Never paste it into a Claude Code session, where it would be written to the transcript.\n"
          "This screen is cleared when you press Enter.\n"
          "\nPress Enter once the code is saved. "
          "\x1b[?1049l")
RECIPIENTS_HEADER = ("# The public key scrubscript encrypts its backups to. Its secret half is the\n"
                     "# recovery code --setup showed once; it is kept nowhere on this machine.\n"
                     "# age refuses to mix post-quantum and classic keys: a key added here must be post-quantum too.\n")
AGAIN = ("Backups made before this keep needing the recovery code you had then; the new one opens "
         "the backups made from now on. To move the older ones onto the new key, run `{command} --rekey` "
         "and give it the code you had then.\n")


def at_own_terminal(module):
    """Run as if at a terminal of the user's own: the in-process twin of at_terminal."""
    module.at_own_terminal = lambda: True


def setup_here(sandbox):
    """Run --setup in-process at a stand-in terminal, pressing Enter at its prompt."""
    return sandbox.run("--setup", stdin=b"\n", patch=at_own_terminal)


def age_folder(sandbox, keygen=None):
    """A folder holding an age that runs the real one and, if given, an age-keygen script; its age."""
    folder = sandbox.root / "age-bin"
    folder.mkdir()
    age = folder / "age"
    age.write_text(f'#!/bin/sh\nexec "{shutil.which("age")}" "$@"\n')
    age.chmod(0o755)
    if keygen:
        (folder / "age-keygen").write_text(keygen.replace("REAL", shutil.which("age-keygen")))
        (folder / "age-keygen").chmod(0o755)
    return age


@pytest.mark.parametrize("before", ["fresh", "no-backups", "set up"])
def test_setup_in_process_shows_the_code_once_keeps_the_public_key_and_scrubs_what_ended_meanwhile(
        sandbox, unset, before):
    """The twin of the terminal test above, run in-process so mutation testing sees it.

    A fresh install has no config folder and no no-backups mark, and a set-up one is
    told its old code still opens its old backups.
    """
    if before == "fresh":
        shutil.rmtree(sandbox.config.parent)
    elif before == "no-backups":
        (sandbox.config / "no-backups").touch()
    else:
        sandbox.backups_on()
    waiting = unset.state / "waiting-since"
    if before != "set up":
        sandbox.run("--session-start", stdin=unset.payload("22222222"))
        then = time.time() - 5 * 86400
        os.utime(waiting, (then, then))
    unset.session("44444444", 5 * 1440 + 720)

    result = setup_here(sandbox)
    shown = re.findall(RECOVERY_CODE, result.output)
    assert result.code == 0 and len(shown) == 1, f"setup exits 0 and shows one recovery code: {result}"
    code = shown[0]
    caught_up = "Scrubbing the sessions that ended in the meantime...\n"
    said = (SCREEN.format(code=code) + "Backups are on: every redaction can be undone with the recovery code "
            "you saved.\n" + (AGAIN.format(command=conftest.scrubscript.own_command()) if before == "set up" else "") + caught_up)
    assert result.out.decode().startswith(said), f"setup shows the code on its own screen, then catches up: {result}"
    assert result.out.count(code.encode()) == 1, "the recovery code is shown once"
    recipient = subprocess.run(["age-keygen", "-y"], input=code + "\n", capture_output=True, text=True).stdout
    assert code.startswith("AGE-SECRET-KEY-PQ-1") and recipient.startswith("age1pq1") \
        and unset.recipients.read_text() == RECIPIENTS_HEADER + recipient, \
        f"setup keeps the public half of the code it showed, and nothing else: {unset.recipients.read_text()}"
    assert not (sandbox.config / "no-backups").exists(), "setup leaves no no-backups mark"
    for path in sandbox.root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            assert code.encode() not in path.read_bytes(), f"the recovery code is in no file: {path}"
    if before != "set up":
        assert not unset.leaks("11111111") and not unset.leaks("44444444") and not waiting.exists(), \
            f"the catch-up scrubs what ended since the wait began, and clears its mark: {result}"
        assert re.search(r"sweep: 2 session\(s\) scanned, 0 failed", result.output), \
            f"the catch-up is a sweep, and says what it did: {result}"


def test_setup_runs_the_age_keygen_beside_the_age_it_is_given(sandbox, monkeypatch):
    calls = sandbox.root / "keygen-calls"
    age = age_folder(sandbox, f'#!/bin/sh\necho "run $*" >> "{calls}"\nexec "REAL" "$@"\n')
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(age))
    result = setup_here(sandbox)
    ran = calls.read_text().splitlines() if calls.exists() else []
    assert result.code == 0 and ran == ["run -pq", "run -y"], \
        f"setup runs the age-keygen beside SCRUBSCRIPT_AGE, not the one on PATH: {ran} {result}"


def classic_recipient(sandbox):
    """The public half of a new classic X25519 age key."""
    key = sandbox.root / "classic.key"
    subprocess.run(["age-keygen", "-pq=false", "-o", str(key)], check=True, capture_output=True)
    return subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True).stdout


def test_setup_with_an_age_keygen_that_makes_no_post_quantum_key_refuses(sandbox, monkeypatch):
    # The age-keygen of age 1.2 and earlier, which has no -pq.
    age = age_folder(sandbox, '#!/bin/sh\n[ "$1" = -pq ] && { echo "flag provided but not defined: -pq" >&2; exit 2; }\n'
                              'exec "REAL" "$@"\n')
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(age))
    refused(sandbox, setup_here(sandbox), "age-keygen could not make a post-quantum key, which takes age 1.3 or later "
                                          f"({conftest.scrubscript.install_hint('age')}): flag provided but not defined: -pq")


def test_setup_makes_a_post_quantum_key_that_opens_its_backups(sandbox, world):
    world.session("88888888", 0)
    result = setup_here(sandbox)
    code = re.search(RECOVERY_CODE, result.output).group(0)
    recipients = world.recipients.read_text()
    assert code.startswith("AGE-SECRET-KEY-PQ-1") and "\nage1pq1" in recipients \
        and "post-quantum key" not in result.output, f"setup makes a post-quantum key when it can: {result}"
    sandbox.run("--apply", "--ended", ID["88888888"])
    backup = world.backups()[0]
    opened = subprocess.run(["age", "--decrypt", "-i", "-", str(backup)], input=f"{code}\n".encode(),
                            capture_output=True)
    assert not world.leaks("88888888") and opened.returncode == 0 and base64.b64encode(world.token.encode()) in opened.stdout, \
        f"the scrub's backup opens with the post-quantum recovery code: {opened.stderr}"


def test_a_recipients_file_mixing_post_quantum_and_classic_keys_redacts_nothing_and_says_why(sandbox, world):
    # A user who adds a classic key of their own beside the post-quantum one --setup made.
    sandbox.backups_on()
    world.recipients.write_text(world.recipients.read_text() + classic_recipient(sandbox))
    world.session("88888888", 0)
    original = world.file("88888888").read_bytes()
    result = sandbox.run("--apply", "--ended", ID["88888888"])
    assert result.code == NOT_REDACTING and world.file("88888888").read_bytes() == original \
        and "can't mix post-quantum and classic recipients" in result.output and str(world.recipients) in result.output, \
        f"a recipients file mixing key kinds: nothing is redacted, and age's reason is given: {result}"


@pytest.mark.parametrize("kind", ["classic", "SSH"])
def test_a_classic_key_alone_still_gets_backups_and_doctor_and_each_session_start_say_to_replace_it(
        sandbox, world, monkeypatch, kind):
    # A backup a quantum computer could open is still safer than the secret left in the transcript.
    if kind == "classic":
        world.recipients.write_text(classic_recipient(sandbox))
    else:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(sandbox.root / "id")], check=True)
        world.recipients.write_text((sandbox.root / "id.pub").read_text())
    world.sweep_not_due()
    world.session("88888888", 0)
    applied = sandbox.run("--apply", "--ended", ID["88888888"])
    doctor = sandbox.run("--doctor")
    said = world.notice(sandbox.run("--session-start", stdin=world.payload("66666666")))
    assert applied.code == 0 and not world.leaks("88888888") and world.backups(), \
        f"a {kind} key alone: the scrub redacts and backs up: {applied}"
    assert doctor.code == 1 and re.search(r"^FAIL .*not a post-quantum age key.*--setup", doctor.output, re.M), \
        f"a {kind} key alone: --doctor fails and names --setup: {doctor}"
    assert "not a post-quantum age key" in said and "--setup" in said \
        and "classic backup key" in world.hook_log(), f"a {kind} key alone: a session start says to replace it: {said}"


@pytest.mark.parametrize("recipients", ["a comment that is not UTF-8", "a hardware-token key"])
def test_a_post_quantum_recipients_file_gets_no_notice_and_the_sweep_still_starts(sandbox, world, monkeypatch,
                                                                                    recipients):
    # age accepts both; the hardware-token key is checked by its prefix alone, so
    # age is not asked to encrypt to it.
    sandbox.backups_on()
    if recipients == "a comment that is not UTF-8":
        world.recipients.write_bytes(b"# caf\xe9\n" + world.recipients.read_bytes())
    else:
        world.recipients.write_text(world.recipients.read_text() + "age1tagpq1qqqq\n")
        monkeypatch.setattr(conftest.scrubscript, "RECIPIENTS", world.recipients)
        assert conftest.scrubscript.post_quantum_recipients(), "a hardware-token key is post-quantum"
        return
    world.session("88888888", 300)
    result = sandbox.run("--session-start", stdin=world.payload("66666666"))
    assert not result.output and "sweep started" in world.hook_log() and "failed" not in world.hook_log(), \
        f"{recipients}: no notice, and the sweep still starts: {result} {world.hook_log()}"
    assert sandbox.run("--doctor").code == 0, "and --doctor passes"


def test_doctor_passes_a_post_quantum_key(sandbox):
    sandbox.backups_on()
    result = sandbox.run("--doctor")
    assert "post-quantum" not in result.output, f"--doctor says nothing about a post-quantum key: {result}"


def refused(sandbox, result, says):
    """Assert that a setup failed with this message alone, showed no code and recorded nothing."""
    assert result.code == 1 and result.err == f"scrubscript: {says}\n" and "AGE-SECRET-KEY" not in result.output \
        and b"\x1b[?1049h" not in result.out and not (sandbox.config / "backup-recipients.txt").exists(), \
        f"setup fails with {says!r}, shows no code and records nothing: {result}"


def test_setup_in_process_with_no_age_says_how_to_install_it(sandbox, monkeypatch):
    # age-keygen is still on PATH: the age is what is missing.
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(sandbox.root / "no-age"))
    result = setup_here(sandbox)
    refused(sandbox, result, f"age is not installed, and it encrypts the backups. Install it "
                             f"({conftest.scrubscript.install_hint('age')}), then run --setup again. Nothing was changed.")


def test_setup_in_process_with_age_but_no_age_keygen_says_age_is_not_installed(sandbox, monkeypatch):
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(age_folder(sandbox)))
    monkeypatch.setenv("PATH", str(sandbox.bin))
    result = setup_here(sandbox)
    refused(sandbox, result, f"age is not installed, and it encrypts the backups. Install it "
                             f"({conftest.scrubscript.install_hint('age')}), then run --setup again. Nothing was changed.")


@pytest.mark.parametrize("prints", ["a key", "no key"])
def test_setup_in_process_whose_age_keygen_fails_says_so(sandbox, monkeypatch, prints):
    # One prints a key all the same, so only its exit status says it failed; the other
    # prints no key, and a byte that is not UTF-8. Each one's error holds such a byte too.
    made = '"REAL" "$@" 2>/dev/null' if prints == "a key" else "printf '\\377\\n'"
    age = age_folder(sandbox, f"#!/bin/sh\n{made}\nprintf 'keygen \\377 failed\\n' >&2\nexit 1\n")
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(age))
    refused(sandbox, setup_here(sandbox), "age-keygen could not make a post-quantum key, which takes age 1.3 or later "
                                          f"({conftest.scrubscript.install_hint('age')}): keygen � failed")


def test_setup_in_process_whose_test_backup_cannot_be_opened_says_why(sandbox, monkeypatch):
    # An age that seals nothing and exits 0; what it says when sealing is the reason given.
    sandbox.tool("broken-age", "#!/bin/sh\ncat > /dev/null\ncase \"$1\" in\n"
                               "  --decrypt) echo 'open failed' >&2 ;;\n  *) printf 'seal \\377 failed\\n' >&2 ;;\nesac\n")
    monkeypatch.setenv("SCRUBSCRIPT_AGE", str(sandbox.bin / "broken-age"))
    refused(sandbox, setup_here(sandbox),
            "age could not make and open a test backup, so backups were not set up: seal � failed")


@pytest.mark.parametrize("due",[True, False], ids=["a sweep starts", "no sweep due"])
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
