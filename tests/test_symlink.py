"""The folders scrubscript reads, reached through symlinks, as when a home folder sits on another volume.

A session that ends or starts with its projects folder, or one project's folder, behind
a link has its prompt history, debug log and the rest beside the projects folder
scrubbed too, since those are found from the folder named in the hook's transcript
path. With the config and state folders behind links, a restore finds a file's backups,
a scrub's and live redaction's, given the file by its link or its real path, and the
sweep scrubs again what the restore put back.
"""

import json
import os

import pytest

from conftest import fresh_token, session_id

SID = session_id("44444444")


def leaked(*pairs):
    """The files, of (path, token) pairs, that still hold their token."""
    return [str(path) for path, token in pairs if token in path.read_text()]


@pytest.mark.parametrize("linked", ["projects", "project"])
def test_a_session_through_a_linked_projects_folder_reaches_the_files_beside_it(sandbox, monkeypatch, linked):
    """The projects folder, or one project's folder, is a link into another volume.

    The session's transcript is reached through the link, as Claude Code names it, and
    its prompt history and debug log sit in the config folder.
    """
    config = sandbox.root / linked / "claude"
    volume = sandbox.root / linked / "volume"
    if linked == "projects":
        (config).mkdir(parents=True)
        (volume / "projects" / "-x").mkdir(parents=True)
        (config / "projects").symlink_to(volume / "projects")
    else:
        (config / "projects").mkdir(parents=True)
        (volume / "-x").mkdir(parents=True)
        (config / "projects" / "-x").symlink_to(volume / "-x")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config))
    sandbox.backups_on()
    args_file = sandbox.root / "args"
    # The probe for a user manager is the --scope call; every other call starts a unit,
    # whose arguments are kept so the test can run its scrub in the foreground.
    sandbox.tool("systemd-run", f"""#!/bin/sh
case " $* " in *" --scope "*) exit ${{FAKE_PROBE_EXIT:-0}} ;; esac
printf '%s\\n' "$@" > "{args_file}"
exit 0
""")

    def scheduled_projects():
        lines = args_file.read_text().splitlines() if args_file.exists() else []
        return next((line.split("=", 2)[2] for line in lines if line.startswith("--setenv=SCRUBSCRIPT_PROJECTS=")), None)

    transcript = config / "projects" / "-x" / f"{SID}.jsonl"
    history = config / "history.jsonl"
    debug = config / "debug" / f"{SID}.txt"
    debug.parent.mkdir()
    payload = json.dumps({"session_id": SID, "reason": "exit", "source": "startup", "transcript_path": str(transcript)})
    tokens = [fresh_token() for _ in range(3)]
    transcript.write_text(json.dumps({"m": f"token {tokens[0]}"}) + "\n")
    history.write_text(json.dumps({"display": f"my token {tokens[1]}", "pastedContents": {}, "sessionId": SID}) + "\n")
    debug.write_text(f"Authorization: token {tokens[2]}\n")
    files = list(zip((transcript, history, debug), tokens))

    sandbox.run("--session-end", stdin=payload.encode())
    assert scheduled_projects() == str(config / "projects"), \
        f"{linked} behind a link: the session end names the config's projects folder: {scheduled_projects()}"

    # The scrub that unit would run, in the foreground, with what it was told.
    monkeypatch.setenv("FAKE_PROBE_EXIT", "1")
    monkeypatch.setenv("SCRUBSCRIPT_PROJECTS", scheduled_projects())
    sandbox.run("--apply", "--ended", SID)
    assert leaked(*files) == [], \
        f"{linked} behind a link: the scrub it schedules reaches the prompt history and the debug log"
    monkeypatch.delenv("SCRUBSCRIPT_PROJECTS")
    monkeypatch.delenv("FAKE_PROBE_EXIT")

    args_file.unlink()
    sandbox.run("--session-start", stdin=payload.encode())
    assert scheduled_projects() == str(config / "projects"), \
        f"{linked} behind a link: the session start sweeps the config's projects folder: {scheduled_projects()}"


@pytest.fixture
def linked(sandbox, monkeypatch):
    """A config folder, a state folder and a folder of files, each reached through a link."""
    sandbox.backups_on()
    real = sandbox.root / "real"
    for folder in ("claude/projects/-x", "state", "files"):
        (real / folder).mkdir(parents=True)
    for name, target in (("claude-link", "claude"), ("state-link", "state"), ("files-link", "files")):
        (sandbox.root / name).symlink_to(real / target)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(sandbox.root / "claude-link"))
    monkeypatch.setenv("SCRUBSCRIPT_STATE", str(sandbox.root / "state-link" / "last-full-scrub.json"))
    return real


@pytest.mark.parametrize("by", ["link", "real"])
def test_a_restore_given_either_path_finds_the_backups_and_the_sweep_scrubs_again(sandbox, linked, by):
    """A backup is filed under the file's resolved path, and the sweep finds the file the restore queued."""
    transcript = linked / "claude" / "projects" / "-x" / f"{SID}.jsonl"
    history = linked / "claude" / "history.jsonl"
    tokens = fresh_token(), fresh_token()
    transcript.write_text(json.dumps({"m": f"token {tokens[0]}"}) + "\n")
    history.write_text(json.dumps({"display": f"my token {tokens[1]}", "pastedContents": {}, "sessionId": SID}) + "\n")
    files = list(zip((transcript, history), tokens))

    scrub = sandbox.run("--apply", "--ended", SID)
    assert leaked(*files) == [], f"a scrub by session id through a linked config folder: {scrub}"

    root = sandbox.root / "claude-link" if by == "link" else linked / "claude"
    restore = sandbox.run("--restore", "--identity", str(sandbox.key),
                          str(root / "projects" / "-x" / f"{SID}.jsonl"), str(root / "history.jsonl"))
    assert len(leaked(*files)) == 2, f"a restore given the {by} path puts both files back: {restore}"

    sweep = sandbox.run("--sweep")
    assert leaked(*files) == [] and os.listdir(linked / "state" / "restored") == [], \
        f"the sweep scrubs again what the restore given the {by} path put back: {sweep}"


def test_a_file_scrubbed_by_its_real_path_restores_by_its_link(sandbox, linked):
    notes = linked / "files" / "notes.txt"
    token = fresh_token()
    notes.write_text(f"GITHUB_TOKEN={token}\n")
    scrub = sandbox.run("--apply", str(notes))
    assert token not in notes.read_text(), f"the scrub redacts the file: {scrub}"
    restore = sandbox.run("--restore", "--identity", str(sandbox.key), str(sandbox.root / "files-link" / "notes.txt"))
    assert token in notes.read_text(), f"a file scrubbed by its real path restores by its link: {scrub} {restore}"


def test_a_live_backup_filed_through_the_link_restores_given_the_real_path(sandbox, linked):
    """Live redaction files its backup with the transcript as Claude Code names it, through the link."""
    transcript = linked / "claude" / "projects" / "-x" / f"{SID}.jsonl"
    value = fresh_token()
    transcript.write_text('{"m":"start"}\n')
    filtered = sandbox.run("--filter", "--live", str(sandbox.root / "claude-link" / "projects" / "-x" / f"{SID}.jsonl"),
                           stdin=f"here is {value}\n".encode())
    with open(transcript, "a") as f:
        f.write(json.dumps({"m": filtered.output}) + "\n")
    assert value not in transcript.read_text(), f"live redaction removes the value: {filtered}"
    restore = sandbox.run("--restore", "--identity", str(sandbox.key), str(transcript))
    assert value in transcript.read_text(), \
        f"a live backup filed through the link restores given the real path: {filtered} {restore}"
