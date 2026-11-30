"""Which session a path belongs to.

Claude Code names a project's folder after its working directory, so that folder can
hold the id of another session, as a scratch folder does. A process naming that other
session must not make this one count as in use: a restore, a scrub of the path and the
sweep all go on. A process naming this session itself still stops them.
"""

import pytest

from conftest import fresh_token, session_id

OTHER = session_id("aaaaaaaa")
SID = session_id("bbbbbbbb")


@pytest.fixture
def transcript(sandbox):
    """A transcript of SID in a project folder named after a scratch folder of OTHER."""
    sandbox.backups_on()
    project = sandbox.projects / f"-home-someone--cache-{OTHER}-scratchpad-work"
    project.mkdir()
    return project / f"{SID}.jsonl"


def write_token(path):
    token = fresh_token()
    path.write_text(f'{{"m":"GITHUB_TOKEN={token}"}}\n')
    return token


def test_the_folders_session_does_not_stop_a_restore_a_sweep_or_a_scrub(sandbox, transcript, holder):
    token = write_token(transcript)
    result = sandbox.run("--apply", "--ended", SID)
    assert token not in transcript.read_text(), f"the scrub redacts the transcript: {result}"

    holder(OTHER)
    result = sandbox.run("--restore", "--identity", str(sandbox.key), str(transcript))
    assert result.code == 0 and token in transcript.read_text(), \
        f"a process naming the session in the folder's name does not stop a restore: {result}"

    # The sweep's queue waits for a session started a moment ago: this one, not the other.
    started = sandbox.state.parent / "started" / OTHER
    started.parent.mkdir(parents=True)
    started.touch()
    result = sandbox.run("--sweep")
    assert token not in transcript.read_text(), \
        f"a session just started under the folder's id does not hold up the sweep: {result}"
    started.unlink()

    token = write_token(transcript)
    result = sandbox.run("--apply", str(transcript))
    assert token not in transcript.read_text(), f"nor a scrub of the path: {result}"


def test_this_session_still_stops_a_restore_and_a_scrub(sandbox, transcript, holder):
    write_token(transcript)
    sandbox.run("--apply", "--ended", SID)
    holder(SID)

    result = sandbox.run("--restore", "--identity", str(sandbox.key), str(transcript))
    assert result.code == 1 and "a process still names its session" in result.output, \
        f"a process naming this session still stops a restore: {result}"

    result = sandbox.run("--apply", str(transcript))
    assert "a process still names it" in result.output, f"and a scrub of the path: {result}"
