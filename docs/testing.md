# Testing

The tests are pytest tests in `tests/`. They need gitleaks and age 1.3 or later on PATH, and [uv](https://docs.astral.sh/uv/) to install pytest and mutmut, which are development dependencies only: scrubscript itself has none.

```sh
uv run pytest
```

Every test builds its own config folder, state and registry in a temporary folder and points scrubscript at them, so no test reads your transcripts or writes your state. Most tests run scrubscript in the test's own process, through `main(argv)` on a freshly loaded module, as a new process would load it; a few run `scrubscript.py` by path, for the command line itself.

Some tests run only when their marker is named:

| Marker | What it runs | Where |
| --- | --- | --- |
| `package` | builds the package and runs the audit through uvx, with a fresh home folder | CI's package job |
| `real_session` | one real Claude Code session with the plugin loaded; needs `claude` on PATH and no login | CI's real-session job |
| `manual` | live redaction and the way back from a rewind, in logged-in sessions saved in your own config folder | by hand only, with `SCRUBSCRIPT_MANUAL_TESTS=1` set as well |

```sh
uv run pytest -m real_session
```

### What the manual tests leave behind

Neither manual test removes its sessions' project folders from `~/.claude/projects`, or from `projects` under `CLAUDE_CONFIG_DIR`.

- **The rewind test** leaves one project folder, the session's copies in `file-history/<session id>`, and its state in `~/.cache/scrubscript-rewind-test-state` until the next run deletes it. An installed scrubscript also scrubs the session 10 minutes after it ends.
- **The live-redaction test** leaves two project folders, one per session. It runs the checkout's hooks with your real state: they log there and, once backups are set up, scrub each session 2 minutes after it ends, with the backups there too.

This lists the project folders and what is in them:

```sh
find "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/projects/" -maxdepth 2 \
  \( -path '*--cache-scrubscript-rewind-*' -o -path '*-test-live-redaction-on-keeps-*' \)
```

Wait until the scheduled scrubs have run. Before you delete a folder, check in its `.jsonl` transcript that the prompt is the test's: an edit of `deploy.env` for the rewind test, five numbered steps for the live one. For the rewind test, delete `file-history/<session id>` too; the id is the transcript's name.

## Mutation testing

[mutmut](https://mutmut.readthedocs.io/) changes `scrubscript.py` one small mutation at a time and runs the tests that call the changed function; a mutant that no test fails on marks a behaviour no test checks. It needs Python 3.10 or later.

```sh
uv run --python 3.13 mutmut run --max-children 2
uv run --python 3.13 mutmut results
```

A run makes about 4,800 mutants. With two children it took about 9 hours on a laptop, and each child, a whole test run, can use up to 900 MB: raise `--max-children` only as far as memory allows. A run that stops goes on from where it was the next time.

mutmut credits a test only with the code it calls in its own process, which is why the tests call `main(argv)` rather than start the script: a mutant in code that only a separate process runs is reported as having no tests. Its work goes to `mutants/`, which git ignores. `mutmut run 'scrubscript.x_sessions_of*'` limits a run to the functions named.
