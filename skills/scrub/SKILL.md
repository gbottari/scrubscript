---
name: scrub
description: Redact secrets from Claude Code transcripts on demand with scrubscript, for sessions from before the plugin was installed, a session to scrub now, or a check that the setup works.
disable-model-invocation: true
argument-hint: "[all | <session-id>]"
---

scrubscript is the plugin's own script. Run it as:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scrubscript.py" --help
```

Read `--help` before anything else: it says what every flag does. Then run `--doctor`, and fix any `FAIL` line it prints before a scrub. A missing gitleaks is one of them: give the user the install command for their platform.

The argument says what to scrub: `all` is every session (`--all`), and a session id is that one session. With no argument, ask the user.

Two commands are the user's alone, and you never run them: `--setup` and `--restore` without `--identity`. Setup shows the recovery code that opens every backup, and a restore asks for it. Both refuse to run inside Claude Code. When `--doctor` or `--apply` says scrubscript is not redacting, or the user wants a redaction undone, give them the command to run in a terminal of their own, outside Claude Code, as `python3 <path>/scrubscript.py <flag>` with `${CLAUDE_PLUGIN_ROOT}` expanded to its full path. Never ask for the recovery code. If the user pastes it, tell them it is now in this session's transcript, where anything that reads it can open the backups made so far, and that running `--setup` again protects only the backups made after it.

In a transcript, `[redacted]` is what a scrub left and `[redacted:<id>]`, with a 12-character hex id, is what live redaction left. The id is random and tells nothing about the value. Both are undone by `--restore`, and neither is a secret to report.

Run without `--apply` first. A dry run lists what would be redacted, and never prints a secret's value. Show the user that list and get a yes before you rerun with `--apply`, which rewrites the files.

This session's own transcript is in use, so scrubscript skips it. It is scrubbed when the session ends.
