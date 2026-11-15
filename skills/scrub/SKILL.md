---
name: scrub
description: Redact secrets from Claude Code transcripts on demand with scrubscript, for sessions from before the plugin was installed, a session to scrub now, or a check that the setup works.
disable-model-invocation: true
---

scrubscript is the plugin's own script. Run it as:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scrubscript.py" --help
```

Read `--help` before anything else: it says what every flag does. Then run `--doctor`, and fix any `FAIL` line it prints before a scrub. A missing gitleaks is one of them: give the user the install command for their platform.

Run without `--apply` first. A dry run lists what would be redacted, and never prints a secret's value. Show the user that list and get a yes before you rerun with `--apply`, which rewrites the files.

This session's own transcript is in use, so scrubscript skips it. It is scrubbed when the session ends.
