# Installing without the plugin

Requirements are the same as for the plugin: Linux or macOS, Python 3.9 or later, gitleaks 8.19 or later, and age for the backups.

Install the `scrubscript` command:

```bash
uv tool install git+https://github.com/gbottari/scrubscript   # or: pipx install git+https://…
```

Then register the hooks yourself in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "scrubscript --session-end",
            "timeout": 5
          }
        ]
      }
    ],
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "scrubscript --session-start",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

Last, choose about backups, in a terminal of your own and outside Claude Code. Until you do, scrubscript redacts nothing:

```bash
scrubscript --setup        # backups on: save the recovery code it shows once
scrubscript --no-backups   # or: redact with no undo
```

Either one scrubs the sessions that ended before you chose. See [Backups](README.md#backups) for the recovery code and `--restore`.
