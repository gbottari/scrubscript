# Installing without the plugin

Requirements are the same as for the plugin: Linux or macOS, Python 3.9 or later, gitleaks 8.19.1 or later, and age, which encrypts the backups: without it, scrubscript redacts nothing.

Install the `scrubscript` command:

```bash
uv tool install scrubscript   # or: pipx install scrubscript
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

Last, set up backups, in a terminal of your own and outside Claude Code. Until you do, scrubscript redacts nothing:

```bash
scrubscript --setup        # save the recovery code it shows once
```

It then scrubs the sessions that ended before it ran. See [Backups](docs/backups.md) for the recovery code and `--restore`.
