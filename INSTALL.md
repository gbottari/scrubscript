# Installing without the plugin

Requirements are the same as for the plugin: Linux or macOS, Python 3.9 or later and gitleaks 8.19 or later.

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
