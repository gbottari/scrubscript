# Settings

Each is an environment variable.

| Variable | Default | What it sets |
| --- | --- | --- |
| `SCRUBSCRIPT_DELAY_SECONDS` | `5` | How long after a session ends its scrub starts |
| `SCRUBSCRIPT_SWEEP_MINUTES` | `10` | The least time between two sweeps started by sessions starting |
| `SCRUBSCRIPT_QUIET_MINUTES` | `60` | How recently written a session must be for a scrub you run yourself to skip it, or for a sweep that does not know its process |
| `SCRUBSCRIPT_RULES` | `~/.config/scrubscript/rules.toml` | Your rules file |
| `SCRUBSCRIPT_AGE` | `age` | The age binary |
| `SCRUBSCRIPT_MEMORY_MAX` | `2G` | Memory cap per scrub, under systemd. A scrub that passes it is killed with SIGKILL, and `--all` says so in its closing lines |
| `SCRUBSCRIPT_GITLEAKS` | `gitleaks` | The gitleaks binary |
| `SCRUBSCRIPT_PROJECTS` | `projects` under `~/.claude`, or under `CLAUDE_CONFIG_DIR` | Where the transcripts are |

## Your own rules

gitleaks' default rules do the detection, with the additions [How it works](how-it-works.md) lists. To add a shape they do not know, put gitleaks `[[rules]]` or `[[allowlists]]` tables in `~/.config/scrubscript/rules.toml`, or name a file with `--rules`:

```toml
[[rules]]
id = "acme-ticket"
description = "An internal ticket id"
regex = '''ACME-[A-Z0-9]{12}'''
```

Changing the rules voids the record of the last full scrub, so the next `--all` rescans every session. So does a new gitleaks, and an update of scrubscript whose scan finds what the one before missed.
