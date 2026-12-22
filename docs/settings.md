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
| `SCRUBSCRIPT_STATE` | `scrubscript/last-full-scrub.json` under `XDG_STATE_HOME`, or under `~/.local/state` | The file that records the last full scrub, and so the folder scrubscript keeps its own files in |

`SCRUBSCRIPT_STATE` moves more than one file. Everything scrubscript keeps beside that file moves with it: the backups (`backups`), the hook log (`hooks.log`, and the older one beside it), the sweep records (`sweep-*.json`), the sweep's lock and start mark, the started marks (`started`), and the folders and marks for waiting, pending, restoring and restored files. Setting `XDG_STATE_HOME` moves them the same way.

`--restore` and `--rekey` look for backups only in that folder. If you set `SCRUBSCRIPT_STATE` or `XDG_STATE_HOME` for a scrub, set the same value when you run `--restore` or `--rekey`.

## Your own rules

gitleaks' default rules do the detection, with the additions [How it works](how-it-works.md) lists. To add a shape they do not know, put gitleaks `[[rules]]` or `[[allowlists]]` tables in `~/.config/scrubscript/rules.toml`, or name a file with `--rules`:

```toml
[[rules]]
id = "acme-ticket"
description = "An internal ticket id"
regex = '''ACME-[A-Z0-9]{12}'''
```

Changing the rules voids the record of the last full scrub, so the next `--all` rescans every session. So does a new gitleaks, and an update of scrubscript whose scan finds what the one before missed.
