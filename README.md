# scrubscript

Redacts secrets from a Claude Code session's transcript when the session ends.

Claude Code writes everything a session sees to plain JSONL files under `~/.claude/projects`: the `.env` you asked it to read, the token a command printed, the key you pasted into a prompt. Those files stay on disk, get backed up and synced, and are read by other tools. scrubscript finds the secrets in them with [gitleaks](https://github.com/gitleaks/gitleaks) and replaces each one with `[redacted]`, and it does so from a `SessionEnd` hook, so a secret does not sit there until you remember to clean up.

```diff
- {"type":"user","message":{"content":"export GITHUB_TOKEN=ghp_…  # 40 characters"}}
+ {"type":"user","message":{"content":"export GITHUB_TOKEN=[redacted]  # 40 characters"}}
```

Redacting a transcript limits where a leaked key can be read. It does not make the key safe again: rotate any key that leaked.

## Install

scrubscript needs Python 3.9 or newer and gitleaks 8.19 or newer (`brew install gitleaks`, or see [its install notes](https://github.com/gitleaks/gitleaks#installing)). It runs on Linux and macOS.

As a Claude Code plugin, which registers the `SessionEnd` hook for you:

```
/plugin install scrubscript --marketplace gbottari/scrubscript
```

As a command, for the dry run and for scrubbing sessions that already exist:

```bash
uv tool install git+https://github.com/gbottari/scrubscript   # or: pipx install git+https://…
```

With the command installed and no plugin, register the hook yourself in `~/.claude/settings.json`:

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
    ]
  }
}
```

## Use

```bash
scrubscript <session-id>             # dry run: what it would redact in one session
scrubscript --apply <session-id>     # rewrite that session's transcript, tool results and subagents
scrubscript --apply path/to/file     # or any file or folder
scrubscript --all --apply            # every session; later runs skip sessions untouched since
scrubscript --status                 # when the last full scrub ran, how many sessions changed since
```

Nothing is rewritten without `--apply`, and a secret's value is never printed.

The first `--all --apply` over a long history takes a while: each session is scanned on its own. Afterwards `--all` is incremental.

## What happens when a session ends

The hook has about 1.5 seconds, far too little for a scan, so it only schedules one. Fifteen minutes later scrubscript scrubs that session, unless the session was resumed or written to in the meantime, in which case it is left for the next pass. Where a systemd user manager runs, the scrub is a memory-capped transient unit. Elsewhere it is a detached process.

Each session end, and the output of each scrub, is logged in `~/.local/state/scrubscript/session-end.log`.

## How it redacts

- **Every line still parses.** In `.json` and `.jsonl` files an edited line must still be valid JSON. A match that would split an escape, or that runs from one string value into the next (a private key printed across two fields), is cut per string value instead. A file it cannot redact cleanly is left untouched and reported.
- **Secrets inside base64.** When gitleaks finds a secret only by decoding a base64 blob, scrubscript decodes the blob, redacts it, and encodes it again.
- **Sessions in use are skipped.** A session counts as in use while a process names it (an open file, a command line, Claude Code's session registry) or it was written in the last hour. A file that changes between the scan and the write is skipped too.
- **Until nothing is left.** Removing one secret can expose another beside it, so `--apply` rescans what it rewrote, up to three passes.
- **Modification times are kept**, so tools that sort sessions by time see no change.

## Your own rules

gitleaks' default rules do the detection. To add a shape they do not know, put gitleaks `[[rules]]` or `[[allowlists]]` tables in `~/.config/scrubscript/rules.toml`, or name a file with `--rules`:

```toml
[[rules]]
id = "acme-ticket"
description = "An internal ticket id"
regex = '''ACME-[A-Z0-9]{12}'''
```

Changing the rules voids the record of the last full scrub, so the next `--all` rescans every session.

## Backups

By default no copy of a rewritten file is kept, because a copy is a second place the secret lives. `--backup DIR` (or `SCRUBSCRIPT_BACKUP=DIR`, which the session-end scrub also reads) copies each original there first, readable only by you. Delete the folder once the leaked keys are rotated.

## Limits

- The secret is on disk for the whole session and for the delay after it. scrubscript shortens the exposure; it does not prevent it.
- A session that is killed fires no `SessionEnd` hook. Run `scrubscript --all --apply` now and then, or from a timer, to catch those.
- It depends on how Claude Code lays out its files (`~/.claude/projects/<project>/<session-id>.jsonl` and a folder beside it). A change there needs a change here.
- Detection is only as good as the rules: a password in a sentence has no shape to match.
- The memory cap on each scrub needs systemd. On macOS scrubs run uncapped.
- Whatever Claude Code sent to the model has already left your machine.

## Settings

Each is an environment variable.

| Variable | Default | What it sets |
| --- | --- | --- |
| `SCRUBSCRIPT_DELAY_MINUTES` | `15` | How long after a session ends its scrub starts |
| `SCRUBSCRIPT_QUIET_MINUTES` | `60` | How recently written a session must be to count as in use |
| `SCRUBSCRIPT_ENDED_QUIET_MINUTES` | `10` | The same, for the session-end scrub |
| `SCRUBSCRIPT_RULES` | `~/.config/scrubscript/rules.toml` | Your rules file |
| `SCRUBSCRIPT_BACKUP` | unset | Folder that receives each original before a rewrite |
| `SCRUBSCRIPT_MEMORY_MAX` | `2G` | Memory cap per scrub, under systemd |
| `SCRUBSCRIPT_GITLEAKS` | `gitleaks` | The gitleaks binary |
| `SCRUBSCRIPT_PROJECTS` | `~/.claude/projects` | Where the transcripts are |

## Tests

```bash
tests/scrubscript-test.sh
tests/session-end-test.sh
```

Both need gitleaks. They build their fake credentials at run time, so a secret scan over this repo finds nothing.

## Licence

MIT. See [LICENSE](LICENSE).
