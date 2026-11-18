<h1 align="center">scrubscript</h1>

<p align="center">
  Keep secrets out of your Claude Code transcripts.
</p>

<p align="center">
  <a href="https://github.com/gbottari/scrubscript/actions/workflows/ci.yml"><img src="https://github.com/gbottari/scrubscript/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://github.com/gbottari/scrubscript/releases/latest"><img src="https://img.shields.io/github/v/release/gbottari/scrubscript" alt="Latest release"/></a>
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-blue" alt="Platforms: Linux, macOS"/>
</p>

Claude Code writes everything a session sees to plain JSONL files under `~/.claude/projects`: the `.env` you asked it to read, the token a command printed, the key you pasted into a prompt. They stay on disk after the session is over, where anything that reads your home folder reads them too: a backup, a sync client, a search index, the next tool you install.

**Every change scrubscript makes to a file can be undone** by whoever holds your recovery code. Before it rewrites a file it keeps what it is about to replace, encrypted to a key whose secret half is that code, and nothing on your machine can open it without the code. [What this does not cover](#what-cannot-be-undone).

scrubscript is a pair of Claude Code hooks. A few seconds after a session ends it scans that session's transcript, tool results, subagents and prompt history with [gitleaks](https://github.com/gitleaks/gitleaks) and replaces each secret with `[redacted]`:

```diff
- {"type":"user","message":{"content":"export GITHUB_TOKEN=ghp_8fK2mQx9Lr4T…"}}
+ {"type":"user","message":{"content":"export GITHUB_TOKEN=[redacted]"}}
```

- **Nothing to remember.** The scrub is scheduled by the hook. No cron job, no command to run before you share a session.
- **The transcript still works.** Every edited line is still valid JSON, modification times are kept, and a session you reopen with `claude --resume` is not touched while it is open. It is scrubbed again when it ends.
- **A killed session is covered too.** A crash or a closed terminal pane runs no hook, so the next session to start scrubs what that one left.
- **It finds the awkward ones.** A key printed across two JSON fields, a token that ends on an escaped quote, a secret that only shows once a base64 blob is decoded, a private key spread over many lines.
- **A pasted secret is cleaned in three places.** Besides the transcript, Claude Code keeps what you type in `~/.claude/history.jsonl` and a large paste in `~/.claude/paste-cache`. Both are scrubbed with the session.

Redacting a transcript limits where a leaked key can be read. It does not make the key safe again: rotate any key that leaked.

## 🚀 Install

Requirements: Linux or macOS, Python 3.9 or later and gitleaks 8.19 or later (`brew install gitleaks`, or see [its install notes](https://github.com/gitleaks/gitleaks#installing)).

In a terminal:

```
claude plugin install scrubscript --marketplace gbottari/scrubscript
```

The install notes one option not set: that is live redaction, off by default and [turned on in `/config`](#live-redaction).

The plugin registers two hooks, `SessionEnd` and `SessionStart`. Then choose about backups, which needs [age](https://github.com/FiloSottile/age) (`brew install age`, or your package manager). Until you choose, scrubscript redacts nothing, and each session start says so with the whole command, ready to paste into a terminal:

```
scrubscript is not redacting until you choose about backups. In a terminal, run `python3 /…/plugins/…/scrubscript.py --setup` …
```

There is no folder to find: the notice spells out the plugin's own path. Asking your agent to do it gets you the same line, because `--setup` refuses to run inside Claude Code and prints the command for you instead.

Run `--setup` in a terminal of your own, outside Claude Code. It makes a key pair, keeps the public half in `~/.config/scrubscript`, and shows the secret half once, as your recovery code. Save the code in a password manager, then press Enter: the code is cleared from the screen and kept nowhere on the machine. Run it in a terminal no agent can read: one that a terminal multiplexer lets agents read, for example, shows them the code while it is on the screen. To redact with no undo instead, run `--no-backups`. Either one then scrubs the sessions that ended while you had not chosen, however long ago.

To see it work, end a session, then read `~/.local/state/scrubscript/hooks.log` (under `$XDG_STATE_HOME` instead, when you set it):

```
2026-11-14T18:55:15-0300 SessionEnd reason=prompt_input_exit session=c25e2e65-…: scrub scheduled in 5 s
redacted 2 secret(s) in /home/you/.claude/projects/-home-you-app/c25e2e65-….jsonl: 1 github-pat, 1 aws-access-token
```

### Past sessions

The hooks scrub the sessions that end after you install the plugin, and the first sweep looks back one day. Older transcripts still hold whatever they held. To scrub every one of them, type this in any session:

```
/scrubscript:scrub all
```

The skill shows what it would redact and applies the redactions only after you say yes. It costs no context until you type it, because Claude Code never loads it on its own. Give it a session id instead of `all` to scrub one session now, or ask it for anything else scrubscript does, such as adding a rule of your own.

To run scrubscript without the plugin, see [INSTALL.md](INSTALL.md).

## 🧩 Where it fits

There are three other ways to keep secrets out of agent transcripts, and each one leaves a gap:

- **A sweep you run by hand or from cron** cleans what is already on disk, across many agents, but only when it runs. Until then the secret sits there.
- **Redacting tool output as it arrives** keeps a secret from being written at all, but only for the tools it wraps. What you paste into a prompt is already in the transcript.
- **Guards that block the read** stop `cat .env` and `printenv`. They cannot stop a command that prints a token nobody expected.

| Job | scrubscript | Sweep tools | Live output redaction | Read guards |
| --- | :-: | :-: | :-: | :-: |
| Remove a secret that is already in a transcript | ✅ | ✅ | ❌ | ❌ |
| Clean the prompt history, debug logs and edited-file copies too | ✅ | some | ❌ | ❌ |
| Run by itself when a session ends | ✅ | ❌ | ✅ | ✅ |
| Cover a secret you pasted into the prompt | ✅ | ✅ | ❌ | ❌ |
| Cover a secret a command printed unexpectedly | ✅ | ✅ | ✅ | ❌ |
| Keep the secret from reaching the transcript at all | opt-in | ❌ | ✅ | ✅ |

They combine well: a guard or live redaction in front, scrubscript behind for what gets through. scrubscript has a live redaction of its own, [off until you turn it on](#live-redaction), which also covers the prompt.

Use something else when you want one tool for many agents. [agentsweep](https://github.com/Ishannaik/agent-sweep) and [agentscrub](https://github.com/ppravdin/agentscrub) cover Codex, Cursor, Gemini CLI and more, and keep a backup of everything they rewrite by default.

## 🧹 Use

```bash
scrubscript <session-id>             # dry run: what it would redact in one session
scrubscript --apply <session-id>     # rewrite that session's transcript, tool results, subagents and prompts
scrubscript --apply --ended <id>     # the same for a session that ended in the last hour
scrubscript --apply path/to/file     # or any file or folder
scrubscript --all --apply            # every session and the whole prompt history; later runs skip sessions untouched since
scrubscript --status                 # when the last full scrub ran, how many sessions changed since
scrubscript --doctor                 # check gitleaks, your rules, the folders and the hooks
scrubscript --setup                  # turn backups on, and see the recovery code once
scrubscript --no-backups             # redact with no backup from now on
scrubscript --restore path/to/file   # put back what scrubscript redacted there; asks for the recovery code
```

Nothing is rewritten without `--apply`, and a secret's value is never printed. A scrub you run yourself skips a session written in the last 60 minutes, in case it is still in use; `--ended` says it is over and drops that wait, while a session a running process still names is skipped either way. The first `--all --apply` over a long history takes a while, because each session is scanned on its own. After that, `--all` is incremental.

Each setting, such as the scrub's delay or the gitleaks binary, is an environment variable: see [docs/settings.md](docs/settings.md).

### Live redaction

By default a secret sits in the transcript until the session ends. With the plugin's option **Redact as text comes in** turned on, in `/config`, a secret is replaced before it is stored and before the model reads it:

- **What you type.** The prompt goes to the model, the transcript and the prompt history already redacted.
- **What a tool returns.** A command's output, a file Claude reads, the output of a command that failed, and output too long for the transcript, which Claude Code saves in a file of its own.
- **What the model is sent of a file you mention with `@`.** The file's own record in the transcript is stored as it came, because Claude Code lets no plugin rewrite it; the scrub at the end of the session redacts that.

It is off by default because it changes the session, where the scrub at the end does not:

- A false positive changes what the model reads, or what you typed. A hash that looks like a key reaches the model as `[redacted]`.
- The model cannot reuse a secret it was shown, such as a token one command printed for the next.
- Each piece of text waits for a gitleaks scan on its way in: 0.12 to 0.18 seconds per piece on a laptop, measured with `scrubscript --filter`.

Text that cannot be scanned goes on unchanged, and the scrub at the end of the session stays in place behind it. Three things it does not reach: a prompt given on the command line, which Claude Code writes to the prompt history before any plugin sees it; a slash command's arguments; and the model's own words. What a subagent's tools return is covered like the main session's. MCP tools and `!` commands were not tested.

### Your own rules

gitleaks' default rules do the detection. To add a shape they do not know, put gitleaks `[[rules]]` or `[[allowlists]]` tables in `~/.config/scrubscript/rules.toml`, or name a file with `--rules`:

```toml
[[rules]]
id = "acme-ticket"
description = "An internal ticket id"
regex = '''ACME-[A-Z0-9]{12}'''
```

Changing the rules voids the record of the last full scrub, so the next `--all` rescans every session.

### Backups

With backups on, each scrub keeps, for every line it changes, the stretch it replaced and where that stretch sits, encrypted by `age` to the public key `--setup` made. A one-megabyte line with one token costs a backup of a few hundred bytes. The records reach `age` on its standard input, so no readable copy touches the disk. A file whose backup cannot be made, because `age` is missing or the key is not a key, is not redacted, and the next session start names the reason: no age, or a key in the recipients file that age cannot use.

To undo a redaction, run this in a terminal of your own:

```bash
scrubscript --restore path/to/file
```

It asks for the recovery code and hands it to `age` on its standard input. It refuses to ask without a terminal or inside Claude Code. Each redacted stretch gets its original bytes back where its line is now, so a session you resumed and added turns to keeps the new turns. A backup that was put back is removed. When a redacted line has changed since, its stretch cannot be placed: the restore says so, and that part of the backup is kept until the file is gone. `--identity FILE` opens the backups with an age identity file instead. A public key of your own, age or SSH, goes in the recipients file (`~/.config/scrubscript/backup-recipients.txt`), and `--restore --identity FILE` opens its backups.

**Keeping a restored value.** A restore lists each value it put back by its rule and first four characters, and asks which to keep. A value you keep is not redacted again, in any file, by any scrub or by live redaction. Every other restored value is redacted again by the next sweep, with a new backup. The kept values are listed in `~/.config/scrubscript/kept.jsonl` by rule, first four characters and SHA-256, never by value. Four characters and a digest together nearly give a short value away, so keep only values that are not secret, such as a hash read as a key. Delete a line to have that value redacted again; files already scrubbed are reached by the next `--all --full --apply`.

Backups live in `~/.local/state/scrubscript/backups`. A backup lasts as long as its file: the sweep removes the backups of a file that is gone, and none expires by age. A backup made by an earlier scrubscript, which kept whole lines, is not read, and the sweep removes it 14 days after it was made, as that version did. One recovery code opens every backup made since its setup, so a code that leaks exposes every redacted secret whose file still exists: rotate the keys that leaked anyway.

A lost recovery code cannot be replaced, and the backups made for it stay closed. Running `--setup` again starts a new code for the backups made from then on. `--no-backups` turns backups off, and `--setup` turns them on again.

#### What cannot be undone

- **Live redaction.** It replaces text on its way in, and keeps no backup. A secret that a command prints once and nowhere else is replaced before anyone can read it. This includes the file Claude Code saves an over-long tool output in, which live redaction rewrites.
- **A scrub made after `--no-backups`.**
- **A lost recovery code.**
- **A file deleted since.** Its backups go with it.

## ⚠️ Limits

- **The secret is on disk for the whole session**, unless [live redaction](#live-redaction) is on. The scrub starts seconds after the session ends, not before. It shortens the exposure; it does not prevent it.
- **A killed session waits for the next session to start.** A crash runs no `SessionEnd` hook, and neither did closing a pane in a terminal multiplexer in a test here, while `/exit`, `/clear` and a plain hang-up all ran it. The `SessionStart` hook covers those, so the secret stays until some session starts. `scrubscript --apply --ended <session-id>` scrubs one now.
- **Sessions from before the install are not swept.** The first sweep looks back one day. Run `/scrubscript:scrub`, or `scrubscript --all --apply`, once for the rest.
- **Detection is only as good as the rules.** A password in a sentence has no shape to match.
- **It follows Claude Code's file layout**, `~/.claude/projects/<project>/<session-id>.jsonl` with a folder beside it, and `history.jsonl` and `paste-cache` next to `projects`. A change there needs a change here.
- **A rewind brings back the redacted copy.** Claude Code keeps copies of the files it edited in `file-history`, and a rewind restores from them. A scrub redacts a secret in those copies too, so rewinding a scrubbed session writes `[redacted]` into the file where the secret was. Claude Code 2.1.325 did exactly that in a test: it restored the redacted copy without a warning. To undo it, restore the copies with `scrubscript --restore ~/.claude/file-history/<session-id>/*` and rewind again: on Claude Code 2.1.326 that gave back the file byte for byte ([the test](tests/rewind-test.sh)).
- **The prompt history's lock is not a documented interface.** In Claude Code 2.1.325 a session was seen to take the `history.jsonl.lock` folder to save a prompt, and to wait while another process held it. If a later version locks another way, a prompt typed in the instant a redacted history is put in place could be lost from the history. It would still be in the transcript.
- **A redacted paste no longer matches its name.** A `paste-cache` file is named for a hash of its content. What Claude Code does when it recalls a paste whose file was redacted was not tested.
- **The memory cap on each scrub needs systemd.** On macOS scrubs run uncapped.
- **Whatever Claude Code sent to the model has already left your machine.** Live redaction is the only part of scrubscript that acts before that.

## ⚙️ How it works

### The scrub at the end of a session

1. When a session ends, Claude Code runs the `SessionEnd` hook, `scrubscript --session-end`. A hook has to return quickly, so it schedules a scrub and returns.
2. Five seconds later the scrub checks that no process still uses the session, such as one you resumed straight away. A session still in use is left for the next sweep.
3. gitleaks scans the session's transcript and everything beside it: tool results, subagents, the session's prompts in the prompt history and the pastes they name, its debug log, and the copies of the files it edited.
4. Each secret is replaced with `[redacted]`. Every edited JSONL line still parses, the file is written through a temporary file and a rename, and its modification time is kept. A file Claude Code writes to during the scrub is skipped, so none of its writes is lost.

A session that ended without its hook is found by the `SessionStart` hook of the next session and scrubbed the same way.

### Redaction as text comes in

With the option on, a hooks module, `hooks/live.ts`, runs inside Claude Code. It passes each prompt and each tool result through `scrubscript --filter` before Claude Code stores it or sends it to the model. Every piece is scanned, so every piece waits for a gitleaks run. What it covers never reaches the transcript; [what it does not reach](#live-redaction) is left for the scrub at the end of the session.

scrubscript makes no network calls. The details, such as how it rewrites the prompt history while other sessions append to it, are in [docs/how-it-works.md](docs/how-it-works.md).
