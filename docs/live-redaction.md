# Live redaction

By default a secret sits in the transcript until the session ends. With the plugin's option **Redact as text comes in** turned on, in `/config`, a secret is replaced before it is stored and before the model reads it. Turning it on or off takes effect in the running session, with no restart.

- **What you type.** The prompt goes to the model, the transcript and the prompt history already redacted.
- **What a tool returns.** A command's output, a file Claude reads, the output of a command that failed, an MCP tool's result, and output too long for the transcript, which Claude Code saves in a file of its own.
- **What a `!` command prints.** The output of a command you run at the prompt with `!` is redacted on the screen, in the transcript, and in what the model reads next.
- **What the model is sent of a file you mention with `@`.** The file's own record in the transcript is stored as it came, because Claude Code lets no plugin rewrite it; the scrub at the end of the session redacts that.

It is off by default because it changes the session, where the scrub at the end does not:

- A false positive changes what the model reads, or what you typed. A hash that looks like a key reaches the model as a marker such as `[redacted:3f2a9c1e7b04]`. The id is random and says nothing about the value; it is how a restore finds that one place.
- The model cannot reuse a secret it was shown, such as a token one command printed for the next.
- A file the model read shows it a marker where the secret is, while the file on disk keeps the secret. A model that then writes the file back whole would save the marker over the secret. scrubscript refuses that: a Write, or a notebook cell edit, that would put a marker into a file that does not already hold it, and it tells the model to edit around the line. The refusal stays in place when the option is turned off, because a session keeps the markers it was shown. [What it does not catch](limits.md) is a shell command that writes the marker.
- The model is told when it is shown a marker. Beside the first appearance of each, in the tool result or with the prompt, it reads a note: the marker's id with the gitleaks rule that took the value for a secret, that the marker is a placeholder and arrives as one wherever it is sent, and, when the work needs the value, to ask you to run that step yourself or to say where the value is kept rather than paste it. What to do about it is left to the model. A tool call that still carries a marker the session issued goes ahead, and `hooks.log` gets a `MarkerSent` line naming the tool and the marker's id, never the value. A marker that only looks like one, such as an example in a document, is neither noted nor logged.
- Each piece of text waits for a gitleaks scan on its way in: 0.12 to 0.18 seconds per piece on a laptop, measured with `scrubscript --filter`.

Each replacement is backed up the way a scrub's is, so it [can be undone](backups.md), and a value you keep at a restore is never replaced again. Without a backup there is no live redaction: until backups are set up, while age is missing or while the key cannot be used, text goes on unchanged, and the session-start notice says why. Text that cannot be scanned goes on unchanged too, and the scrub at the end of the session stays in place behind it. The first time either happens in a session, a line in the transcript says so and gives the reason, shown to you and not to the model: "Live redaction is letting text through unredacted". It is said once for each reason, so the text after it goes through without another line. A tool's output saved in a file of its own is read back to be redacted, and one over 4 MiB cannot be: it waits for the scrub at the end of the session, and the same line says so. A `claude -p` run does not print the line: it is a `ui_log` event in `--output-format stream-json`, and a line in the debug log. Three things it does not reach: a prompt given on the command line, which Claude Code writes to the prompt history before any plugin sees it; a slash command's arguments; and the model's own words. What a subagent's tools return is covered like the main session's.

Live redaction needs Claude Code 2.1.326 or later. Before that, the hooks module loads, but Claude Code gives it no way to find the session's transcript, which a backup is filed with, so it replaces nothing. A `claude -p` prompt that holds a token then stays raw in every row that holds the prompt: `user`, `last-prompt`, and a `queue-operation` row (2.1.299 and before) or an `api-request-blob` row (2.1.300 and after). The scrub at the end of the session removes the token from all of them (tried on 2.1.287 and 2.1.325). From 2.1.326 on, a `claude -p` prompt left no raw token in any row.

On a Claude Code too old to run a plugin's hooks module (2.1.200 was tried), the option does nothing either: secrets stay in the transcript until the session ends, and the scrub then works as usual.

## How it works

With the option on, a hooks module, `hooks/live.ts`, runs inside Claude Code. It passes each prompt and each tool result through `scrubscript --filter --live <transcript>` before Claude Code stores it or sends it to the model. Every piece is scanned, so every piece waits for a gitleaks run. What it covers never reaches the transcript; what it does not reach, listed above, is left for the scrub at the end of the session.

scrubscript makes no network calls. The details, such as how it rewrites the prompt history while other sessions append to it, are in [docs/how-it-works.md](docs/how-it-works.md).
