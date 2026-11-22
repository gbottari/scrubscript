# Troubleshooting

- **The install reports "1 userConfig option not yet set".** Claude Code prints this because the plugin has one option and the install did not set it. That option is the switch for [live redaction](live-redaction.md), which is off by default, so nothing needs doing.
- **The hook log shows no scrub after a session ends.** Run scrubscript with `--doctor`, using the same `python3 …/scrubscript.py` path the session-start notice gives. It checks gitleaks, your rules, the folders and the hooks.
- **A session start says scrubscript is not redacting.** The notice names the one thing missing and how to fix it: gitleaks not installed, backups not set up, age not installed, or a key in the recipients file that age cannot use. Until it is fixed, no session is scrubbed, and the first sweep after the fix reaches the sessions that ended meanwhile.
