# Troubleshooting

- **The install reports "1 userConfig option not yet set".** Claude Code prints this because the plugin has one option and the install did not set it. That option is the switch for [live redaction](live-redaction.md), which is off by default, so nothing needs doing.
- **The hook log shows no scrub after a session ends.** Run scrubscript with `--doctor`, using the same `python3 …/scrubscript.py` path the session-start notice gives. It checks gitleaks, your rules, the folders and the hooks.
