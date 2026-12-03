# Backups

Nothing is redacted until you set up backups, in a terminal of your own: `scrubscript --setup` makes a post-quantum key, which takes age 1.3 or later, and shows the recovery code once. No scrub runs without a backup.

Each scrub keeps, for every line it changes, the stretch it replaced and where that stretch sits, encrypted by `age` to the public key `--setup` made. A one-megabyte line with one token costs a backup of a few hundred bytes. The records reach `age` on its standard input, so no readable copy touches the disk. A file whose backup cannot be made, because `age` is missing or the key is not a key, is not redacted, and the next session start names the reason: no age, or a key in the recipients file that age cannot use.

To undo a redaction, run this in a terminal of your own:

```bash
scrubscript --restore path/to/file
```

It asks for the recovery code and hands it to `age` on its standard input. It refuses to ask without a terminal or inside Claude Code. Each redacted stretch gets its original bytes back where its line is now, so a session you resumed and added turns to keeps the new turns. A backup that was put back is removed. The command exits 0 only when everything its backups hold was put back, and 1 when any part was not. When a redacted line has changed since, its stretch cannot be placed: the restore says so, and that part of the backup is kept until the file is gone. `--identity FILE` opens the backups with an age identity file instead. A post-quantum age key of your own (`age-keygen -pq`) goes in the recipients file (`~/.config/scrubscript/backup-recipients.txt`), and `--restore --identity FILE` opens its backups. age refuses a recipients file that mixes post-quantum and classic keys, and scrubscript then redacts nothing and says why. A file of classic keys alone, age X25519 or SSH, still gets backups, since a backup a quantum computer could open is safer than a secret left in the transcript, but `--doctor` fails on it and every session start asks you to run `--setup` for a post-quantum key.

**What live redaction replaced** is backed up too, filed with the session's transcript, and `scrubscript --restore <transcript>` puts it back in the transcript, in the session's subagent transcripts and in the over-long output files beside them. Live redaction leaves a marker with a random id, such as `[redacted:3f2a9c1e7b04]`, and a restore replaces only that backup's own markers, so two values in identical text each return to their own place and a plain `[redacted]` is never touched. A restore cannot change what the model saw: it read the marker. The line a typed prompt left in the prompt history keeps its marker. A backup your recovery code does not open, one made before a later `--setup`, leaves its markers until you restore with the code it was made for. A backup is removed once all its markers are put back, and one whose marker is in no file any more stays for as long as the transcript exists. A model that quotes a marker in its reply gets the value there too on a restore, because the marker is all a restore looks for.

**Keeping a restored value.** A restore lists each value it put back by its rule and first four characters, and asks which to keep. A value you keep is not redacted again, in any file, by any scrub or by live redaction. Every other restored value is redacted again by the next sweep, with a new backup. The kept values are listed in `~/.config/scrubscript/kept.jsonl` by rule, first four characters and SHA-256, never by value. Four characters and a digest together nearly give a short value away, so keep only values that are not secret, such as a hash read as a key. Delete a line to have that value redacted again; files already scrubbed are reached by the next `--all --full --apply`.

Backups live in `~/.local/state/scrubscript/backups`. A backup lasts as long as its file: the sweep removes the backups of a file that is gone, and none expires by age. Live redaction files a backup before Claude Code has written the transcript, so a live backup younger than an hour stays while its transcript is missing. A backup made by an earlier scrubscript, which kept whole lines, is not read, and the sweep removes it 14 days after it was made, as that version did. One recovery code opens every backup made since its setup, so a code that leaks exposes every redacted secret whose file still exists: rotate the keys that leaked anyway.

A lost recovery code cannot be replaced, and the backups made for it stay closed. Running `--setup` again starts a new code for the backups made from then on. `scrubscript --rekey`, run in a terminal of your own with the old code, moves every backup that code opens onto the new key, so the old code is no longer needed; `--identity FILE` gives it the old key from a file instead. It decrypts into a pipe that encrypts again, so nothing is written in plain text, and a backup the old code does not open is left as it is.

An earlier scrubscript offered `--no-backups`, to redact with no undo. It is gone: an install that chose it redacts nothing until `--setup` is run, and the next session start says so.

## What cannot be undone

- **A scrub made after `--no-backups`**, by an earlier scrubscript.
- **A lost recovery code.**
- **A file deleted since.** Its backups go with it.
