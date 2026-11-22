#!/usr/bin/env python3
"""Render docs/demo/demo.gif: the audit's closing count, then one session redacted.

Every line of output in the recording is what scrubscript printed, run here on a
fake home folder. The fake credentials are made at run time, so the repository holds
no credential-shaped literal. Three edits are made for display only: the fake home
folder is shown as ~, and a session id is cut to its first eight characters, as
the README's other examples cut it, and a long line is wrapped at a word.

Needs gitleaks, rsvg-convert and ffmpeg. Run from anywhere: python3 docs/demo/make-demo.py
"""

import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
SCRUBSCRIPT = HERE.parent.parent / "scrubscript.py"
OUT = HERE / "demo.gif"

COLS, ROWS = 100, 17
FONT_PX, LINE_PX, CHAR_PX = 21, 31, 12.65
PAD = 28
WIDTH, HEIGHT = int(PAD * 2 + COLS * CHAR_PX), PAD * 2 + ROWS * LINE_PX
BG, FG, PROMPT, DIM = "#14161c", "#d8dee9", "#7ee0a1", "#8a93a6"

rng = random.Random(7)


def body(n, alphabet=string.ascii_letters + string.digits):
    return "".join(rng.choice(alphabet) for _ in range(n))


def github_pat():
    return "gh" + "p_" + body(36)


def gitlab_pat():
    return "gl" + "pat-" + body(20)


def aws_key_id():
    return "AK" + "IA" + body(16, string.ascii_uppercase + "234567")


def sid():
    return "%08x-%04x-4%03x-8%03x-%012x" % (rng.getrandbits(32), rng.getrandbits(16), rng.getrandbits(12),
                                           rng.getrandbits(12), rng.getrandbits(48))


def make_home(home):
    """A few sessions over two projects; one token turns up in two of them."""
    shared = github_pat()
    sessions = {
        "-home-you-app": [
            [f"export GITHUB_TOKEN={github_pat()}", f"export AWS_ACCESS_KEY_ID={aws_key_id()}"],
            [f"git remote set-url origin https://x:{shared}@github.com/you/app"],
            ["npm test passed"],
        ],
        "-home-you-api": [
            [f"curl -H 'PRIVATE-TOKEN: {gitlab_pat()}' https://gitlab.example/api/v4/projects"],
            [f"GH_TOKEN={shared} gh pr list", f"aws_access_key_id = {aws_key_id()}"],
            ["refactor the handler"],
            [f"export GITHUB_TOKEN={github_pat()}"],
        ],
    }
    old = time.time() - 3 * 3600
    ids = []
    for project, convos in sessions.items():
        folder = home / ".claude/projects" / project
        folder.mkdir(parents=True)
        for convo in convos:
            path = folder / f"{sid()}.jsonl"
            with open(path, "w") as f:
                for text in convo:
                    f.write(json.dumps({"type": "user", "message": {"content": text}}) + "\n")
            os.utime(path, (old, old))
            ids.append(path)
    return ids


def run(home, *args):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("SCRUBSCRIPT_", "XDG_CONFIG", "XDG_STATE", "CLAUDE"))}
    env["HOME"] = str(home)
    out = subprocess.run([sys.executable, str(SCRUBSCRIPT), *args], env=env, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"scrubscript {' '.join(args)} failed:\n{out.stdout}{out.stderr}")
    return out.stdout.splitlines()


def shown(line, home):
    line = line.replace(str(home), "~")
    return re.sub(r"\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", r"\1-…", line)


def frame(lines, cursor):
    """One SVG frame: lines are (text, color) pairs, the last ROWS of them shown."""
    rows = lines[-ROWS:]
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}">',
             f'<rect width="100%" height="100%" rx="14" fill="{BG}"/>',
             f'<g font-family="DejaVu Sans Mono" font-size="{FONT_PX}" xml:space="preserve">']
    for i, segments in enumerate(rows):
        y = PAD + (i + 1) * LINE_PX - 9
        spans = "".join(f'<tspan fill="{color}">{escape(text)}</tspan>' for text, color in segments)
        parts.append(f'<text x="{PAD}" y="{y}">{spans}</text>')
    if cursor:
        i = len(rows) - 1
        col = sum(len(t) for t, _ in rows[i])
        parts.append(f'<rect x="{PAD + col * CHAR_PX:.1f}" y="{PAD + i * LINE_PX + 4}" width="{CHAR_PX:.1f}" '
                     f'height="{LINE_PX - 6}" fill="{FG}"/>')
    parts.append("</g></svg>")
    return "".join(parts)


def wrap(text):
    # At a word, where a terminal would cut mid-word: easier to read at embed scale.
    return textwrap.wrap(text, COLS, subsequent_indent="  ", break_on_hyphens=False) or [""]


def main():
    for tool in ("gitleaks", "age", "age-keygen", "rsvg-convert", "ffmpeg"):
        if not shutil.which(tool):
            sys.exit(f"make-demo: {tool} is not installed")
    with tempfile.TemporaryDirectory(prefix="scrubscript-demo-") as tmp:
        tmp = Path(tmp)
        home = tmp / "you"
        paths = make_home(home)
        audit = run(home, "--all")
        # The visitor sets up backups before anything is rewritten: a key pair made here
        # stands in for the one --setup makes at a terminal.
        (home / ".config/scrubscript").mkdir(parents=True)
        secret = subprocess.run(["age-keygen"], capture_output=True, text=True, check=True).stdout
        public = subprocess.run(["age-keygen", "-y"], input=secret, capture_output=True, text=True, check=True).stdout
        (home / ".config/scrubscript/backup-recipients.txt").write_text(public)
        target = paths[0]
        session = target.stem
        apply = run(home, "--apply", "--ended", session)
        after = [line for line in target.read_text().splitlines() if "GITHUB_TOKEN" in line]
        grep = [re.search(r"GITHUB_TOKEN=[^\"\\]*", line).group(0) for line in after]

        script = [
            ("uvx scrubscript --all", [shown(line, home) for line in audit], 3.5),
            (f"uvx scrubscript --apply --ended {shown(session, home)}", [shown(line, home) for line in apply], 1.2),
            (f"grep -o 'GITHUB_TOKEN=[^\"]*' ~/.claude/projects/-home-you-app/{shown(session, home)}.jsonl",
             grep, 4.0),
        ]
        frames, screen = [], []
        prompt = ("$ ", PROMPT)
        for command, output, hold in script:
            screen.append([prompt])
            frames.append((frame(screen, True), 0.6))
            for i in range(1, len(command) + 1, 3):
                screen[-1] = [prompt, (command[:i], FG)]
                frames.append((frame(screen, True), 0.04))
            screen[-1] = [prompt, (command, FG)]
            frames.append((frame(screen, True), 0.4))
            for line in output:
                for piece in wrap(line):
                    screen.append([(piece, FG)])
                frames.append((frame(screen, False), 0.12))
            frames[-1] = (frames[-1][0], hold)
        screen.append([prompt])
        frames.append((frame(screen, True), 1.0))

        listing = tmp / "frames.txt"
        with open(listing, "w") as f:
            for i, (svg, seconds) in enumerate(frames):
                png = tmp / f"{i:04d}.png"
                svg_path = tmp / f"{i:04d}.svg"
                svg_path.write_text(svg)
                subprocess.run(["rsvg-convert", str(svg_path), "-o", str(png)], check=True)
                f.write(f"file '{png}'\nduration {seconds}\n")
            f.write(f"file '{tmp / f'{len(frames) - 1:04d}.png'}'\n")
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", str(listing),
                        "-filter_complex", "split[a][b];[a]palettegen=max_colors=32[p];[b][p]paletteuse=dither=none:diff_mode=rectangle",
                        str(OUT)], check=True)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
