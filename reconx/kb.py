"""
kb.py — dump the whole offline knowledge base to plain files (v4.0).

The competition has weak internet, so bake everything to disk once:
    python3 run.py kb ./ctf-notes
Writes one file per advisor topic + a payloads cheatsheet + the wordlist.
Then you can grep it offline during the match.
"""
from __future__ import annotations

import os

from . import advisor, payloads, ui


def save(dirpath="reconx-kb"):
    os.makedirs(dirpath, exist_ok=True)
    n = 0
    for topic, text in advisor.GUIDES.items():
        with open(os.path.join(dirpath, f"{topic}.txt"), "w", encoding="utf-8") as f:
            f.write(text + "\n")
        n += 1
    # payload cheatsheet (placeholder ip/port)
    with open(os.path.join(dirpath, "payloads.txt"), "w", encoding="utf-8") as f:
        f.write("REVERSE SHELLS (replace <IP>/<PORT>; listener: nc -lvnp <PORT>)\n\n")
        for k, tpl in payloads.SHELLS.items():
            f.write(f"[{k}]\n{tpl.format(ip='<IP>', port='<PORT>')}\n\n")
    n += 1
    # copy the bundled wordlist
    wl = os.path.join(os.path.dirname(__file__), "wordlists", "common.txt")
    if os.path.exists(wl):
        with open(wl, encoding="utf-8") as src, \
             open(os.path.join(dirpath, "wordlist-common.txt"), "w", encoding="utf-8") as dst:
            dst.write(src.read())
        n += 1
    return dirpath, n


def run(args):
    dirpath = args[0] if args else "reconx-kb"
    path, n = save(dirpath)
    print(ui.green(f"# offline knowledge base written: {path}/  ({n} files)"))
    print(ui.dim("  grep it during the match, no internet needed. e.g.  grep -ri suid " + path))
