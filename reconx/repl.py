"""
repl.py — interactive mode (v2). Feels like chatting with the tool:

    reconx> advise smb
    reconx> scan 10.10.10.5
    reconx> lfi            (bare topic -> advisor)
    reconx> help / quit
"""
from __future__ import annotations

from . import advisor, ui


BANNER = ui.cyan("reconx interactive — type a topic (smb, lfi, ...), "
                 "'scan <ip>', 'help', or 'quit'")
HELP = """\
commands:
  <topic>           show methodology (smb, ftp, ssh, web, lfi, sqli, cmd, privesc, ...)
  advise <topic>    same as above
  scan <ip> [flags] run a recon pass (flags: --loot --steps --auto)
  help              this help
  quit / exit       leave"""


def shell():
    print(BANNER)
    from .cli import build_parser, run_one   # lazy import (avoid cycle)
    while True:
        try:
            line = input(ui.green("reconx> ")).strip()
        except (EOFError, KeyboardInterrupt):
            print(); break
        if not line:
            continue
        if line in ("quit", "exit", "q"):
            break
        if line in ("help", "?"):
            print(HELP); continue
        if line.startswith("scan "):
            parts = line.split()
            try:
                args = build_parser().parse_args(parts[1:])
                for host in (args.target.split(",") if args.target else []):
                    run_one(host.strip(), args)
            except SystemExit:
                print(ui.yellow("  usage: scan <ip> [--loot --steps --auto]"))
            continue
        kw = line[len("advise "):] if line.startswith("advise ") else line
        print(advisor.colored(kw))
