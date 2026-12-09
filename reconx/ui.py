"""ui.py — tiny ANSI colour helpers. Auto-off when output isn't a terminal
or when NO_COLOR is set, so piping/redirecting stays clean."""
from __future__ import annotations

import os
import sys

_ON = sys.stdout.isatty() and os.getenv("NO_COLOR") is None


def _mk(code):
    return (lambda s: f"\033[{code}m{s}\033[0m") if _ON else (lambda s: str(s))


bold = _mk("1")
dim = _mk("2")
red = _mk("1;31")
green = _mk("1;32")
yellow = _mk("33")
blue = _mk("34")
magenta = _mk("1;35")
cyan = _mk("1;36")


def header(s: str) -> str:
    return cyan(s)
