"""ui.py — tiny ANSI colour helpers. Auto-off when output isn't a terminal
or when NO_COLOR is set, so piping/redirecting stays clean.
Set FORCE_COLOR=1 to keep colours even when piping (e.g. `... | tee log`)."""
from __future__ import annotations

import os
import sys


def _enabled() -> bool:
    """Decided at CALL time (not import time) so it reacts to redirection,
    NO_COLOR and FORCE_COLOR correctly."""
    if os.getenv("NO_COLOR") is not None:
        return False
    if os.getenv("FORCE_COLOR") not in (None, "", "0"):
        return True
    try:
        return sys.stdout.isatty()
    except Exception:                             # noqa: BLE001
        return False


# kept for backwards-compat; prefer _enabled()
_ON = _enabled()


def _mk(code):
    def paint(s):
        return f"\033[{code}m{s}\033[0m" if _enabled() else str(s)
    return paint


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
