"""
flags.py — collect every flag the run found, save them, and (optionally) submit
them to your farm/submitter (v3.2).

Attack-Defense: pass `--submit "python3 submitter.py"` and each new flag is piped
to that command on stdin (one per line). Always writes flags_<host>.txt too.
"""
from __future__ import annotations

import subprocess

from . import config, ui


def _looks_like_flag(val: str) -> bool:
    s = str(val)
    if "{" in s and "}" in s:
        return True
    return bool(config.FLAG_RE.search(s))


def collect(rep: dict) -> list:
    """Pull distinct flag strings out of loot results + findings."""
    out = set()
    for label, val in rep.get("loot", []) or []:
        for m in config.FLAG_RE.findall(str(val)):
            out.add(m)
    for item in rep.get("findings", []) or []:
        detail = item[2] if len(item) > 2 else ""
        for m in config.FLAG_RE.findall(str(detail)):
            out.add(m)
    return sorted(out)


def save_file(host: str, flags) -> str | None:
    if not flags:
        return None
    path = f"flags_{host.replace('/', '_')}.txt"
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(flags) + "\n")
        return path
    except Exception:                             # noqa: BLE001
        return None


def submit(flags, submit_cmd: str):
    """Pipe each flag to the submit command on stdin (one per line)."""
    if not flags or not submit_cmd:
        return
    print(ui.header(f"\n# Submitting {len(flags)} flag(s): {submit_cmd}"))
    payload = ("\n".join(flags) + "\n").encode()
    try:
        r = subprocess.run(submit_cmd, shell=True, input=payload,
                           capture_output=True, timeout=60)
        out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
        print(ui.dim("  " + (out[:500] or "(no output)")))
    except Exception as e:                        # noqa: BLE001
        print(ui.yellow(f"  submit failed: {e.__class__.__name__}"))


def report(host: str, rep: dict, submit_cmd=None):
    """Collect, save, optionally submit. Returns the flag list."""
    flags = collect(rep)
    if not flags:
        return flags
    print(ui.header(f"\n# Flags captured ({len(flags)})"))
    for fl in flags:
        print("  " + ui.green(fl))
    path = save_file(host, flags)
    if path:
        print(ui.dim(f"  saved -> {path}"))
    if submit_cmd:
        submit(flags, submit_cmd)
    return flags
