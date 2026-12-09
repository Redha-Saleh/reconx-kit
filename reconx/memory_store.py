"""
memory_store.py — per-host session memory (v3.2).

Saves what we found for each target to ~/.reconx/<host>.json so a re-run is
instant to review and you build a cumulative knowledge file across the match.
Pure stdlib; never fatal.
"""
from __future__ import annotations

import json
import os
import time

MEM_DIR = os.path.expanduser(os.getenv("RECONX_MEM_DIR", "~/.reconx"))


def _path(host: str) -> str:
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in host)
    return os.path.join(MEM_DIR, f"{safe}.json")


def load(host: str):
    """Return the saved record for host, or None."""
    try:
        with open(_path(host), encoding="utf-8") as f:
            return json.load(f)
    except Exception:                             # noqa: BLE001
        return None


def save(host: str, rep: dict, flags=None):
    """Persist a run. `rep` is the cli pipeline dict; WebHit/tuples are flattened."""
    try:
        os.makedirs(MEM_DIR, exist_ok=True)
        web = []
        for h in rep.get("web", []) or []:
            web.append({"cls": getattr(h, "cls", ""), "path": getattr(h, "path", ""),
                        "param": getattr(h, "param", ""), "base": getattr(h, "base", "")})
        data = {
            "host": host,
            "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ports": [list(p) for p in rep.get("ports", []) or []],
            "web": web,
            "findings": [list(f) for f in rep.get("findings", []) or []],
            "flags": sorted(set(flags or [])),
        }
        with open(_path(host), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return _path(host)
    except Exception:                             # noqa: BLE001
        return None


def summary_line(rec: dict) -> str:
    """One-line recap of a saved record, for 'we've seen this host' on re-run."""
    if not rec:
        return ""
    nports = len(rec.get("ports", []))
    nweb = len(rec.get("web", []))
    nflags = len(rec.get("flags", []))
    parts = [f"last seen {rec.get('updated', '?')}",
             f"{nports} ports", f"{nweb} web vuln(s)", f"{nflags} flag(s)"]
    return "  (memory) " + " · ".join(parts)
