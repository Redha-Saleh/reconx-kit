"""report.py — write a clean Markdown report of a run (v3). Great for CTF notes."""
from __future__ import annotations

import datetime


def write(rep: dict, path: str):
    """rep keys: host, ports[(port,tag,banner)], web[WebHit], loot[(label,val)],
    findings[(kind,score,detail)], steps[(port,label,[(tool,cmd,why)])]"""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    L = [f"# recon report — {rep['host']}", f"_generated {now}_", ""]

    L.append("## Open ports")
    L.append("| port | type | service |")
    L.append("|---|---|---|")
    for port, tag, banner in rep.get("ports", []):
        L.append(f"| {port} | {tag} | {banner or '-'} |")
    L.append("")

    web = rep.get("web", [])
    L.append("## Confirmed web vulnerabilities")
    if web:
        for h in web:
            L.append(f"- **{h.cls}** at `{h.base}{h.path}?{h.param}=` — {h.evidence}")
    else:
        L.append("_none_")
    L.append("")

    loot = rep.get("loot", [])
    if loot:
        L.append("## Loot")
        for label, val in loot:
            L.append(f"- `{label}`: {val}")
        L.append("")

    findings = rep.get("findings", [])
    if findings:
        L.append("## Ranked findings")
        L.append("| score | type | detail |")
        L.append("|---|---|---|")
        for kind, score, detail in sorted(findings, key=lambda x: -x[1]):
            L.append(f"| {score} | {kind} | {detail} |")
        L.append("")

    steps = rep.get("steps", [])
    if steps:
        L.append("## Suggested next steps")
        for port, label, items in steps:
            L.append(f"\n### [{port}] {label}")
            for tool, cmd, why in items:
                L.append(f"- `{cmd}`  — {why}")
        L.append("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
    return path
