"""report_html.py — write a styled, self-contained HTML report of a run (v4.0)."""
from __future__ import annotations

import datetime
import html


def _esc(x):
    return html.escape(str(x))


def write(rep: dict, path: str, next_tip: str = ""):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    host = _esc(rep.get("host", "?"))
    rows = []

    def chip(txt, cls=""):
        return f'<span class="chip {cls}">{_esc(txt)}</span>'

    # ports
    port_rows = "".join(
        f"<tr><td class='mono'>{_esc(p)}</td><td>{chip(t)}</td><td>{_esc(b or '-')}</td></tr>"
        for p, t, b in rep.get("ports", []))

    # web vulns
    web = rep.get("web", [])
    web_rows = "".join(
        f"<tr><td>{chip(h.cls, 'bad')}</td><td class='mono'>{_esc(h.base)}{_esc(h.path)}?{_esc(h.param)}=</td>"
        f"<td class='dim'>{_esc(getattr(h, 'evidence', ''))}</td></tr>" for h in web) \
        or "<tr><td colspan='3' class='dim'>none</td></tr>"

    # findings
    fnd = sorted(rep.get("findings", []), key=lambda x: -x[1])
    def sev(s): return "good" if s >= 85 else ("warn" if s >= 55 else "")
    fnd_rows = "".join(
        f"<tr><td><span class='score {sev(s)}'>{s}</span></td><td>{_esc(k)}</td>"
        f"<td class='mono'>{_esc(d)}</td></tr>" for k, s, d in fnd) \
        or "<tr><td colspan='3' class='dim'>run with --auto</td></tr>"

    # loot / flags
    loot = rep.get("loot", [])
    loot_rows = "".join(
        f"<tr><td class='mono'>{_esc(lb)}</td><td class='mono'>{_esc(v)}</td></tr>" for lb, v in loot)
    loot_block = (f"<h2>Loot</h2><table><tr><th>source</th><th>value</th></tr>{loot_rows}</table>"
                  if loot else "")

    nxt = f"<div class='next'>&#10140; NEXT &nbsp; {_esc(next_tip)}</div>" if next_tip else ""

    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>reconx report — {host}</title><style>
*{{box-sizing:border-box}}body{{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1117;color:#e6e9ef;margin:0;padding:24px;font-size:14px}}
h1{{color:#4ea1ff;margin:0 0 2px}}h2{{color:#fff;border-bottom:1px solid #232a3a;padding-bottom:6px;margin-top:28px}}
.sub{{color:#9fb3d1;margin-bottom:16px}}.mono{{font-family:Consolas,monospace;color:#9fe6b4}}.dim{{color:#9fb3d1}}
table{{width:100%;border-collapse:collapse;margin-top:8px}}th{{text-align:left;color:#9fb3d1;padding:7px 10px;background:#1b2130}}
td{{padding:7px 10px;border-top:1px solid #232a3a;vertical-align:top}}
.chip{{background:#243049;color:#cfe0ff;padding:2px 8px;border-radius:12px;font-size:12px}}.chip.bad{{background:#3a1d24;color:#ff9db0}}
.score{{font-weight:700;color:#9fb3d1}}.score.good{{color:#2ec27e}}.score.warn{{color:#ffcf5c}}
.next{{margin:18px 0;padding:14px 16px;background:#13241c;border:1px solid #2ec27e;border-radius:10px;color:#9fe6b4;font-weight:600}}
</style></head><body>
<h1>reconx report</h1><div class="sub">{host} · generated {now}</div>
{nxt}
<h2>Open ports</h2><table><tr><th>port</th><th>type</th><th>service</th></tr>{port_rows}</table>
<h2>Confirmed web vulnerabilities</h2><table><tr><th>class</th><th>endpoint</th><th>evidence</th></tr>{web_rows}</table>
<h2>Ranked findings</h2><table><tr><th>score</th><th>type</th><th>detail</th></tr>{fnd_rows}</table>
{loot_block}
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return path
