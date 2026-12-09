"""web.py — crawl a web service and confirm injection vulns with evidence."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote, urlparse

from . import config, ui
from .net import get

_HREF = re.compile(r'href=["\']([^"\'#]+)["\']', re.I)
_FORM = re.compile(r'<form[^>]*action=["\']([^"\']*)["\'][^>]*>(.*?)</form>', re.I | re.S)
_INPUT = re.compile(r'<input[^>]*name=["\']([^"\']+)["\']', re.I)
_ADDR = re.compile(r'/[\w/.-]+\?[\w.-]+=', re.I)   # also catches mock address-bar URLs


@dataclass
class WebHit:
    cls: str
    path: str
    param: str
    base: str            # scheme://host:port
    evidence: str


def _confirm(kind: str, text: str) -> str | None:
    """Return a short evidence snippet if the payload fired, else None."""
    low = text.lower()
    if kind == "sql_error":
        for s in config.SQL_ERRORS:
            i = low.find(s)
            if i >= 0:
                return repr(text[i:i + 60])
    elif kind == "passwd":
        i = text.find(config.PASSWD_SIG)
        if i >= 0:
            return repr(text[i:i + 60])
    elif kind == "cmd":
        m = config.CMD_SIG.search(text)
        if m:
            return repr(text[m.start():m.start() + 60])
    elif kind == "ssti":
        if config.SSTI_MARKER_OUT in text:        # {{7*7}} got evaluated to 49
            return f"template eval: {config.SSTI_MARKER_IN} -> {config.SSTI_MARKER_OUT}"
    elif kind == "xss":
        if f"<{config.XSS_MARKER}>" in text:       # marker reflected unescaped
            return f"reflected <{config.XSS_MARKER}> unescaped (reflected XSS)"
    return None


def _classes_for(param: str):
    out = {"sqli"}
    p = param.lower()
    for names, classes in config.PARAM_HINTS:
        if p in names:
            out.update(classes)
    return out


def crawl(base: str, timeout: int = 6):
    """Return {(path, param)} the page exposes via links, forms, address bars."""
    found = set()
    html = get(base.rstrip("/") + "/", timeout)
    for href in _HREF.findall(html) + _ADDR.findall(html):
        if "?" in href and "=" in href:
            p = urlparse(href)
            path = p.path or "/"
            query = p.query or href.split("?", 1)[1]
            for pair in query.split("&"):
                if "=" in pair:
                    found.add((path, pair.split("=", 1)[0]))
    for action, inner in _FORM.findall(html):
        for name in _INPUT.findall(inner):
            found.add((action or "/", name))
    return found


def sensitive(base: str) -> list:
    """Quick GET of commonly-exposed files (.git, .env, backups, phpinfo...).
    Returns [(path, note)] for ones that look present."""
    base = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
    found = []
    for path, sig in config.SENSITIVE_PATHS:
        body = get(f"{base}{path}", timeout=5)
        if not body:
            continue
        low = body.lower()
        bad = any(x in low for x in ("not found", "404", "<title>404", "forbidden"))
        if sig and sig.lower() in low:
            found.append((path, f"exposed ({sig!r} present)"))
        elif not sig and body.strip() and not bad and len(body) > 5:
            found.append((path, "reachable"))
    for path, note in found:
        print(ui.yellow(f"  [!] exposed: {path}  ") + ui.dim(note))
    if not found:
        print(ui.dim("  no common sensitive files exposed."))
    return found


def probe(base: str) -> list:
    """Probe one web service. Returns a list of WebHit (confirmed vulns)."""
    base = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
    crawled = crawl(base)
    if crawled:
        print(f"[crawl] {len(crawled)} endpoint(s): {sorted(crawled)}")

    hits = []
    for cls, spec in config.WEB_PROBES.items():
        endpoints = list(config.STATIC_ENDPOINTS.get(cls, []))
        endpoints += [f"{p}?{q}=" for (p, q) in crawled if cls in _classes_for(q)]
        for ep in endpoints:
            path, _, q = ep.partition("?")
            param = q.split("=", 1)[0]
            body = get(f"{base}{path}?{param}={quote(spec['payload'])}")
            ev = _confirm(spec["confirm"], body)
            if ev:
                src = "crawl" if (path, param) in crawled else "static"
                print(ui.green(f"  [+] {cls:11} VULNERABLE  {path}?{param}=") +
                      ui.dim(f"  ({src})  -> {ev}"))
                hits.append(WebHit(cls, path, param, base, ev))
                break
    if not hits:
        print(ui.dim("  no injection confirmed on tried endpoints."))
    return hits
