"""
config.py — all the tunables in ONE place. Edit here, not in the logic files.

Add a port, a probe endpoint, a playbook command, or tweak the AI prompt here;
the modules just read these values.
"""
from __future__ import annotations

import os
import re

# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #
# Most famous TCP ports (nmap top-~120 style) — the default scan set.
COMMON_PORTS = [
    7, 13, 20, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 123, 135, 137, 139, 143, 161, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1110, 1433, 1434, 1521, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2375, 2376, 2717, 3000, 3128, 3268, 3306, 3389, 4444,
    4899, 5000, 5001, 5002, 5003, 5004, 5005, 5009, 5060, 5432, 5555, 5601,
    5631, 5666, 5800, 5900, 5985, 5986, 6000, 6001, 6379, 6667, 7001, 7070,
    8000, 8008, 8009, 8080, 8081, 8083, 8443, 8888, 9000, 9090, 9100, 9200,
    9300, 9999, 10000, 11211, 27017, 27018, 50000,
]
HTTP_HINT_PORTS = {80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000}

SCAN_TIMEOUT = 3.0        # seconds per port (retry-pass timeout; pass-1 is auto-capped)
SCAN_WORKERS = 200        # async pass-1 concurrency (cheap — not threads). Retry pass is auto-gentler.

# --------------------------------------------------------------------------- #
# Web vulnerability detection (probe)
# --------------------------------------------------------------------------- #
# unique markers so a reflection/eval can't be confused with page content
XSS_MARKER = "rcxX7"            # reflected unescaped => XSS
SSTI_MARKER_IN = "rcx{{7*7}}"   # if the engine evaluates it ...
SSTI_MARKER_OUT = "rcx49"       # ... we see this

# class -> injection payload + how we confirm it fired
WEB_PROBES = {
    "sqli":       {"payload": "'",                      "confirm": "sql_error"},
    "path_trav":  {"payload": "../../../../etc/passwd", "confirm": "passwd"},
    "cmd_inject": {"payload": "127.0.0.1;id",           "confirm": "cmd"},
    "ssti":       {"payload": SSTI_MARKER_IN,           "confirm": "ssti"},
    "xss":        {"payload": f"<{XSS_MARKER}>",        "confirm": "xss"},
}
# static endpoints to try per class when crawling finds nothing
STATIC_ENDPOINTS = {
    "sqli": ["/article?id=1", "/search?q=1", "/item?id=1", "/product?id=1"],
    "path_trav": ["/file?name=x", "/download?file=x", "/view?page=x"],
    "cmd_inject": ["/ping?host=1", "/exec?cmd=1", "/run?host=1"],
    "ssti": ["/search?q=1", "/greet?name=x", "/page?name=x"],
    "xss": ["/search?q=1", "/greet?name=x", "/comment?text=x"],
}
# crawled param name -> extra classes to try (sqli is always tried)
PARAM_HINTS = [
    (("file", "path", "page", "include", "doc", "name"), ["path_trav"]),
    (("cmd", "exec", "ping", "run", "host", "command"), ["cmd_inject"]),
    (("id", "uid", "q", "s", "search", "query", "term", "keyword"), ["sqli"]),
    (("q", "s", "search", "query", "name", "msg", "text", "comment", "input"),
     ["xss", "ssti"]),
]

# exposed files worth a quick GET on any web service (loud wins)
SENSITIVE_PATHS = [
    ("/.git/HEAD", "ref:"), ("/.env", "="), ("/robots.txt", ""),
    ("/.htpasswd", ":"), ("/backup.zip", "PK"), ("/db.sql", "INSERT"),
    ("/phpinfo.php", "phpinfo()"), ("/server-status", "Apache Server Status"),
    ("/config.php.bak", "<?php"), ("/wp-config.php.bak", "DB_PASSWORD"),
    ("/.DS_Store", ""), ("/admin/", "login"), ("/.svn/entries", ""),
]

SQL_ERRORS = ["sql syntax", "mysql", "you have an error", "sqlite",
              "unclosed quotation", "ora-", "syntax error", "sqlstate",
              "warning: pg_", "psql", "odbc", "quoted string not properly"]
PASSWD_SIG = "root:x:0:0:"
CMD_SIG = re.compile(r"uid=\d+\(")

# --------------------------------------------------------------------------- #
# Loot (auto-grab the flag on easy wins)
# --------------------------------------------------------------------------- #
FLAG_RE = re.compile(r"(THM\{[^}]{1,80}\}|flag\{[^}]{1,80}\}|[A-Fa-f0-9]{32})")
FLAG_PATHS = [
    "/root/root.txt", "/home/user/user.txt", "/home/ubuntu/user.txt",
    "/var/www/flag.txt", "/flag.txt", "/flag", "/etc/passwd",
]

# --------------------------------------------------------------------------- #
# Bridge to AegisFarm
# --------------------------------------------------------------------------- #
FARM_CLASSES = {"sqli", "path_trav", "lfi", "cmd_inject"}

# --------------------------------------------------------------------------- #
# AI analyst (local Ollama)
# --------------------------------------------------------------------------- #
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")
AI_SYSTEM_PROMPT = (
    "You are a CTF recon triage assistant. You receive a FACTS block from a scanner: "
    "open ports with service banners, and any CONFIRMED web vulnerabilities already "
    "proven by the scanner.\n\n"
    "HARD RULES (follow exactly):\n"
    "- Use ONLY what is in the FACTS. NEVER invent a vulnerability, CVE, version flaw, "
    "or exploit that is not listed as CONFIRMED.\n"
    "- Every port shown is OPEN. Never say a port is closed or filtered.\n"
    "- A service with a banner but NO confirmed vuln is NOT known to be vulnerable. "
    "Give only a generic manual enumeration step for it. Do NOT name a specific CVE "
    "unless it literally appears in the FACTS.\n"
    "- Do not guess version-specific exploits.\n\n"
    "Output exactly two sections, terse, no preamble:\n"
    "CONFIRMED (act now): each proven vuln, ranked, with the exact next step. "
    "If none, write 'none'.\n"
    "TO CHECK (manual): each open service not yet tested, one generic enumeration step."
)
