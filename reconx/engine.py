"""
engine.py — the decision engine (v2). For each open service it RUNS the right
enumeration tool, reads the output, harvests credentials, and scores findings.
Then it correlates creds across services (tries found creds on FTP/SMB/SSH).

Runs real tools (nmap, enum4linux-ng, smbclient, ...) if installed; if a tool is
missing it says so and moves on. Everything is time-boxed and never fatal.
"""
from __future__ import annotations

import shutil
import subprocess
from ftplib import FTP

from . import ui, loot as loot_mod
from .credstore import CredStore

# finding type -> exploitability score (higher = juicier)
SCORE = {
    "web-vuln": 90, "anon-ftp": 70, "smb-share": 65, "smb-users": 55,
    "cve": 85, "cred-works": 100, "nfs-export": 60, "default-cred": 95,
    "web-dir": 50,
}

_WL = "/usr/share/wordlists/dirb/common.txt"


def _have(tool):
    return shutil.which(tool) is not None


def _run(cmd, timeout=90):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "") + (r.stderr or "")
    except FileNotFoundError:
        return f"__MISSING__{cmd[0]}"
    except Exception as e:  # noqa: BLE001
        return f"__ERROR__{e.__class__.__name__}"


def _enum_smb(host, store, findings):
    if _have("enum4linux-ng"):
        out = _run(["enum4linux-ng", "-A", host], 120)
    elif _have("enum4linux"):
        out = _run(["enum4linux", "-a", host], 120)
    else:
        findings.append(("smb-users", 0, "install enum4linux-ng for SMB user enum"))
        out = ""
    store.harvest(out)
    # null-session shares + harvest creds from share files
    for label, val in loot_mod.smb_null(host):
        if "shares:" in str(val):
            findings.append(("smb-share", SCORE["smb-share"], f"SMB {val}"))
    for name, text in loot_mod.smb_texts(host):
        store.harvest(text)
    if store.users:
        findings.append(("smb-users", SCORE["smb-users"], f"users found: {sorted(store.users)}"))


def _enum_ftp(host, store, findings):
    res = loot_mod.ftp_anon(host)
    for label, val in res:
        if "anonymous login OK" in str(val):
            findings.append(("anon-ftp", SCORE["anon-ftp"], "anonymous FTP allowed"))
        if "{" in str(val):
            findings.append(("web-vuln", SCORE["web-vuln"], f"flag via FTP: {val}"))
    # harvest creds from the actual file contents
    for name, text in loot_mod.ftp_texts(host):
        store.harvest(text)


def _enum_versions(host, ports, findings, deep=False):
    if not _have("nmap"):
        findings.append(("cve", 0, "install nmap for version scan"))
        return
    from .playbook import BANNER_CVES
    plist = ",".join(str(p) for p in ports)
    # fast: version detection only. -T4, light intensity, bounded retries + host timeout
    # so one slow service can't stall the whole scan. CVEs matched instantly from the table.
    out = _run(["nmap", "-sV", "--version-light", "-T4", "-n", "-Pn",
                "--max-retries", "1", "--host-timeout", "60s",
                "-p", plist, host], 75)
    low = out.lower()
    for sub, note in BANNER_CVES:
        if sub in low:
            findings.append(("cve", SCORE["cve"], note))
    # deep (opt-in): full vuln scripts, slow
    if deep:
        out2 = _run(["nmap", "-sV", "-p", plist, "--script", "vuln", host], 240)
        for line in out2.splitlines():
            if "cve-" in line.lower() or "VULNERABLE" in line:
                findings.append(("cve", SCORE["cve"], line.strip()[:100]))


def _enum_web_dirs(host, services, findings):
    if not _have("gobuster"):
        return
    import os
    import re
    wl = _WL if os.path.exists(_WL) else None
    if not wl:
        return
    for port, svc in services.items():
        if not getattr(svc, "is_http", False):
            continue
        scheme = "https" if port in (443, 8443) else "http"
        out = _run(["gobuster", "dir", "-u", f"{scheme}://{host}:{port}",
                    "-w", wl, "-q", "-t", "30", "--timeout", "5s", "--no-error"], 90)
        for line in out.splitlines():
            m = re.match(r"(/\S+)\s*\(Status:\s*(\d+)\)", line.strip())
            if m and m.group(2) in ("200", "301", "302", "401", "403"):
                findings.append(("web-dir", SCORE["web-dir"], f"{port}{m.group(1)} [{m.group(2)}]"))


# --------------------------------------------------------------------------- #
# credential correlation
# --------------------------------------------------------------------------- #
def _try_ftp(host, u, p):
    try:
        f = FTP(); f.connect(host, 21, timeout=6); f.login(u, p); f.quit()
        return True
    except Exception:  # noqa: BLE001
        return False


def _try_smb(host, u, p):
    if not _have("smbclient"):
        return False
    out = _run(["smbclient", "-L", f"//{host}", "-U", f"{u}%{p}"], 20)
    return "Sharename" in out or "Disk" in out


def correlate(host, open_ports, store, findings):
    cands = store.candidates()
    if not cands:
        return
    print(ui.dim(f"  trying {len(cands)} credential combos on open services ..."))
    for u, p in cands:
        if 21 in open_ports and _try_ftp(host, u, p):
            findings.append(("cred-works", SCORE["cred-works"], f"FTP login works: {u}:{p}"))
            store.add_pair(u, p)
        if (139 in open_ports or 445 in open_ports) and _try_smb(host, u, p):
            findings.append(("cred-works", SCORE["cred-works"], f"SMB login works: {u}:{p}"))
            store.add_pair(u, p)
    if 22 in open_ports and store.pairs:
        # SSH password auth needs sshpass/manual — hand it over, don't brute blindly
        best = sorted(store.pairs)[0]
        findings.append(("cred-works", 80,
                         f"try SSH: sshpass -p '{best[1]}' ssh {best[0]}@{host}"))


def auto(host, services, open_ports, web_hits, deep=False):
    """Run the full auto-enum + correlation. Returns (findings, store)."""
    store = CredStore()
    findings = []

    # web vulns already confirmed by the pipeline
    for h in web_hits:
        findings.append(("web-vuln", SCORE["web-vuln"], f"{h.cls} at {h.base}{h.path}?{h.param}="))

    print(ui.header("\n# Auto-enum engine (running real tools, harvesting creds)"))
    if 21 in open_ports:
        print(ui.dim("  [ftp] anonymous + file harvest ...")); _enum_ftp(host, store, findings)
    if 139 in open_ports or 445 in open_ports:
        print(ui.dim("  [smb] enum4linux-ng + shares ...")); _enum_smb(host, store, findings)
    msg = "version + vuln scripts (slow)" if deep else "version scan (fast)"
    print(ui.dim(f"  [nmap] {msg} ...")); _enum_versions(host, open_ports, findings, deep)
    if any(getattr(s, "is_http", False) for s in services.values()):
        print(ui.dim("  [gobuster] web dir brute ...")); _enum_web_dirs(host, services, findings)

    # correlate harvested creds
    if store.users or store.passwords or store.pairs:
        print(ui.header("\n# Credential correlation"))
        print(ui.dim(f"  harvested: {store.summary()}"))
        correlate(host, open_ports, store, findings)

    return findings, store


def report(findings, store):
    print(ui.header("\n# Ranked findings (most exploitable first)"))
    if not findings:
        print(ui.dim("  nothing actionable auto-found — use --steps for the manual playbook."))
        return
    for kind, score, detail in sorted(findings, key=lambda x: -x[1]):
        bar = ui.green if score >= 85 else (ui.yellow if score >= 55 else ui.dim)
        print(f"  {bar(f'[{score:3}]')} {ui.bold(kind):22} {detail}")
    if store.users or store.pairs:
        print(ui.dim(f"\n  creds: {store.summary()}"))
