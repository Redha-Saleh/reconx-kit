"""cli.py — the pipeline: scan -> fingerprint -> web probe -> loot -> steps -> AI -> export."""
from __future__ import annotations

import argparse
from urllib.parse import urlparse

from . import (config, scanner, web, loot as loot_mod, playbook, ai, farm_export,
               advisor, ui, engine, repl, payloads, report as report_mod)


def _host_only(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split("/", 1)[0].split(":", 1)[0]


def _parse_ports(spec: str):
    if not spec:
        return config.COMMON_PORTS
    out = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return sorted(out)


def build_parser():
    p = argparse.ArgumentParser(
        prog="reconx", description="Recon -> triage -> loot -> farm, for authorized CTF targets.")
    p.add_argument("target", nargs="?", default="",
                   help="host/IP/URL, or several comma-separated")
    p.add_argument("--targets", metavar="FILE", default=None,
                   help="file with one target per line (attack many)")
    p.add_argument("--ports", default="", help="e.g. 1-2000 or 22,80,445 (default: top ~114)")
    p.add_argument("--timeout", type=float, default=config.SCAN_TIMEOUT, help="per-port seconds")
    p.add_argument("--workers", type=int, default=config.SCAN_WORKERS,
                   help="async pass-1 concurrency (default 200; retry pass auto-lowers it)")
    p.add_argument("--fast", action="store_true",
                   help="quick sweep: shorter timeout, skip the slow retry pass")
    p.add_argument("--loot", action="store_true", help="auto-grab flag on easy wins (FTP/SMB/LFI/RCE)")
    p.add_argument("--auto", action="store_true",
                   help="auto-enum engine: run real tools, harvest+correlate creds, rank findings")
    p.add_argument("--deep", action="store_true",
                   help="with --auto: also run the slow nmap vuln scripts")
    p.add_argument("--steps", action="store_true", help="print per-port tool suggestions")
    p.add_argument("--ai", action="store_true", help="AI triage of findings (local Ollama)")
    p.add_argument("--export", nargs="?", const="generated_exploits", default=None,
                   metavar="DIR", help="export confirmed web vulns as AegisFarm exploits")
    p.add_argument("--report", metavar="FILE", default=None,
                   help="write a Markdown report of the run")
    return p


def run_one(host, args):
    ports = _parse_ports(args.ports)

    # 1) scan
    mode = "fast" if getattr(args, "fast", False) else "normal"
    print(ui.header(f"# recon {host}  ({len(ports)} ports, {mode}, conc {args.workers})"))
    open_ports = scanner.scan_ports(host, ports, args.timeout, args.workers,
                                    fast=getattr(args, "fast", False))
    if not open_ports:
        print(ui.yellow("  no open ports (host down / firewalled / VPN slow — try --timeout 4)."))
        return
    print(ui.header("# open ports: ") + ui.green(str(open_ports)) + "\n")

    # 2) fingerprint
    services = scanner.fingerprint_all(host, open_ports)
    report = [f"TARGET {host}", "", "OPEN PORTS (all OPEN; services detected, NOT yet exploited):"]
    rep = {"host": host, "ports": [], "web": [], "loot": [], "findings": [], "steps": []}
    http_bases = []
    for port in open_ports:
        svc = services[port]
        tag = "HTTP" if svc.is_http else "tcp "
        extra = svc.server or svc.banner or "(no banner)"
        print(f"  {ui.green(f'{port:5}')}/{ui.blue(tag)}  {extra}")
        report.append(f"  port {port} OPEN [{tag.strip()}] {extra}")
        rep["ports"].append((port, tag.strip(), extra))
        if svc.is_http:
            scheme = "https" if port in (443, 8443) else "http"
            http_bases.append(f"{scheme}://{host}:{port}/")

    # 3) web deep-probe (+ optional farm export)
    web_hits = []
    if http_bases:
        print(ui.header(f"\n# deep-probe {len(http_bases)} HTTP service(s)"))
        for base in http_bases:
            print(ui.dim(f"\n-- {base}"))
            hits = web.probe(base)
            port = urlparse(base).port or (443 if base.startswith("https") else 80)
            for h in hits:
                web_hits.append(h)
                if args.export:
                    fp = farm_export.export(h, port, args.export)
                    if fp:
                        print(ui.green(f"  -> exported farm exploit: {fp}"))
    report.append("")
    report.append("CONFIRMED WEB VULNERABILITIES (proven by scanner):" if web_hits
                  else "CONFIRMED WEB VULNERABILITIES: none")
    for h in web_hits:
        report.append(f"  CONFIRMED {h.cls} at {h.base}{h.path}?{h.param}=")
    rep["web"] = web_hits

    # 4) loot
    if args.loot:
        print(ui.header("\n# Auto-loot (anonymous/null access + confirmed web vulns)"))
        results = []
        if 21 in open_ports:
            print("  trying FTP anonymous ...");  results += loot_mod.ftp_anon(host)
        if {139, 445} & set(open_ports):
            print("  trying SMB null session ..."); results += loot_mod.smb_null(host)
        for h in web_hits:
            if h.cls in ("lfi", "path_trav", "cmd_inject"):
                print(f"  reading flag paths via {h.cls} ..."); results += loot_mod.web_files(h)
        loot_mod.report(results)
        rep["loot"] = results

    # 5) auto-enum engine (--auto): run tools, harvest+correlate creds, rank
    if args.auto:
        findings, store = engine.auto(host, services, open_ports, web_hits, args.deep)
        engine.report(findings, store)
        rep["findings"] = findings

    # 6) per-port playbook
    if args.steps:
        playbook.report(services, host)
        rep["steps"] = [(p, (services[p].server or services[p].banner or
                             ("HTTP" if services[p].is_http else "")),
                         playbook.steps_for(services[p], host)) for p in sorted(services)]

    # report export
    if args.report:
        path = report_mod.write(rep, args.report)
        print(ui.green(f"\n# report written: {path}"))

    # 6) AI triage
    if args.ai:
        print("\n# AI triage (ranking + next step)\n")
        print(ai.analyze("\n".join(report)))


def _collect_targets(args):
    hosts = []
    if args.target:
        hosts += [t for t in args.target.split(",") if t.strip()]
    if args.targets:
        with open(args.targets) as fh:
            hosts += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    return [_host_only(h) for h in hosts]


def main(argv=None):
    import sys
    raw = sys.argv[1:] if argv is None else argv
    # subcommand: `advise <keyword>` — the deterministic advisor (AI replacement)
    if raw and raw[0] == "advise":
        advisor.run(raw[1:])
        return
    # subcommand: `shell` — interactive mode
    if raw and raw[0] in ("shell", "repl", "i"):
        repl.shell()
        return
    # subcommand: `payload <kind> <lhost> [lport]`
    if raw and raw[0] in ("payload", "payloads", "rev"):
        payloads.run(raw[1:])
        return

    args = build_parser().parse_args(raw)
    hosts = _collect_targets(args)
    if not hosts:
        print("no target. usage: run.py <ip> [--loot --steps --export DIR]  "
              "| run.py --targets file.txt  | run.py advise <topic>")
        return
    for i, host in enumerate(hosts):
        if len(hosts) > 1:
            print(ui.magenta(f"\n{'='*60}\n# TARGET {i+1}/{len(hosts)}: {host}\n{'='*60}"))
        try:
            run_one(host, args)
        except KeyboardInterrupt:
            print("\n[interrupted — moving on]")
            continue


if __name__ == "__main__":
    main()
