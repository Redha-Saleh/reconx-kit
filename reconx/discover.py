"""
discover.py — find live hosts on a subnet (v4.0).

Attack-Defense gives you a /24 of opponents. This connect-scans a few common
ports across the range (async, fast) and returns the IPs that answer, so you can
feed them straight into an attack run.
"""
from __future__ import annotations

import asyncio
import ipaddress

from . import ui

# a host that answers on ANY of these is "live"
PROBE_PORTS = [22, 80, 443, 445, 21, 3389, 8080, 139, 25, 53]


async def _alive(host, timeout, sem):
    async with sem:
        for port in PROBE_PORTS:
            try:
                fut = asyncio.open_connection(host, port)
                r, w = await asyncio.wait_for(fut, timeout=timeout)
                w.close()
                return host
            except Exception:                     # noqa: BLE001
                continue
        return None


async def _sweep(hosts, timeout, concurrency):
    sem = asyncio.Semaphore(concurrency)
    tasks = [asyncio.ensure_future(_alive(h, timeout, sem)) for h in hosts]
    done = await asyncio.gather(*tasks)
    return [h for h in done if h]


def hosts(cidr: str):
    """Expand a CIDR / range into host IP strings. Accepts '10.0.0.0/24' or a single IP."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        return [str(ip) for ip in net.hosts()] if net.num_addresses > 1 else [str(net.network_address)]
    except ValueError:
        return [cidr]   # not a CIDR — treat as a literal host


def discover(cidr: str, timeout: float = 1.0, concurrency: int = 256):
    """Return a sorted list of live hosts in the subnet."""
    targets = hosts(cidr)
    print(ui.header(f"# discover {cidr}  ({len(targets)} addresses) ..."))
    live = asyncio.run(_sweep(targets, timeout, concurrency))
    live = sorted(live, key=lambda ip: tuple(int(x) for x in ip.split(".")) if ip.count(".") == 3 else ip)
    print(ui.green(f"  {len(live)} live host(s): ") + ui.bold(", ".join(live) or "none"))
    return live
