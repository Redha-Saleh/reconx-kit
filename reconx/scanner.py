"""scanner.py — port scan + service fingerprint for one host.

Fast path uses asyncio: hundreds of concurrent connects with almost no
per-connection overhead (unlike threads). A low-concurrency retry pass catches
ports whose SYN got dropped over a laggy VPN, so we stay both fast AND reliable.
"""
from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import dataclass

from . import config


@dataclass
class Service:
    port: int
    is_http: bool
    server: str          # HTTP Server header, if any
    banner: str          # first line of the response, if any


# --------------------------------------------------------------------------- #
# Port scan (async)
# --------------------------------------------------------------------------- #
async def _probe(host: str, port: int, timeout: float, sem: asyncio.Semaphore):
    async with sem:
        try:
            fut = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(fut, timeout=timeout)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1)
            except Exception:                     # noqa: BLE001
                pass
            return port
        except Exception:                         # noqa: BLE001  (refused / timeout / reset)
            return None


async def _scan_async(host, ports, timeout, concurrency):
    sem = asyncio.Semaphore(concurrency)
    tasks = [asyncio.ensure_future(_probe(host, p, timeout, sem)) for p in ports]
    done = await asyncio.gather(*tasks)
    return {p for p in done if p}


def scan_ports(host: str, ports, timeout: float = config.SCAN_TIMEOUT,
               workers: int = config.SCAN_WORKERS, fast: bool = False):
    """Return sorted open ports.

    Pass 1 is fast and highly concurrent (async). Pass 2 retries only the misses
    at LOWER concurrency + a longer timeout — that's what reliably catches an open
    port whose SYN was dropped under VPN load, without paying for it on every port.
    `workers` = pass-1 concurrency (async, so a few hundred is cheap and safe).
    `fast` = skip the retry pass entirely (quick sweep; may miss a dropped port).
    """
    ports = list(ports)
    if not ports:
        return []
    # Open ports answer fast; cap the pass-1 timeout so filtered ports don't stall us.
    t1 = min(timeout, 1.0 if fast else 1.5)
    found = asyncio.run(_scan_async(host, ports, t1, workers))
    if fast:
        return sorted(found)

    missed = [p for p in ports if p not in found]
    if missed:
        retry_conc = max(40, workers // 4)       # slower + gentler = catches VPN drops
        found |= asyncio.run(_scan_async(host, missed, max(timeout, 2.5), retry_conc))
    return sorted(found)


# --------------------------------------------------------------------------- #
# Service fingerprint (parallel)
# --------------------------------------------------------------------------- #
def fingerprint(host: str, port: int, timeout: float = 2.0) -> Service:
    """Grab a banner and detect HTTP + Server header for one open port."""
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        data = s.recv(2048).decode("latin1", "replace")
        s.close()
    except Exception:                             # noqa: BLE001
        data = ""
    is_http = data[:40].startswith("HTTP/") or "HTTP/1." in data[:40] or port in config.HTTP_HINT_PORTS
    m = re.search(r"(?im)^Server:\s*(.+)$", data)
    server = m.group(1).strip() if m else ""
    banner = data.splitlines()[0][:80] if data.strip() else ""
    return Service(port=port, is_http=is_http, server=server, banner=banner)


def fingerprint_all(host: str, open_ports) -> dict:
    """Return {port: Service} for every open port — fingerprinted in parallel."""
    open_ports = list(open_ports)
    if not open_ports:
        return {}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(len(open_ports), 32)) as ex:
        svcs = ex.map(lambda p: fingerprint(host, p), open_ports)
    return {svc.port: svc for svc in svcs}
