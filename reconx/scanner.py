"""scanner.py — port scan + service fingerprint for one host."""
from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import config


@dataclass
class Service:
    port: int
    is_http: bool
    server: str          # HTTP Server header, if any
    banner: str          # first line of the response, if any


def _scan_port(host: str, port: int, timeout: float):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return port if s.connect_ex((host, port)) == 0 else None
    except Exception:                         # noqa: BLE001
        return None
    finally:
        s.close()


def scan_ports(host: str, ports, timeout: float = config.SCAN_TIMEOUT,
               workers: int = config.SCAN_WORKERS):
    """Return sorted open ports. Two passes: normal, then a slower retry on misses
    (the retry catches ports slow to answer over a laggy VPN). Keep `workers` low
    over a VPN — too many concurrent connects get their SYNs dropped."""
    with ThreadPoolExecutor(max_workers=workers) as ex:
        found = {p for p in ex.map(lambda p: _scan_port(host, p, timeout), ports) if p}
    missed = [p for p in ports if p not in found]
    if missed:
        with ThreadPoolExecutor(max_workers=max(10, workers // 2)) as ex:
            found |= {p for p in ex.map(lambda p: _scan_port(host, p, timeout * 2), missed) if p}
    return sorted(found)


def fingerprint(host: str, port: int, timeout: float = 2.5) -> Service:
    """Grab a banner and detect HTTP + Server header for one open port."""
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        data = s.recv(2048).decode("latin1", "replace")
        s.close()
    except Exception:                         # noqa: BLE001
        data = ""
    is_http = data[:40].startswith("HTTP/") or "HTTP/1." in data[:40] or port in config.HTTP_HINT_PORTS
    m = re.search(r"(?im)^Server:\s*(.+)$", data)
    server = m.group(1).strip() if m else ""
    banner = data.splitlines()[0][:80] if data.strip() else ""
    return Service(port=port, is_http=is_http, server=server, banner=banner)


def fingerprint_all(host: str, open_ports) -> dict:
    """Return {port: Service} for every open port."""
    return {p: fingerprint(host, p) for p in open_ports}
