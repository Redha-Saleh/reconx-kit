"""net.py — tiny HTTP helper shared by the web/loot modules (stdlib, TLS-lax)."""
from __future__ import annotations

import ssl
import urllib.request

_CTX = ssl._create_unverified_context()      # THM reverse-proxy uses self-signed certs
_UA = {"User-Agent": "Mozilla/5.0"}


def get(url: str, timeout: int = 8) -> str:
    """GET a URL and return the body as text. Never raises; '' on failure.
    An HTTP error body (e.g. a 500 with a SQL error) is still returned."""
    try:
        req = urllib.request.Request(url, headers=_UA)
        with urllib.request.urlopen(req, timeout=timeout, context=_CTX) as r:
            return r.read(300000).decode("utf-8", "replace")
    except Exception as e:                    # noqa: BLE001
        body = getattr(e, "read", None)
        if body:
            try:
                return e.read().decode("utf-8", "replace")
            except Exception:                 # noqa: BLE001
                pass
        return ""
