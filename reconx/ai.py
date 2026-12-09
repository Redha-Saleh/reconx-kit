"""ai.py — the BRAIN step: send findings to local Ollama, get ranked triage."""
from __future__ import annotations

import json
import urllib.request

from . import config


def analyze(findings_text: str, timeout: int = 180) -> str:
    body = json.dumps({
        "model": config.OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": config.AI_SYSTEM_PROMPT},
            {"role": "user", "content": findings_text},
        ],
        "stream": False,
        "options": {"temperature": 0},        # deterministic -> less hallucination
    }).encode()
    req = urllib.request.Request(
        config.OLLAMA_URL, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        return data.get("message", {}).get("content", "(no content)").strip()
    except Exception as e:                      # noqa: BLE001
        return (f"[AI unavailable: {e!r}]\n"
                f"Is Ollama running? Try: ollama serve &  and  ollama pull {config.OLLAMA_MODEL}")
