"""
credstore.py — remembers usernames/passwords found anywhere, so they can be
auto-tried against other services (the "connect the dots" that feels smart).
"""
from __future__ import annotations

import re
import threading

# things that look like creds in loot/output
_PAIR = re.compile(r"([A-Za-z0-9_.\-]{2,32})\s*[:/]\s*([^\s:'\"]{3,40})")
_PASS_KV = re.compile(r"(?:pass(?:word)?|pwd)\s*[=:]\s*['\"]?([^\s'\"]{3,40})", re.I)
_USER_KV = re.compile(r"(?:user(?:name)?|login)\s*[=:]\s*['\"]?([A-Za-z0-9_.\-]{2,32})", re.I)
# usernames from /etc/passwd (shell users only)
_PASSWD = re.compile(r"^([a-z_][a-z0-9_\-]{1,31}):x:\d+:\d+:[^:]*:[^:]*:(?:/bin/bash|/bin/sh)", re.M)

_COMMON_PW = ["password", "admin", "root", "toor", "123456", "letmein"]


class CredStore:
    def __init__(self):
        self.users: set[str] = set()
        self.passwords: set[str] = set()
        self.pairs: set[tuple] = set()   # (user, pass) known together
        self._lock = threading.Lock()    # harvest runs from parallel enum threads

    _STOP = {"the", "and", "for", "user", "null", "username", "password",
             "login", "passwd", "pass", "pwd", "name"}

    def add_user(self, u):
        if u and u.lower() not in self._STOP:
            with self._lock:
                self.users.add(u)

    def add_pass(self, p):
        if p and not p.startswith("/") and p.lower() not in self._STOP:
            with self._lock:
                self.passwords.add(p)

    def add_pair(self, u, p):
        self.add_user(u); self.add_pass(p)
        with self._lock:
            self.pairs.add((u, p))

    def harvest(self, text: str):
        """Scan arbitrary tool output / file content for creds."""
        if not text:
            return
        for u in _PASSWD.findall(text):
            self.add_user(u)
        for u in _USER_KV.findall(text):
            self.add_user(u)
        for p in _PASS_KV.findall(text):
            self.add_pass(p)
        for u, p in _PAIR.findall(text):
            # avoid matching urls / times etc. — keep plausible pairs
            if p.lower() in _COMMON_PW or u.lower() in ("admin", "root", "user", "ftp"):
                self.add_pair(u, p)

    def candidates(self):
        """(user, pass) pairs to try: known pairs + cartesian of users x (passwords+common)."""
        pw = list(self.passwords) + _COMMON_PW
        cands = list(self.pairs)
        for u in self.users:
            for p in pw:
                cands.append((u, p))
        # de-dup, cap
        seen, out = set(), []
        for c in cands:
            if c not in seen:
                seen.add(c); out.append(c)
        return out[:200]

    def summary(self):
        return (f"users={sorted(self.users) or '-'}  "
                f"passwords={sorted(self.passwords) or '-'}  "
                f"pairs={sorted(self.pairs) or '-'}")
