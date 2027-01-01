"""Tamper-EVIDENT audit log (hash chain). Not tamper-proof: anyone with your OS account can
rewrite the whole chain. `netleash audit head` prints the head hash so a human can note it
somewhere else; `netleash audit verify` re-walks the chain.

One JSON object per line: {"seq", "time", "actor", "event", "args", "result_size",
"result_sha256", "prev", "hash"}. Arguments are written already redacted; results are only
summarised (size + sha256), never stored.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from pathlib import Path

from .paths import private_file, state_dir
from .textsafe import redact

GENESIS = "0" * 64


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canon(body)).hexdigest()


def _clean(value, depth: int = 0):
    """Redact and cap argument values before they are written."""
    if depth > 4:
        return "..."
    if isinstance(value, str):
        v = redact(value)
        return v if len(v) <= 2000 else v[:2000] + "...[truncated]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(k)[:64]: _clean(v, depth + 1) for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        return [_clean(v, depth + 1) for v in list(value)[:250]]
    return str(type(value).__name__)


class AuditLog:
    def __init__(self, path: Path | None = None):
        self.path = path or (state_dir() / "audit.jsonl")

    def _last(self) -> tuple[int, str]:
        try:
            with open(self.path, "rb") as f:
                last = None
                for line in f:
                    if line.strip():
                        last = line
        except FileNotFoundError:
            return 0, GENESIS
        if last is None:
            return 0, GENESIS
        e = json.loads(last)
        return int(e["seq"]), str(e["hash"])

    def append(self, actor: str, event: str, args: dict | None = None, result=None) -> dict:
        private_file(self.path)
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            seq, prev = self._last()
            res_bytes = _canon(result) if result is not None else b""
            entry = {
                "seq": seq + 1,
                "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "actor": actor,
                "event": event,
                "args": _clean(args or {}),
                "result_size": len(res_bytes),
                "result_sha256": hashlib.sha256(res_bytes).hexdigest() if res_bytes else None,
                "prev": prev,
            }
            entry["hash"] = _entry_hash(entry)
            os.write(fd, _canon(entry) + b"\n")
            os.fsync(fd)
            return entry
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def verify(self) -> tuple[bool, int, str]:
        """Returns (ok, entries_checked, message)."""
        prev, n = GENESIS, 0
        try:
            lines = self.path.read_bytes().splitlines()
        except FileNotFoundError:
            return True, 0, "no audit log yet"
        for i, raw in enumerate(lines, 1):
            if not raw.strip():
                continue
            try:
                e = json.loads(raw)
            except ValueError:
                return False, n, f"line {i}: not JSON"
            if e.get("prev") != prev:
                return False, n, f"line {i}: chain broken (prev does not match the line before)"
            if e.get("hash") != _entry_hash(e):
                return False, n, f"line {i}: entry was modified (hash mismatch)"
            if e.get("seq") != n + 1:
                return False, n, f"line {i}: sequence gap"
            prev, n = e["hash"], n + 1
        return True, n, f"{n} entries, chain intact, head {prev}"

    def head(self) -> str:
        return self._last()[1]

    def tail(self, n: int = 20) -> list[dict]:
        n = max(1, min(int(n), 100))
        try:
            lines = self.path.read_bytes().splitlines()
        except FileNotFoundError:
            return []
        return [json.loads(x) for x in lines if x.strip()][-n:]
