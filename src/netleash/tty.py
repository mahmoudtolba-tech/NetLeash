"""Human-only interaction. Refuses unless stdin AND stdout are terminals and /dev/tty opens.

This stops an MCP-only client and accidental scripted calls. It does NOT stop a program
running as the same OS user that opens its own pty (see README, "Honest limits").
"""

from __future__ import annotations

import getpass
import secrets
import sys
import time

from .errors import NetLeashError


class NoTTY(NetLeashError):
    code = "no_tty"


def require_tty(what: str) -> None:
    try:
        ok = sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        ok = False
    if not ok:
        raise NoTTY(f"{what} needs a human at an interactive terminal (stdin and stdout must be a TTY)")
    try:
        with open("/dev/tty", "r+b", buffering=0):
            pass
    except OSError:
        raise NoTTY(f"{what} needs a controlling terminal (/dev/tty)") from None


def ask(prompt: str, what: str) -> str:
    require_tty(what)
    # Separate write and read handles: a text-mode "r+" handle on a terminal is not seekable and
    # fails on the first write (found by qa on a real pty).
    with open("/dev/tty", "w", encoding="utf-8", errors="replace") as out, \
            open("/dev/tty", encoding="utf-8", errors="replace") as inp:
        out.write(prompt)
        out.flush()
        return inp.readline().rstrip("\r\n")


def ask_secret(prompt: str, what: str) -> str:
    require_tty(what)
    # getpass reads from /dev/tty with echo off when one is available.
    return getpass.getpass(prompt)


CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_TTL = 120
CODE_TRIES = 3


def challenge(what: str, on_attempt=None, clock=time.monotonic) -> bool:
    """Print a fresh single-use 6-character code on the TTY and ask for it back.
    Valid for CODE_TTL seconds; CODE_TRIES wrong answers end the attempt. `on_attempt(ok, reason)`
    is called for every try (for the audit log)."""
    require_tty(what)
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
    issued = clock()
    for attempt in range(1, CODE_TRIES + 1):
        answer = ask(f"Type this code to confirm ({what}): {code}\n> ", what)
        if clock() - issued > CODE_TTL:
            if on_attempt:
                on_attempt(False, "expired")
            return False
        if secrets.compare_digest(answer.strip().upper(), code):
            if on_attempt:
                on_attempt(True, f"try {attempt}")
            return True
        if on_attempt:
            on_attempt(False, f"wrong code (try {attempt})")
    return False
