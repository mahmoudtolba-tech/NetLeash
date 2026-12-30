"""Human-only interaction. Refuses unless stdin AND stdout are terminals and /dev/tty opens.

This stops an MCP-only client and accidental scripted calls. It does NOT stop a program
running as the same OS user that opens its own pty (see README, "Honest limits").
"""

from __future__ import annotations

import getpass
import sys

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
    with open("/dev/tty", "r+", encoding="utf-8", errors="replace") as tty:
        tty.write(prompt)
        tty.flush()
        return tty.readline().rstrip("\n")


def ask_secret(prompt: str, what: str) -> str:
    require_tty(what)
    # getpass reads from /dev/tty with echo off when one is available.
    return getpass.getpass(prompt)
