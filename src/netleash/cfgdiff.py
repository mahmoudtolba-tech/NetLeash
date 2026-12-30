"""Hierarchical config model for IOS-style configs (IOS, FRR vtysh).

Used to show the real diff of a change and to build the rollback: the commands that take the
running config from "after" back to the backup. The rollback is accepted only when the
backup-vs-after-rollback diff is EMPTY; anything else marks the device `needs-human`.
"""

from __future__ import annotations

import re

# Lines that are noise, not configuration.
_NOISE = re.compile(
    r"^(!.*|end|exit|exit-[a-z-]+|Building configuration.*|Current configuration.*|"
    r"frr version .*|frr defaults .*|Last configuration change.*|NVRAM config last updated.*|"
    r"! Last configuration change.*|[A-Za-z0-9_.-]+#.*)$"
)


def parse(text: str) -> list[tuple[str, tuple[str, ...]]]:
    """Return an ordered list of (parent, children). A top-level line with no indented lines
    under it has an empty children tuple. Children keep their text without indentation."""
    blocks: list[tuple[str, list[str]]] = []
    for raw in text.replace("\r", "").splitlines():
        if not raw.strip():
            continue
        line = raw.rstrip()
        indented = line[:1] in (" ", "\t")
        stripped = line.strip()
        if _NOISE.match(stripped):
            continue
        if indented and blocks:
            blocks[-1][1].append(" ".join(stripped.split()))
        else:
            blocks.append((" ".join(stripped.split()), []))
    return [(p, tuple(c)) for p, c in blocks]


def _as_map(blocks):
    out: dict[str, list[str]] = {}
    for p, ch in blocks:
        out.setdefault(p, []).extend(ch)
    return out


def diff(before: str, after: str) -> list[str]:
    """Unified-ish diff lines ('+ ' / '- '), hierarchical, for display (callers redact)."""
    b, a = _as_map(parse(before)), _as_map(parse(after))
    out: list[str] = []
    for p in a:
        if p not in b:
            out.append(f"+ {p}")
            out.extend(f"+  {c}" for c in a[p])
    for p in b:
        if p not in a:
            out.append(f"- {p}")
            out.extend(f"-  {c}" for c in b[p])
    for p in a:
        if p in b:
            added = [c for c in a[p] if c not in b[p]]
            removed = [c for c in b[p] if c not in a[p]]
            if added or removed:
                out.append(f"  {p}")
                out.extend(f"+  {c}" for c in added)
                out.extend(f"-  {c}" for c in removed)
    return out


def negate(line: str) -> str:
    s = line.strip()
    return s[3:] if s.lower().startswith("no ") else f"no {s}"


def rollback_commands(backup: str, current: str) -> list[str]:
    """Config-mode commands that turn `current` back into `backup`."""
    b, c = _as_map(parse(backup)), _as_map(parse(current))
    cmds: list[str] = []
    # Remove whole blocks/lines that are new.
    for p in c:
        if p not in b:
            cmds.append(negate(p))
    # Re-create blocks/lines that disappeared.
    for p in b:
        if p not in c:
            cmds.append(p)
            if b[p]:
                cmds.extend(b[p])
                cmds.append("exit")
    # Fix children of blocks present in both.
    for p in b:
        if p in c:
            extra = [x for x in c[p] if x not in b[p]]
            missing = [x for x in b[p] if x not in c[p]]
            if extra or missing:
                cmds.append(p)
                cmds.extend(negate(x) for x in extra)
                cmds.extend(missing)
                cmds.append("exit")
    return cmds


def top_level_contexts(lines: list[str]) -> list[str]:
    """The top-level lines a plan touches (a line followed by indented lines, or a bare line)."""
    ctx = []
    for ln in lines:
        if ln[:1] not in (" ", "\t"):
            ctx.append(" ".join(ln.split()))
    return ctx
