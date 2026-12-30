"""Where NetLeash keeps its own state (known_hosts, later plans, backups, audit).

Directories are 0700 and files 0600. Nothing here is ever returned to a model.
"""

from __future__ import annotations

import os
from pathlib import Path


def state_dir() -> Path:
    env = os.environ.get("NETLEASH_STATE_DIR")
    if env:
        base = Path(env)
    else:
        xdg = os.environ.get("XDG_STATE_HOME")
        base = (Path(xdg) if xdg else Path.home() / ".local" / "state") / "netleash"
    git = inside_git_tree(base)
    if git:
        raise RuntimeError(
            f"state directory {base} is inside the git work tree {git}; NetLeash keeps known_hosts, "
            "backups and the audit log there and refuses to risk committing them. Set NETLEASH_STATE_DIR."
        )
    ensure_private_dir(base)
    return base


def inside_git_tree(path: Path) -> Path | None:
    p = path.absolute()
    for parent in (p, *p.parents):
        if (parent / ".git").exists():
            return parent
    return None


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise RuntimeError(f"{path} is not a plain directory")
    os.chmod(path, 0o700)
    return path


def private_file(path: Path) -> Path:
    """Create the file if missing (0600) and make sure it is 0600."""
    if path.is_symlink():
        raise RuntimeError(f"{path} is a symlink; refusing")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    os.chmod(path, 0o600)
    return path


def known_hosts_path() -> Path:
    return private_file(state_dir() / "known_hosts")
