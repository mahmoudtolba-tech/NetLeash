"""Credentials: OS keyring, an environment variable, or ssh-agent. Never files, never output.

Keyring entries (service "netleash"):
    device:<name>          login password for one device
    role:<role>            login password shared by a role
    device:<name>:enable   enable secret (likewise role:<role>:enable)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

import keyring
import keyring.backend

from .errors import CredentialError
from .inventory import ENV_RE, Device

SERVICE = "netleash"


@dataclass
class Credentials:
    username: str
    password: str | None = field(default=None, repr=False)
    enable: str | None = field(default=None, repr=False)
    use_agent: bool = False

    def __repr__(self) -> str:  # never show secrets, even in tracebacks
        return f"Credentials(username={self.username!r}, password=***, enable=***, use_agent={self.use_agent})"


def _backend_names(kr) -> list[str]:
    names = [f"{type(kr).__module__}.{type(kr).__name__}"]
    for b in getattr(kr, "backends", []) or []:
        names.append(f"{type(b).__module__}.{type(b).__name__}")
    return names


def check_backend() -> None:
    """Refuse backends that store secrets in plain text or cannot store at all."""
    kr = keyring.get_keyring()
    for n in _backend_names(kr):
        if n.startswith("keyrings.alt.file.PlaintextKeyring") or n.startswith("keyring.backends.fail."):
            raise CredentialError(
                f"keyring backend {n} is not acceptable (plain text or none). Install/unlock a system "
                "keyring (Secret Service, macOS Keychain, Windows Credential Locker), or use env:VAR "
                "or ssh-agent auth."
            )
        if n.startswith("keyrings.alt.file.") and "Encrypted" not in n:
            raise CredentialError(f"keyring backend {n} stores secrets in a plain file; refused")


def _lookup(kind: str, device: Device) -> str | None:
    check_backend()
    suffix = ":enable" if kind == "enable" else ""
    for entry in (f"device:{device.name}{suffix}", f"role:{device.role}{suffix}"):
        val = keyring.get_password(SERVICE, entry)
        if val:
            return val
    return None


def _resolve(spec: str, kind: str, device: Device) -> str:
    m = ENV_RE.match(spec)
    if m:
        val = os.environ.get(m.group(1))
        if not val:
            raise CredentialError(f"device {device.name}: {kind} env var {m.group(1)} is not set")
        return val
    if spec == "keyring":
        val = _lookup(kind, device)
        if not val:
            raise CredentialError(
                f"device {device.name}: no {kind} in the keyring; run `netleash creds set "
                f"device:{device.name}{' --enable' if kind == 'enable' else ''}`"
            )
        return val
    raise CredentialError(f"device {device.name}: unsupported {kind} source")


def for_device(device: Device) -> Credentials:
    c = Credentials(username=device.username)
    if device.auth == "agent":
        c.use_agent = True
    else:
        c.password = _resolve(device.auth, "password", device)
    if device.enable:
        c.enable = _resolve(device.enable, "enable", device)
    return c


def set_secret(target: str, secret: str, enable: bool = False) -> str:
    """target is `device:<name>` or `role:<role>`. Returns the entry name (no secret)."""
    from .inventory import NAME_RE

    kind, _, name = target.partition(":")
    if kind not in ("device", "role") or not NAME_RE.match(name):
        raise CredentialError("target must be device:<name> or role:<role>")
    if not secret:
        raise CredentialError("empty secret refused")
    check_backend()
    entry = f"{kind}:{name}{':enable' if enable else ''}"
    keyring.set_password(SERVICE, entry, secret)
    return entry
