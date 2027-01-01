"""Host keys: NetLeash keeps its own known_hosts and rejects anything not pinned in it."""

from __future__ import annotations

import base64
import hashlib
import socket
from pathlib import Path

import paramiko

from .errors import HostKeyError
from .inventory import Device
from .paths import known_hosts_path


def host_id(device: Device) -> str:
    return device.host if device.port == 22 else f"[{device.host}]:{device.port}"


def fingerprint(key: paramiko.PKey) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _load(path: Path) -> paramiko.HostKeys:
    hk = paramiko.HostKeys()
    if path.exists():
        hk.load(str(path))
    return hk


def pinned(device: Device, path: Path | None = None) -> dict | None:
    hk = _load(path or known_hosts_path())
    entry = hk.lookup(host_id(device))
    if not entry:
        return None
    return {k: fingerprint(v) for k, v in entry.items()}


def fetch_remote_key(device: Device, timeout: float = 10.0) -> paramiko.PKey:
    """Key exchange only (no authentication, nothing sent but the SSH handshake)."""
    sock = socket.create_connection((device.host, device.port), timeout=timeout)
    t = paramiko.Transport(sock)
    try:
        t.banner_timeout = timeout
        t.start_client(timeout=timeout)
        return t.get_remote_server_key()
    finally:
        t.close()


def pin(device: Device, key: paramiko.PKey, path: Path | None = None, replace: bool = False) -> str:
    """Pin `key` for the device. If ANY key is already pinned for this host and `key` is not exactly
    one of them, this is a change: refused unless the human re-pins with replace=True, which drops
    every old key for the host and keeps only this one."""
    from .paths import private_file

    p = path or known_hosts_path()
    hk = _load(p)
    hid = host_id(device)
    existing = hk.lookup(hid)
    if existing:
        if existing.get(key.get_name()) == key:
            return fingerprint(key)
        if not replace:
            old = ", ".join(f"{t} {fingerprint(k)}" for t, k in existing.items())
            raise HostKeyError(
                f"{device.name}: a different host key is already pinned ({old}); offered "
                f"{key.get_name()} {fingerprint(key)}. A new key or key type is treated as a change. If the "
                "device was really re-keyed, check the fingerprint out of band and re-run with --replace.",
                code="hostkey_mismatch",
            )
        del hk[hid]
    hk.add(hid, key.get_name(), key)
    private_file(p)  # exists as 0600 before anything is written
    hk.save(str(p))
    p.chmod(0o600)
    return fingerprint(key)


def import_from_ssh_known_hosts(device: Device, ssh_known_hosts: Path | None = None) -> paramiko.PKey:
    src = ssh_known_hosts or Path.home() / ".ssh" / "known_hosts"
    hk = _load(src)
    entry = hk.lookup(host_id(device))
    if not entry:
        raise HostKeyError(f"{device.name}: no entry for {host_id(device)} in {src}", code="hostkey_unknown")
    # Prefer modern key types.
    for kt in ("ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "ssh-rsa"):
        if kt in entry:
            return entry[kt]
    return next(iter(entry.values()))
