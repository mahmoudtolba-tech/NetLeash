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
    p = path or known_hosts_path()
    hk = _load(p)
    hid = host_id(device)
    existing = hk.lookup(hid)
    if existing and key.get_name() in existing:
        if existing[key.get_name()] == key:
            return fingerprint(key)
        if not replace:
            raise HostKeyError(
                f"{device.name}: a DIFFERENT {key.get_name()} key is already pinned. If the device was "
                "really re-keyed, re-run with --replace after checking the fingerprint out of band.",
                code="hostkey_mismatch",
            )
    hk.add(hid, key.get_name(), key)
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
