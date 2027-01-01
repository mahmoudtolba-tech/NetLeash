"""Inventory: devices by name. No credentials are allowed in the file.

Example (netleash.yaml):

    devices:
      core-1:
        host: 192.0.2.10
        port: 22
        platform: cisco_ios
        role: core
        username: netops
        auth: keyring          # keyring | env:VARNAME | agent
        enable: keyring        # optional: keyring | env:VARNAME
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from .errors import ConfigError, UnknownDevice

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ENV_RE = re.compile(r"^env:([A-Z_][A-Z0-9_]{0,63})$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
# Any key that looks like it holds a secret is refused anywhere in the file.
SECRET_KEY_RE = re.compile(r"(pass|secret|token|key|credential)", re.IGNORECASE)
ALLOWED_SECRET_LOOKALIKES = {"auth"}

# Platforms NetLeash knows how to read safely. Value: the netmiko device_type.
PLATFORMS = {
    "cisco_ios": "cisco_ios",
    "cisco_xe": "cisco_xe",
    "cisco_nxos": "cisco_nxos",
    "cisco_xr": "cisco_xr",
    "arista_eos": "arista_eos",
    "juniper_junos": "juniper_junos",
    "huawei": "huawei",
    # FRR through vtysh as the login shell speaks an IOS-like CLI.
    "frr": "cisco_ios",
}

MAX_CIDR_HOSTS = 256
DEVICE_KEYS = {"host", "port", "platform", "role", "username", "auth", "enable", "description", "mgmt"}
MGMT_KEYS = {"interface", "vrf", "acls", "out_of_band"}
IFNAME_RE = re.compile(r"^[A-Za-z0-9/._:-]{1,64}$")


@dataclass(frozen=True)
class Device:
    name: str
    host: str
    port: int
    platform: str
    role: str
    username: str
    auth: str
    enable: str | None = None
    description: str = ""
    # What carries NetLeash's own SSH session; change plans may never touch these.
    mgmt_interface: str | None = None
    mgmt_vrf: str | None = None
    mgmt_acls: tuple[str, ...] = ()
    # True only if NetLeash reaches the device over a separate management network that no plan's
    # routes can affect; it turns off the route checks of the management guard.
    mgmt_out_of_band: bool = False

    @property
    def netmiko_type(self) -> str:
        return PLATFORMS[self.platform]


def _check_no_secret_keys(node, where: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            ks = str(k)
            if ks not in ALLOWED_SECRET_LOOKALIKES and SECRET_KEY_RE.search(ks):
                raise ConfigError(
                    f"inventory key '{where}{ks}' looks like a credential; NetLeash refuses credentials in "
                    "files. Use `netleash creds set`, an env:VAR reference, or ssh-agent."
                )
            _check_no_secret_keys(v, f"{where}{ks}.")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _check_no_secret_keys(v, f"{where}{i}.")


def _auth_ok(value: str, field: str, name: str, allow_agent: bool) -> str:
    if value == "keyring" or ENV_RE.match(value) or (allow_agent and value == "agent"):
        return value
    allowed = "keyring, env:VARNAME" + (", agent" if allow_agent else "")
    raise ConfigError(f"device {name}: {field} must be one of {allowed}")


def _parse_device(name: str, d: dict) -> Device:
    if not NAME_RE.match(name):
        raise ConfigError(f"device name {name!r} must match [A-Za-z0-9_-]{{1,64}}")
    if not isinstance(d, dict):
        raise ConfigError(f"device {name}: must be a mapping")
    extra = set(d) - DEVICE_KEYS
    if extra:
        raise ConfigError(f"device {name}: unknown keys {sorted(extra)}")
    host = str(d.get("host", ""))
    if not HOST_RE.match(host) or host.startswith("-"):
        raise ConfigError(f"device {name}: host must be an IP address or DNS name")
    port = d.get("port", 22)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ConfigError(f"device {name}: port must be 1-65535")
    platform = str(d.get("platform", ""))
    if platform not in PLATFORMS:
        raise ConfigError(f"device {name}: platform must be one of {sorted(PLATFORMS)}")
    role = str(d.get("role", "default"))
    if not NAME_RE.match(role):
        raise ConfigError(f"device {name}: role must match [A-Za-z0-9_-]{{1,64}}")
    username = str(d.get("username", ""))
    if not USER_RE.match(username):
        raise ConfigError(f"device {name}: username is required ([A-Za-z0-9._@-]{{1,64}})")
    auth = _auth_ok(str(d.get("auth", "keyring")), "auth", name, allow_agent=True)
    enable = d.get("enable")
    if enable is not None:
        enable = _auth_ok(str(enable), "enable", name, allow_agent=False)
    description = str(d.get("description", ""))[:200]
    mgmt = d.get("mgmt") or {}
    if not isinstance(mgmt, dict) or set(mgmt) - MGMT_KEYS:
        raise ConfigError(f"device {name}: mgmt may only have {sorted(MGMT_KEYS)}")
    mi, mv = mgmt.get("interface"), mgmt.get("vrf")
    acls = mgmt.get("acls") or []
    for v in [x for x in (mi, mv) if x is not None] + list(acls):
        if not isinstance(v, str) or not IFNAME_RE.match(v):
            raise ConfigError(f"device {name}: mgmt names must match [A-Za-z0-9/._:-]{{1,64}}")
    oob = mgmt.get("out_of_band", False)
    if not isinstance(oob, bool):
        raise ConfigError(f"device {name}: mgmt.out_of_band must be true or false")
    return Device(name, host, port, platform, role, username, auth, enable, description,
                  mi, mv, tuple(acls), oob)


class Inventory:
    def __init__(self, devices: dict[str, Device]):
        self.devices = devices

    @classmethod
    def load(cls, path: str | Path) -> Inventory:
        p = Path(path)
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ConfigError(f"inventory file not found: {p}") from None
        except yaml.YAMLError as e:
            raise ConfigError(f"inventory {p} is not valid YAML: {e}") from None
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data) -> Inventory:
        if not isinstance(data, dict) or not isinstance(data.get("devices"), dict):
            raise ConfigError("inventory must have a top-level 'devices:' mapping")
        _check_no_secret_keys(data)
        extra = set(data) - {"devices"}
        if extra:
            raise ConfigError(f"inventory: unknown top-level keys {sorted(extra)}")
        devices = {str(n): _parse_device(str(n), d) for n, d in data["devices"].items()}
        return cls(devices)

    def get(self, name) -> Device:
        """Look a device up by inventory name only. Raw IPs/hosts are never accepted here."""
        if not isinstance(name, str) or not NAME_RE.match(name) or name not in self.devices:
            raise UnknownDevice(f"unknown device {str(name)[:64]!r}: only inventory names are accepted")
        return self.devices[name]

    def names(self, role: str | None = None) -> list[str]:
        return sorted(n for n, d in self.devices.items() if role is None or d.role == role)


def expand_cidr(text: str, cap: int = MAX_CIDR_HOSTS) -> list[str]:
    """Human CLI helper: expand an address or CIDR, refusing more than `cap` hosts."""
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise ConfigError(f"{text!r} is not an IP address or CIDR") from None
    size = net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0)
    if size > cap:
        raise ConfigError(f"{text} has {size} hosts; the cap is {cap}")
    if net.num_addresses == 1:
        return [str(net.network_address)]
    return [str(h) for h in net.hosts()]
