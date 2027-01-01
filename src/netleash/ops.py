"""Read-only operations. These are the functions the MCP server (S2) and `netleash ask` (S3)
call; the CLI calls them too. Every target is an inventory NAME; every command passes the
policy before any connection is made; every device string is redacted and wrapped.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .errors import DeviceError, HostKeyError, NetLeashError, PolicyRefused
from .inventory import Device, Inventory
from .paths import private_file, state_dir
from .policy import FAMILY, Policy
from .textsafe import redact, untrusted

# Library debug logs can carry credentials; keep them quiet in every mode.
for _name in ("paramiko", "netmiko"):
    logging.getLogger(_name).setLevel(logging.WARNING)

MAX_MANY = 20
PARALLEL = 4
SECTION_RE = re.compile(r"^[A-Za-z0-9 /._:-]{1,64}$")

RUNNING_CONFIG = {"ios": "show running-config", "junos": "show configuration",
                  "huawei": "display current-configuration"}
VERSION = {"ios": "show version", "junos": "show version", "huawei": "display version"}
# Internal (trusted) commands that list exec aliases or equivalent hooks. The check FAILS CLOSED:
# an error reply, an empty reply, or a reply without the expected marker means "cannot check",
# which is refused until a human runs `netleash alias-ok` (low-privilege accounts often get
# "% Invalid input" or nothing for running-config).
#   kind "ios_aliases": `show aliases exec` must print its header; built-in default aliases are ignored.
#   kind "marker": a running-config filter that also matches a line every config has (hostname).
ALIAS_CHECK = {
    "cisco_ios": ("ios_aliases", "show aliases exec"),
    "cisco_xe": ("ios_aliases", "show aliases exec"),
    "cisco_xr": ("marker", "show running-config | include ^alias|^hostname"),
    "arista_eos": ("marker", "show running-config | include ^alias|^hostname"),
    "cisco_nxos": ("marker", "show running-config | include ^cli alias|^hostname"),
    "juniper_junos": ("marker", 'show configuration system | display set | match "scripts op|host-name"'),
    "huawei": ("marker", "display current-configuration | include command-alias|sysname"),
    "frr": None,  # vtysh has no exec aliases
}
ALIAS_LINE = re.compile(r"^\s*(alias\s|cli alias\s|set system scripts op|command-alias)", re.IGNORECASE)
MARKER_LINE = re.compile(r"^\s*(hostname\s|set system host-name\s|sysname\s)", re.IGNORECASE)
ERROR_LINE = re.compile(r"^\s*%|invalid input|incomplete command|ambiguous command|unknown command|"
                        r"not authori[sz]ed|permission denied|access denied|^\s*error:|syntax error",
                        re.IGNORECASE)
IOS_DEFAULT_ALIASES = {("h", "help"), ("lo", "logout"), ("p", "ping"), ("r", "resume"), ("s", "show"),
                       ("u", "undebug"), ("un", "undebug"), ("w", "where")}
UNCHECKABLE = "UNCHECKABLE"
# `show aliases exec` prints exactly this header; alias lines are indented "name  expansion".
IOS_ALIAS_HEADER = re.compile(r"^Exec mode aliases:\s*$")
# An "uncheckable" acceptance is a human vouching for a device NetLeash cannot see into; it lapses.
UNCHECKABLE_ACCEPT_DAYS = 7


def alias_status(platform: str, output: str) -> tuple[str, list[str]]:
    """Return ("none" | "aliases" | "uncheckable", lines). Lines are what the human accepts."""
    spec = ALIAS_CHECK.get(platform)
    if spec is None:
        return "none", []
    kind, _ = spec
    lines = [ln for ln in output.splitlines() if ln.strip()]
    if not lines or any(ERROR_LINE.search(ln) for ln in lines):
        return "uncheckable", [UNCHECKABLE]
    if kind == "ios_aliases":
        if not any(IOS_ALIAS_HEADER.match(ln) for ln in lines):
            return "uncheckable", [UNCHECKABLE]
        found = []
        for ln in lines:
            if IOS_ALIAS_HEADER.match(ln):  # only the exact header shape is skipped
                continue
            parts = ln.split(None, 1)
            if len(parts) == 2 and (parts[0].lower(), parts[1].strip().lower()) in IOS_DEFAULT_ALIASES:
                continue
            found.append(" ".join(ln.split()))
        return ("aliases" if found else "none"), sorted(set(found))
    if not any(MARKER_LINE.match(ln) for ln in lines):
        return "uncheckable", [UNCHECKABLE]
    found = sorted({ln.strip() for ln in lines if ALIAS_LINE.match(ln)})
    return ("aliases" if found else "none"), found


def _connect(device: Device, creds, known_hosts: Path, timeout: int = 20):
    from netmiko import ConnectHandler  # imported late: slow import, not needed for policy checks

    kwargs = dict(
        device_type=device.netmiko_type,
        host=device.host,
        port=device.port,
        username=creds.username,
        # Host keys: reject anything not pinned in NetLeash's own known_hosts.
        ssh_strict=True,
        system_host_keys=False,
        alt_host_keys=True,
        alt_key_file=str(known_hosts),
        conn_timeout=timeout,
        auth_timeout=timeout,
        banner_timeout=timeout,
        fast_cli=False,
        # Never write a session log: it would record passwords.
        session_log=None,
    )
    if creds.use_agent:
        kwargs.update(use_keys=True, allow_agent=True)
    else:
        kwargs.update(password=creds.password, use_keys=False, allow_agent=False)
    if creds.enable:
        kwargs["secret"] = creds.enable
    try:
        conn = ConnectHandler(**kwargs)
    except Exception as e:  # map to stable codes; never echo exception text that could hold creds
        raise _map_error(e, device) from None
    if creds.enable:
        conn.enable()
    return conn


def _map_error(e: Exception, device: Device) -> NetLeashError:
    import paramiko

    name = type(e).__name__
    text = str(e)
    chain, cur = [], e
    while cur is not None and len(chain) < 10:
        chain.append(cur)
        cur = cur.__cause__ or cur.__context__
    if any(isinstance(x, paramiko.BadHostKeyException) for x in chain) or "does not match" in text:
        return HostKeyError(f"{device.name}: host key does NOT match the pinned key; refused",
                            code="hostkey_mismatch")
    if "not found in known_hosts" in text or "known_hosts" in text:
        return HostKeyError(f"{device.name}: host key is not pinned; a human runs "
                            f"`netleash hostkey pin {device.name}` first", code="hostkey_unknown")
    if "Authentication" in name or "Authentication" in text:
        return DeviceError(f"{device.name}: authentication failed", code="auth_failed")
    if "Timeout" in name or "timed out" in text.lower():
        return DeviceError(f"{device.name}: timed out", code="timeout")
    if isinstance(e, (ConnectionRefusedError, socket.gaierror, OSError)):
        return DeviceError(f"{device.name}: unreachable", code="unreachable")
    return DeviceError(f"{device.name}: SSH error ({name})", code="ssh_error")


class AliasStore:
    """Human acknowledgements that a device's alias list is known and fine (`netleash alias-ok`)."""

    def __init__(self, path: Path | None = None):
        self.path = path or (state_dir() / "alias_ok.json")

    def _read(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except (FileNotFoundError, ValueError):
            return {}

    def ok(self, device: str, digest: str, now: float | None = None) -> bool:
        entry = self._read().get(device)
        if not isinstance(entry, dict) or entry.get("digest") != digest:
            return False
        if digest == alias_digest([UNCHECKABLE]):
            at = entry.get("at")
            now = time.time() if now is None else now
            if not isinstance(at, (int, float)) or now - at > UNCHECKABLE_ACCEPT_DAYS * 86400:
                return False
        return True

    def accept(self, device: str, digest: str) -> None:
        data = self._read()
        data[device] = {"digest": digest, "at": time.time()}
        private_file(self.path)
        self.path.write_text(json.dumps(data, indent=1, sort_keys=True))


def alias_digest(lines: list[str]) -> str:
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def _filter_section(config: str, section: str, family: str) -> str:
    """Local filtering only: the model's section text is never sent to the device."""
    lines = config.splitlines()
    out: list[str] = []
    want = section.lower()
    if family == "junos":
        depth, taking = 0, False
        for ln in lines:
            s = ln.strip()
            if not taking and depth == 0 and s.lower().startswith(want):
                taking = True
            if taking:
                out.append(ln)
            depth += ln.count("{") - ln.count("}")
            if taking and depth <= 0 and ("}" in ln or not s.endswith("{")):
                taking = False
        return "\n".join(out)
    taking = False
    for ln in lines:
        top = ln[:1] not in (" ", "\t")
        if top:
            taking = ln.lower().startswith(want)
        if taking:
            out.append(ln)
    return "\n".join(out)


class Ops:
    def __init__(self, inventory: Inventory, policy: Policy, creds_for=None,
                 known_hosts: Path | None = None, alias_store: AliasStore | None = None,
                 timeout: int = 20):
        from . import creds as _creds
        from .paths import known_hosts_path

        self.inv = inventory
        self.policy = policy
        self.creds_for = creds_for or _creds.for_device
        self.known_hosts = known_hosts or known_hosts_path()
        self.aliases = alias_store or AliasStore()
        self.timeout = timeout

    # ------------------------------------------------------------ helpers
    def _refusal(self, device: str, e: NetLeashError) -> dict:
        out = {"device": str(device)[:64], "ok": False, "error": e.code, "message": str(e)}
        if isinstance(e, PolicyRefused):
            out["rule"] = e.rule
        return out

    def _unexpected(self, device, e: Exception) -> dict:
        return {"device": str(device)[:64], "ok": False, "error": "ssh_error",
                "message": f"{str(device)[:64]}: unexpected {type(e).__name__} while talking to the device"}

    def _session(self, dev: Device):
        return _connect(dev, self.creds_for(dev), self.known_hosts, self.timeout)

    def _alias_state(self, dev: Device, conn) -> tuple[str, list[str]]:
        spec = ALIAS_CHECK.get(dev.platform)
        if not spec:
            return "none", []
        try:
            out = conn.send_command(spec[1], read_timeout=self.timeout)
        except Exception:
            return "uncheckable", [UNCHECKABLE]
        return alias_status(dev.platform, out)

    def _check_aliases(self, dev: Device, conn) -> None:
        state, lines = self._alias_state(dev, conn)
        if state == "none" or self.aliases.ok(dev.name, alias_digest(lines)):
            return
        if state == "uncheckable":
            raise PolicyRefused(
                f"NetLeash cannot read {dev.name}'s alias list (error or no reply, e.g. a low-privilege "
                f"account), so an allowed command could be an alias; a human checks the device and runs "
                f"`netleash alias-ok {dev.name}`", "aliases")
        raise PolicyRefused(
            f"{dev.name} has {len(lines)} exec alias(es) defined, which could turn an allowed command "
            f"into something else; a human reviews them with `netleash alias-ok {dev.name}`", "aliases")

    # ------------------------------------------------------------ tools
    def list_devices(self, role: str | None = None) -> dict:
        from .hostkeys import pinned

        out = []
        for n in self.inv.names(role):
            d = self.inv.devices[n]
            row = {"device": n, "platform": d.platform, "role": d.role,
                   "hostkey_pinned": pinned(d, self.known_hosts) is not None}
            if self.policy.expose_hosts:
                row["host"] = d.host
                row["port"] = d.port
            out.append(row)
        return {"ok": True, "devices": out}

    def device_facts(self, device: str) -> dict:
        try:
            dev = self.inv.get(device)
            reachable = True
            try:
                socket.create_connection((dev.host, dev.port), timeout=5).close()
            except OSError:
                reachable = False
            res = {"device": dev.name, "ok": True, "platform": dev.platform, "role": dev.role,
                   "reachable": reachable}
            if not reachable:
                return res
            with self._session(dev) as conn:
                fam = FAMILY[dev.platform]
                ver = redact(conn.send_command(VERSION[fam], read_timeout=self.timeout))
                res["version"] = untrusted(f"{dev.name}:{VERSION[fam]}", "\n".join(ver.splitlines()[:40]), 4096)
                state, lines = self._alias_state(dev, conn)
                res["aliases"] = state
                res["exec_aliases"] = len(lines) if state == "aliases" else 0
                res["aliases_acknowledged"] = state == "none" or self.aliases.ok(dev.name, alias_digest(lines))
            return res
        except NetLeashError as e:
            return self._refusal(device, e)
        except Exception as e:  # never hand raw library/device text to a caller
            return self._unexpected(device, e)

    def run_show(self, device: str, command: str) -> dict:
        try:
            dev = self.inv.get(device)
            decision = self.policy.check_read(command, dev.platform, dev.role)
            with self._session(dev) as conn:
                self._check_aliases(dev, conn)
                raw = conn.send_command(decision.normalised, read_timeout=self.timeout)
            return {"device": dev.name, "ok": True, "command": decision.normalised, "rule": decision.rule,
                    "output": untrusted(f"{dev.name}:{decision.normalised}", redact(raw))}
        except NetLeashError as e:
            return self._refusal(device, e)
        except Exception as e:  # never hand raw library/device text to a caller
            return self._unexpected(device, e)

    def run_show_many(self, devices: list[str], command: str) -> dict:
        if not isinstance(devices, list) or not devices:
            return {"ok": False, "error": "input", "message": "devices must be a non-empty list"}
        if len(devices) > MAX_MANY:
            return {"ok": False, "error": "input", "message": f"at most {MAX_MANY} devices per call"}
        with ThreadPoolExecutor(max_workers=PARALLEL) as ex:
            results = list(ex.map(lambda d: self.run_show(d, command), devices))
        return {"ok": all(r.get("ok") for r in results), "results": results}

    def get_config(self, device: str, section: str | None = None) -> dict:
        try:
            dev = self.inv.get(device)
            if section is not None and not SECTION_RE.match(section):
                raise PolicyRefused("section must match [A-Za-z0-9 /._:-]{1,64}", "input")
            fam = FAMILY[dev.platform]
            with self._session(dev) as conn:
                self._check_aliases(dev, conn)
                cfg = redact(conn.send_command(RUNNING_CONFIG[fam], read_timeout=self.timeout))
            if section:
                cfg = _filter_section(cfg, section, fam)
            return {"device": dev.name, "ok": True, "section": section,
                    "config": untrusted(f"{dev.name}:running-config", cfg)}
        except NetLeashError as e:
            return self._refusal(device, e)
        except Exception as e:  # never hand raw library/device text to a caller
            return self._unexpected(device, e)
