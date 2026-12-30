"""Apply an APPROVED plan (called only from the human `netleash approve` process).

Per device, in order: alias check, full running-config backup (0600, never shown to a model),
send_config_set, post-checks, the real diff. Any error, an SSH drop, a failed post-check or the
per-device deadline triggers a rollback; devices already done are rolled back too. A rollback is
accepted only if the backup-vs-after-rollback diff is EMPTY; otherwise the device is marked
`needs-human`.

Automatic rollback: no platform is lab-proven yet. The inverse-line rollback (IOS, IOS-XE, FRR) is
tested against a simulated device and runs only with --experimental-rollback. Every other
platform needs the human to say --no-rollback.
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import cfgdiff
from .errors import NetLeashError, PolicyRefused
from .inventory import Device, Inventory
from .ops import RUNNING_CONFIG, Ops
from .paths import ensure_private_dir, private_file, state_dir
from .plans import NeedsHuman, Plan, PlanError, PlanStore
from .policy import FAMILY, Policy
from .textsafe import redact

# Platforms whose automatic rollback is proven in the lab. Empty until the FRR lab can run
# (FRR's daemons need SYS_ADMIN at start-up, which the lab container does not get).
ROLLBACK_PROVEN: set[str] = set()
EXPERIMENTAL_NOTE = ("EXPERIMENTAL: change and rollback are tested against a simulated device in CI; "
                     "not yet proven on a real network OS. Read-only mode is the default and the supported path.")
ROLLBACK_EXPERIMENTAL = {"cisco_ios", "cisco_xe", "frr"}
DEVICE_DEADLINE = 120
CONFIG_ERROR = r"(?im)^\s*%|unknown command|invalid input|ambiguous command|incomplete command|not allowed"
IF_BRIEF = {"frr": "show interface brief", "cisco_ios": "show ip interface brief",
            "cisco_xe": "show ip interface brief"}


def rollback_mode(dev: Device, experimental: bool, no_rollback: bool) -> str:
    if dev.platform in ROLLBACK_PROVEN:
        return "auto"
    if dev.platform in ROLLBACK_EXPERIMENTAL and experimental:
        return "experimental"
    if no_rollback:
        return "none"
    raise PlanError(f"{dev.name}: no automatic rollback for platform {dev.platform}"
                    + (" (an experimental inverse-line rollback exists: --experimental-rollback)"
                       if dev.platform in ROLLBACK_EXPERIMENTAL else "")
                    + "; to go ahead without rollback the human must add --no-rollback", code="no_rollback")


# ------------------------------------------------------------------ management guard
def _if_key(name: str) -> tuple[str, str]:
    m = re.match(r"^([A-Za-z-]+)\s*([0-9/.:]*)$", name.strip())
    if not m:
        return name.strip().lower(), ""
    return m.group(1).lower(), m.group(2)


def same_interface(a: str, b: str) -> bool:
    (pa, na), (pb, nb) = _if_key(a), _if_key(b)
    if na != nb:
        return False
    return pa == pb or (len(pa) >= 2 and pb.startswith(pa)) or (len(pb) >= 2 and pa.startswith(pb))


def detect_mgmt_interface(dev: Device, output: str) -> str | None:
    """Find the interface that holds the device's inventory IP, from an interface-brief table."""
    try:
        ip = ipaddress.ip_address(dev.host)
    except ValueError:
        return None
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        for tok in parts[1:]:
            try:
                if ipaddress.ip_interface(tok).ip == ip:
                    return parts[0]
            except ValueError:
                continue
    return None


def mgmt_guard(dev: Device, lines: tuple[str, ...], detected: str | None) -> None:
    """Refuse a plan that touches what carries the SSH session (interface, VRF, ACL) or any vty."""
    ifaces = [x for x in (dev.mgmt_interface, detected) if x]
    if not ifaces:
        raise PlanError(f"{dev.name}: cannot tell which interface carries the SSH session; declare "
                        "mgmt.interface for this device in the inventory", code="mgmt_unknown")
    for i, raw in enumerate(lines, 1):
        toks = raw.split()
        low = [t.lower() for t in toks]
        if low and low[0] in ("no", "default"):
            toks, low = toks[1:], low[1:]
        if not low:
            continue
        hit = None
        if low[0] == "interface" and len(toks) > 1:
            if low[1] == "range":
                hit = "interface range"
            elif any(same_interface(" ".join(toks[1:]), m) for m in ifaces):
                hit = "management interface"
        if dev.mgmt_vrf and any(t == dev.mgmt_vrf.lower() for t in low) and "vrf" in low:
            hit = "management VRF"
        if dev.mgmt_acls and any(t in [a.lower() for a in dev.mgmt_acls] for t in low):
            hit = "management ACL"
        if low[0] in ("line", "vty") or "vty" in low:
            hit = "vty"
        if hit:
            raise PolicyRefused(f"{dev.name} line {i}: touches the {hit}; refused in v3.0 because a "
                                "change there could cut the SSH session the rollback needs", "mgmt_guard")


# ------------------------------------------------------------------ backups
def backups_root() -> Path:
    return ensure_private_dir(state_dir() / "backups")


def save_backup(device: str, text: str) -> Path:
    d = ensure_private_dir(backups_root() / device)
    p = d / f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{time.time_ns() % 10**9:09d}.cfg"
    private_file(p)
    p.write_text(text)
    return p


def prune_backups(days: int = 30) -> int:
    cutoff = time.time() - days * 86400
    n = 0
    for p in backups_root().glob("*/*.cfg"):
        if p.stat().st_mtime < cutoff:
            p.unlink()
            n += 1
    return n


# ------------------------------------------------------------------ apply
@dataclass
class DeviceResult:
    device: str
    applied: bool = False
    error: str | None = None
    message: str = ""
    diff: list[str] = field(default_factory=list)
    rollback: str = "not needed"  # not needed | ok | failed | none | skipped
    rollback_diff: list[str] = field(default_factory=list)
    backup: str | None = None  # path; never returned to a model


class Applier:
    def __init__(self, inv: Inventory, policy: Policy, ops: Ops, store: PlanStore,
                 needs_human: NeedsHuman | None = None, deadline: int = DEVICE_DEADLINE):
        self.inv, self.policy, self.ops, self.store = inv, policy, ops, store
        self.needs_human = needs_human or NeedsHuman()
        self.deadline = deadline

    def preflight(self, plan: Plan, experimental: bool, no_rollback: bool) -> dict[str, str]:
        """Re-check everything against today's inventory and policy. Returns rollback mode per device."""
        from .plans import validate

        validate(self.inv, self.policy, list(plan.devices), list(plan.lines), plan.intent,
                 [{"command": pc.command, "expect": pc.expect} for pc in plan.post_checks])
        self.needs_human.check(plan.devices)
        modes = {}
        for name in plan.devices:
            dev = self.inv.get(name)
            if FAMILY[dev.platform] != "ios":
                raise PlanError(f"{dev.name}: change plans support IOS-style CLIs (IOS, FRR) in v3.0")
            if dev.mgmt_interface:
                mgmt_guard(dev, plan.lines, None)  # cheap early refusal before connecting
            modes[name] = rollback_mode(dev, experimental, no_rollback)
        return modes

    def current_sections(self, plan: Plan) -> dict[str, str]:
        """Redacted current running-config sections the plan touches (for the approve screen)."""
        out = {}
        ctx = cfgdiff.top_level_contexts(list(plan.lines))
        for name in plan.devices:
            r = self.ops.get_config(name)
            if not r.get("ok"):
                out[name] = f"[could not read: {r.get('error')}]"
                continue
            text = r["config"]["text"]
            keep = []
            for parent, children in cfgdiff.parse(text):
                if any(parent == c or parent.split()[:2] == c.split()[:2] for c in ctx):
                    keep.append(parent)
                    keep.extend("  " + c for c in children)
            out[name] = "\n".join(keep) if keep else "(nothing there yet)"
        return out

    def _running(self, conn, dev: Device) -> str:
        return conn.send_command(RUNNING_CONFIG[FAMILY[dev.platform]], read_timeout=self.ops.timeout)

    def _apply_one(self, plan: Plan, dev: Device, res: DeviceResult) -> tuple[bool, str | None]:
        """Returns (success, backup_text)."""
        start = time.monotonic()
        backup = None
        try:
            with self.ops._session(dev) as conn:
                self.ops._check_aliases(dev, conn)
                if dev.platform in IF_BRIEF:
                    detected = detect_mgmt_interface(dev, conn.send_command(IF_BRIEF[dev.platform]))
                else:
                    detected = None
                mgmt_guard(dev, plan.lines, detected)
                backup = self._running(conn, dev)
                res.backup = str(save_backup(dev.name, backup))
                left = self.deadline - (time.monotonic() - start)
                conn.send_config_set(list(plan.lines), error_pattern=CONFIG_ERROR,
                                     read_timeout=max(5, left), cmd_verify=False)
                res.applied = True
                for pc in plan.post_checks:
                    if time.monotonic() - start > self.deadline:
                        raise TimeoutError("device deadline passed")
                    out = conn.send_command(pc.command, read_timeout=max(5, self.deadline -
                                                                         (time.monotonic() - start)))
                    if not re.search(pc.expect, out):
                        raise PlanError(f"post-check failed: `{pc.command}` did not match /{pc.expect}/",
                                        code="post_check_failed")
                if time.monotonic() - start > self.deadline:
                    raise TimeoutError("device deadline passed")
                after = self._running(conn, dev)
                res.diff = [redact(x) for x in cfgdiff.diff(backup, after)]
            return True, backup
        except PolicyRefused as e:
            res.error, res.message = e.rule, str(e)
            return False, backup
        except NetLeashError as e:
            res.error, res.message = e.code, str(e)
            return False, backup
        except Exception as e:  # SSH drop, timeout, config error from netmiko
            name = type(e).__name__
            res.error = "config_error" if "ConfigInvalid" in name else (
                "timeout" if "Timeout" in name else "ssh_error")
            res.message = f"{dev.name}: {name}"
            return False, backup

    def _rollback_one(self, dev: Device, backup: str, mode: str, res: DeviceResult) -> None:
        if mode == "none":
            res.rollback = "none"
            return
        try:
            with self.ops._session(dev) as conn:  # a fresh session: the old one may be gone
                current = self._running(conn, dev)
                cmds = cfgdiff.rollback_commands(backup, current)
                if cmds:
                    conn.send_config_set(cmds, error_pattern=CONFIG_ERROR, read_timeout=self.ops.timeout,
                                         cmd_verify=False)
                verify = self._running(conn, dev)
            rest = cfgdiff.diff(backup, verify)
            res.rollback_diff = [redact(x) for x in rest]
            if rest:
                res.rollback = "failed"
                self.needs_human.mark(dev.name, "rollback left differences against the backup")
            else:
                res.rollback = "ok"
        except Exception as e:
            res.rollback = "failed"
            res.rollback_diff = []
            self.needs_human.mark(dev.name, f"rollback could not run ({type(e).__name__})")

    def apply(self, plan: Plan, modes: dict[str, str]) -> tuple[str, list[DeviceResult]]:
        """Sequential; stops at the first failure and rolls back that device and the ones done."""
        self.store.set_state(plan.id, "applying")
        done: list[tuple[Device, str, DeviceResult]] = []
        results: list[DeviceResult] = []
        failed = False
        for name in plan.devices:
            dev = self.inv.get(name)
            res = DeviceResult(name)
            results.append(res)
            ok, backup = self._apply_one(plan, dev, res)
            if ok:
                done.append((dev, backup, res))
                continue
            failed = True
            if backup is not None and res.error != "mgmt_guard":
                self._rollback_one(dev, backup, modes[name], res)
            else:
                res.rollback = "not needed"
            break
        if failed:
            for dev, backup, res in reversed(done):
                self._rollback_one(dev, backup, modes[dev.name], res)
            any_bad = any(r.rollback == "failed" for r in results)
            state = "failed" if any_bad or any(r.rollback == "none" and r.applied for r in results) \
                else "rolled_back"
        else:
            state = "applied"
        self.store.set_state(plan.id, state, results=[public_result(r) for r in results],
                             backups={r.device: r.backup for r in results if r.backup})
        return state, results


def public_result(r: DeviceResult) -> dict:
    """What may be shown to a model: no backup paths, diffs already redacted."""
    return {"device": r.device, "applied": r.applied, "error": r.error, "message": r.message,
            "diff": r.diff[:400], "rollback": r.rollback, "rollback_diff": r.rollback_diff[:400]}
