"""Change plans. A model (or a human) PROPOSES; only a human at a terminal approves, and
approval applies in that same human process (see apply.py). There is no MCP tool that
approves, applies or rolls back.

The plan file is written once and never changed (0600 in a 0700 dir). Its sha256 is stored
in the separate state file at creation; `approve` reads the plan file ONCE, checks the sha,
and shows and applies that same in-memory copy (H3).
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .errors import NetLeashError, PolicyRefused
from .inventory import NAME_RE, Inventory
from .paths import ensure_private_dir, private_file, state_dir
from .policy import Policy

MAX_LINES = 200
MAX_DEVICES = 20
MAX_INTENT = 1000
MAX_POST_CHECKS = 10
PLAN_TTL = 24 * 3600
PLAN_ID_RE = re.compile(r"^[a-z0-9]{12}$")
STATES = ("proposed", "applying", "applied", "rolled_back", "failed", "expired", "rejected")


class PlanError(NetLeashError):
    code = "plan"


@dataclass(frozen=True)
class PostCheck:
    command: str
    expect: str  # regex that must match the command's output


@dataclass(frozen=True)
class Plan:
    id: str
    created: float
    author: str  # "model" or "human"
    devices: tuple[str, ...]
    lines: tuple[str, ...]
    intent: str
    post_checks: tuple[PostCheck, ...] = field(default_factory=tuple)

    def canonical(self) -> bytes:
        d = asdict(self)
        return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical()).hexdigest()

    @classmethod
    def from_json(cls, data: dict) -> Plan:
        return cls(
            id=data["id"], created=float(data["created"]), author=data["author"],
            devices=tuple(data["devices"]), lines=tuple(data["lines"]), intent=data["intent"],
            post_checks=tuple(PostCheck(**pc) for pc in data.get("post_checks", [])),
        )


def validate(inv: Inventory, policy: Policy, devices, lines, intent, post_checks) -> list[dict]:
    """Raise PolicyRefused/PlanError if the plan is not acceptable; return per-line policy results."""
    if not isinstance(devices, list) or not devices or len(devices) > MAX_DEVICES:
        raise PlanError(f"devices must be a list of 1-{MAX_DEVICES} inventory names")
    if len(set(devices)) != len(devices):
        raise PlanError("duplicate devices")
    devs = [inv.get(d) for d in devices]
    if not isinstance(lines, list) or not lines or len(lines) > MAX_LINES:
        raise PlanError(f"lines must be a list of 1-{MAX_LINES} config lines")
    if not all(isinstance(x, str) for x in lines):
        raise PlanError("lines must be strings")
    if not isinstance(intent, str) or not intent.strip() or len(intent) > MAX_INTENT:
        raise PlanError(f"intent must be 1-{MAX_INTENT} characters")
    if lines[0][:1] in (" ", "\t"):
        raise PlanError("the first line cannot be indented (no parent context)")
    results = []
    for i, line in enumerate(lines, 1):
        for d in devs:
            try:
                dec = policy.check_config_line(line, d.platform, d.role)
            except PolicyRefused as e:
                raise PolicyRefused(f"line {i} on {d.name}: {e}", e.rule) from None
        results.append({"line": i, "rule": dec.rule})
    pcs = post_checks or []
    if not isinstance(pcs, list) or len(pcs) > MAX_POST_CHECKS:
        raise PlanError(f"at most {MAX_POST_CHECKS} post_checks")
    for pc in pcs:
        if not isinstance(pc, dict) or set(pc) != {"command", "expect"}:
            raise PlanError("each post_check is {command, expect}")
        if not isinstance(pc["expect"], str) or not 0 < len(pc["expect"]) <= 200:
            raise PlanError("post_check expect must be a regex of 1-200 characters")
        try:
            re.compile(pc["expect"])
        except re.error as e:
            raise PlanError(f"post_check expect is not a valid regex: {e}") from None
        for d in devs:
            policy.check_read(pc["command"], d.platform, d.role)
    return results


class PlanStore:
    def __init__(self, root: Path | None = None):
        self.root = ensure_private_dir(root or (state_dir() / "plans"))

    def _plan_path(self, pid: str) -> Path:
        if not isinstance(pid, str) or not PLAN_ID_RE.match(pid):
            raise PlanError("plan id must be 12 lowercase letters/digits")
        return self.root / f"{pid}.plan.json"

    def _state_path(self, pid: str) -> Path:
        self._plan_path(pid)
        return self.root / f"{pid}.state.json"

    def create(self, inv: Inventory, policy: Policy, devices, lines, intent, post_checks=None,
               author: str = "model") -> tuple[Plan, list[dict]]:
        results = validate(inv, policy, devices, lines, intent, post_checks)
        pid = "".join(secrets.choice("abcdefghijkmnpqrstuvwxyz23456789") for _ in range(12))
        plan = Plan(pid, time.time(), author, tuple(devices), tuple(lines), intent,
                    tuple(PostCheck(**pc) for pc in (post_checks or [])))
        p = self._plan_path(pid)
        private_file(p)
        p.write_bytes(plan.canonical())
        self._write_state(pid, {"state": "proposed", "sha256": plan.sha256(), "history": [
            {"time": time.time(), "state": "proposed"}]})
        return plan, results

    def load_bytes(self, pid: str) -> bytes:
        try:
            return self._plan_path(pid).read_bytes()
        except FileNotFoundError:
            raise PlanError(f"no plan {pid}") from None

    def load_verified(self, pid: str) -> Plan:
        """Read the plan file ONCE and check it against the sha recorded at creation."""
        raw = self.load_bytes(pid)
        st = self.state(pid)
        if hashlib.sha256(raw).hexdigest() != st["sha256"]:
            raise PlanError(f"plan {pid} was modified after it was proposed; refused", code="plan_tampered")
        plan = Plan.from_json(json.loads(raw))
        if plan.id != pid or plan.sha256() != st["sha256"]:
            raise PlanError(f"plan {pid} does not match its record; refused", code="plan_tampered")
        return plan

    def state(self, pid: str) -> dict:
        try:
            st = json.loads(self._state_path(pid).read_text())
        except FileNotFoundError:
            raise PlanError(f"no plan {pid}") from None
        return st

    def _write_state(self, pid: str, st: dict) -> None:
        p = self._state_path(pid)
        private_file(p)
        tmp = p.with_suffix(".tmp")
        private_file(tmp)
        tmp.write_text(json.dumps(st, indent=1, sort_keys=True))
        tmp.replace(p)

    def set_state(self, pid: str, state: str, **extra) -> dict:
        assert state in STATES
        st = self.state(pid)
        st["state"] = state
        st.update(extra)
        st.setdefault("history", []).append({"time": time.time(), "state": state})
        self._write_state(pid, st)
        return st

    def transition(self, pid: str, expected: str, new: str) -> dict:
        """Locked compare-and-set: move from `expected` to `new` or raise (no two approvals race)."""
        import fcntl

        lock = self.root / f"{pid}.lock"
        private_file(lock)
        with open(lock, "r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            st = self.current_state(pid)
            if st["state"] != expected:
                raise PlanError(f"plan {pid} is {st['state']}, not {expected}", code="plan_state")
            return self.set_state(pid, new)

    def current_state(self, pid: str) -> dict:
        st = self.state(pid)
        if st["state"] == "proposed":
            created = json.loads(self.load_bytes(pid)).get("created", 0)
            if time.time() - float(created) > PLAN_TTL:
                st = self.set_state(pid, "expired")
        return st

    def list(self) -> list[str]:
        return sorted(p.name.split(".")[0] for p in self.root.glob("*.plan.json")
                      if PLAN_ID_RE.match(p.name.split(".")[0]))


class NeedsHuman:
    """Devices whose rollback failed: no new plans until a human runs `netleash clear`."""

    def __init__(self, path: Path | None = None):
        self.path = path or (state_dir() / "needs_human.json")

    def all(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except (FileNotFoundError, ValueError):
            return {}

    def mark(self, device: str, reason: str) -> None:
        d = self.all()
        d[device] = {"since": time.time(), "reason": reason[:500]}
        private_file(self.path)
        self.path.write_text(json.dumps(d, indent=1, sort_keys=True))

    def clear(self, device: str) -> bool:
        d = self.all()
        found = d.pop(device, None) is not None
        private_file(self.path)
        self.path.write_text(json.dumps(d, indent=1, sort_keys=True))
        return found

    def check(self, devices) -> None:
        bad = [d for d in devices if d in self.all()]
        if bad:
            raise PlanError(f"device(s) {', '.join(bad)} need a human after a failed rollback; "
                            "fix them and run `netleash clear <device>`", code="needs_human")


def valid_name(name: str) -> bool:
    return isinstance(name, str) and bool(NAME_RE.match(name))
