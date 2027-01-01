"""`netleash mcp`: the MCP server (stdio only; nothing listens on a port).

Tools a model gets: list_devices, device_facts, run_show, run_show_many, get_config,
propose_change, plan_status, list_plans, audit_tail.
ABSENT BY DESIGN: approve, apply, rollback, credentials, raw IP/CIDR targets, editing the
inventory or policy. A test asserts the exact tool list.

Every call is written to the hash-chained audit log (arguments redacted; results as size+sha256).
"""

from __future__ import annotations

import logging

from .audit import AuditLog
from .errors import NetLeashError, PolicyRefused
from .inventory import Inventory
from .ops import Ops
from .plans import PlanStore
from .policy import Policy
from .textsafe import UNTRUSTED_NOTE, untrusted

TOOL_NAMES = ("list_devices", "device_facts", "run_show", "run_show_many", "get_config",
              "propose_change", "plan_status", "list_plans", "audit_tail")

INSTRUCTIONS = (
    "NetLeash gives read-only, policy-checked access to network devices by inventory name. "
    f"Every {UNTRUSTED_NOTE}. Changes can only be PROPOSED (propose_change); a human approves "
    "and applies them in a terminal with `netleash approve <plan-id>`. You cannot approve, apply or "
    "roll back. Change and rollback are EXPERIMENTAL (tested against a simulated device; not yet proven on "
    "a real network OS). Refusals name the rule that refused; do not try to work around them."
)


class Tools:
    """Plain functions behind the MCP tools (also used by `netleash ask`)."""

    def __init__(self, inv: Inventory, policy: Policy, ops: Ops | None = None, store: PlanStore | None = None,
                 audit: AuditLog | None = None, actor: str = "model"):
        self.inv, self.policy = inv, policy
        self.ops = ops or Ops(inv, policy)
        self.store = store or PlanStore()
        self.audit = audit or AuditLog()
        self.actor = actor

    def _call(self, tool: str, args: dict, fn) -> dict:
        """Run a tool; any unexpected exception becomes a fixed message (no exception text, which
        could carry device output, ever reaches the model). The call is audited either way."""
        result = {"ok": False, "error": "internal", "message": f"{tool}: unexpected error; see the audit log"}
        try:
            result = fn()
        except Exception as e:
            result = {"ok": False, "error": "internal",
                      "message": f"{tool}: unexpected {type(e).__name__}; nothing more is shown"}
        finally:
            self.audit.append(self.actor, f"tool:{tool}", args, result)
        return result

    def list_devices(self, role: str | None = None) -> dict:
        return self._call("list_devices", {"role": role}, lambda: self.ops.list_devices(role))

    def device_facts(self, device: str) -> dict:
        return self._call("device_facts", {"device": device}, lambda: self.ops.device_facts(device))

    def run_show(self, device: str, command: str) -> dict:
        return self._call("run_show", {"device": device, "command": command},
                          lambda: self.ops.run_show(device, command))

    def run_show_many(self, devices: list[str], command: str) -> dict:
        return self._call("run_show_many", {"devices": devices, "command": command},
                          lambda: self.ops.run_show_many(devices, command))

    def get_config(self, device: str, section: str | None = None) -> dict:
        return self._call("get_config", {"device": device, "section": section},
                          lambda: self.ops.get_config(device, section))

    def propose_change(self, devices: list[str], lines: list[str], intent: str,
                       post_checks: list[dict] | None = None) -> dict:
        args = {"devices": devices, "lines": lines, "intent": intent, "post_checks": post_checks}

        def go():
            try:
                plan, results = self.store.create(self.inv, self.policy, devices, lines, intent, post_checks,
                                                  author=self.actor)
            except PolicyRefused as e:
                return {"ok": False, "error": "refused", "rule": e.rule, "message": str(e)}
            except NetLeashError as e:
                return {"ok": False, "error": e.code, "message": str(e)}
            return {"ok": True, "plan_id": plan.id, "state": "proposed", "devices": list(plan.devices),
                    "lines": list(plan.lines), "policy": results,
                    "next": f"awaiting human approval: a human runs `netleash approve {plan.id}` in a terminal"}

        return self._call("propose_change", args, go)

    def plan_status(self, plan_id: str) -> dict:
        def go():
            try:
                st = self.store.current_state(plan_id)
            except NetLeashError as e:
                return {"ok": False, "error": e.code, "message": str(e)}
            return {"ok": True, "plan_id": plan_id, "state": st["state"],
                    "results": [_public(r) for r in st.get("results", [])]}

        return self._call("plan_status", {"plan_id": plan_id}, go)

    def list_plans(self) -> dict:
        def go():
            plans = []
            for pid in self.store.list()[-100:]:
                try:
                    plans.append({"plan_id": pid, "state": self.store.current_state(pid)["state"]})
                except NetLeashError:
                    continue
            return {"ok": True, "plans": plans}

        return self._call("list_plans", {}, go)

    def audit_tail(self, n: int = 20) -> dict:
        try:
            n = max(1, min(int(n), 100))
        except (TypeError, ValueError):
            n = 20

        def go():
            return {"ok": True, "entries": [untrusted("audit", _audit_line(e), 2000) for e in self.audit.tail(n)]}

        return self._call("audit_tail", {"n": n}, go)

def _public(r: dict) -> dict:
    allowed = ("device", "applied", "error", "message", "diff", "rollback", "rollback_diff")
    out = {k: r.get(k) for k in allowed}
    for k in ("diff", "rollback_diff"):
        out[k] = untrusted(f"{r.get('device')}:{k}", "\n".join(out.get(k) or []), 32 * 1024)
    return out


def _audit_line(e: dict) -> str:
    import json

    return json.dumps({k: e.get(k) for k in ("seq", "time", "actor", "event", "args", "result_size")},
                      sort_keys=True)


def build_server(tools: Tools):
    from mcp.server.fastmcp import FastMCP

    for name in ("mcp", "mcp.server", "paramiko", "netmiko"):
        logging.getLogger(name).setLevel(logging.WARNING)
    from . import __version__

    app = FastMCP("netleash", instructions=INSTRUCTIONS)
    app._mcp_server.version = __version__  # serverInfo.version = NetLeash's, not the SDK's
    note = f" Note: {UNTRUSTED_NOTE}."

    @app.tool(description="List inventory devices (names, platform, role, host-key pinned)." + note)
    def list_devices(role: str | None = None) -> dict:
        return tools.list_devices(role)

    @app.tool(description="Reachability (TCP), platform, redacted version and alias status of one device." + note)
    def device_facts(device: str) -> dict:
        return tools.device_facts(device)

    @app.tool(description="Run one read-only command allowed by policy on one inventory device." + note)
    def run_show(device: str, command: str) -> dict:
        return tools.run_show(device, command)

    @app.tool(description="Run one read-only command on up to 20 inventory devices." + note)
    def run_show_many(devices: list[str], command: str) -> dict:
        return tools.run_show_many(devices, command)

    @app.tool(description="Redacted running-config of one device, optionally one top-level section." + note)
    def get_config(device: str, section: str | None = None) -> dict:
        return tools.get_config(device, section)

    @app.tool(description="PROPOSE a config change (lines in config mode; indented lines belong to the "
                          "line above). Policy-checked. It is NOT applied: a human must approve it in a "
                          "terminal. post_checks: [{command, expect(regex)}]." + note)
    def propose_change(devices: list[str], lines: list[str], intent: str,
                       post_checks: list[dict] | None = None) -> dict:
        return tools.propose_change(devices, lines, intent, post_checks)

    @app.tool(description="State of a plan and, after apply, its redacted diff and rollback result." + note)
    def plan_status(plan_id: str) -> dict:
        return tools.plan_status(plan_id)

    @app.tool(description="List plans and their states.")
    def list_plans() -> dict:
        return tools.list_plans()

    @app.tool(description="The last n (<=100) audit entries, redacted." + note)
    def audit_tail(n: int = 20) -> dict:
        return tools.audit_tail(n)

    return app


def serve(inventory_path: str, policy_path: str | None) -> None:
    inv = Inventory.load(inventory_path)
    pol = Policy.load(policy_path)
    tools = Tools(inv, pol)
    tools.audit.append("human", "mcp:start", {"inventory": inventory_path, "policy": policy_path or "built-in"})
    build_server(tools).run("stdio")
