"""netleash command line (human side).

Read commands print device output through term_safe(). Human-only steps (pinning host keys,
setting credentials, accepting aliases) need an interactive terminal.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .errors import NetLeashError
from .textsafe import term_safe

DEFAULT_INVENTORY = os.environ.get("NETLEASH_INVENTORY", "netleash.yaml")
DEFAULT_POLICY = os.environ.get("NETLEASH_POLICY")


def _load(args):
    from .inventory import Inventory
    from .policy import Policy

    return Inventory.load(args.inventory), Policy.load(args.policy)


def _ops(args):
    from .ops import Ops

    inv, pol = _load(args)
    return Ops(inv, pol)


def _print_result(res: dict, as_json: bool) -> int:
    if as_json:
        print(json.dumps(res, indent=1))
        return 0 if res.get("ok") else 2
    if not res.get("ok"):
        print(f"refused/failed [{res.get('error')}]: {term_safe(res.get('message', ''))}", file=sys.stderr)
        return 2
    for key in ("output", "config", "version"):
        if isinstance(res.get(key), dict):
            print(term_safe(res[key]["text"]))
            if res[key].get("truncated"):
                print("[output truncated]")
    if "results" in res:
        for r in res["results"]:
            print(f"===== {term_safe(r.get('device', '?'))}")
            _print_result(r, False)
    if "devices" in res:
        for d in res["devices"]:
            pin = "pinned" if d["hostkey_pinned"] else "NOT pinned"
            print(term_safe(f"{d['device']:24} {d['platform']:14} {d['role']:12} {pin}"))
    other = {k: v for k, v in res.items() if k in ("reachable", "exec_aliases", "aliases_acknowledged", "rule")}
    if other:
        print(json.dumps(other))
    return 0


def cmd_devices(args):
    return _print_result(_ops(args).list_devices(args.role), args.json)


def cmd_show(args):
    return _print_result(_ops(args).run_show(args.device, args.command), args.json)


def cmd_facts(args):
    return _print_result(_ops(args).device_facts(args.device), args.json)


def cmd_config(args):
    return _print_result(_ops(args).get_config(args.device, args.section), args.json)


def cmd_check(args):
    """Dry policy check: no connection is made."""
    inv, pol = _load(args)
    dev = inv.get(args.device)
    d = pol.check_read(args.command, dev.platform, dev.role)
    print(term_safe(f"allowed by {d.rule}: would send: {d.normalised}"))
    return 0


def cmd_inventory_check(args):
    inv, _ = _load(args)
    print(f"inventory OK: {len(inv.devices)} device(s)")
    return 0


def cmd_inventory_init(args):
    """Print a skeleton inventory for an address range (capped). Writes nothing."""
    import yaml

    from .inventory import expand_cidr

    hosts = expand_cidr(args.range)
    devs = {f"{args.prefix}-{i + 1}": {"host": h, "platform": args.platform, "role": args.role,
                                       "username": args.username, "auth": "keyring"}
            for i, h in enumerate(hosts)}
    print(yaml.safe_dump({"devices": devs}, sort_keys=False), end="")
    return 0


def cmd_hostkey_pin(args):
    from . import hostkeys, tty
    from .inventory import Inventory

    inv = Inventory.load(args.inventory)
    dev = inv.get(args.device)
    if args.from_known_hosts:
        key = hostkeys.import_from_ssh_known_hosts(dev)
        src = "~/.ssh/known_hosts"
    else:
        key = hostkeys.fetch_remote_key(dev)
        src = f"{dev.host}:{dev.port}"
    fp = hostkeys.fingerprint(key)
    print(f"{dev.name}: {key.get_name()} {fp} (from {term_safe(src)})")
    if args.fingerprint:
        if args.fingerprint.strip() != fp:
            print("fingerprint does NOT match the one you gave; nothing pinned", file=sys.stderr)
            return 2
    else:
        answer = tty.ask("Compare with the device console. Type 'yes' to pin this key: ", "hostkey pin")
        if answer.strip() != "yes":
            print("not pinned")
            return 1
    hostkeys.pin(dev, key, replace=args.replace)
    print("pinned")
    return 0


def cmd_hostkey_list(args):
    from . import hostkeys
    from .inventory import Inventory

    inv = Inventory.load(args.inventory)
    for n in inv.names():
        p = hostkeys.pinned(inv.devices[n])
        print(term_safe(f"{n:24} {json.dumps(p) if p else 'NOT pinned'}"))
    return 0


def cmd_creds_set(args):
    from . import creds, tty

    creds.check_backend()  # refuse an unusable keyring BEFORE asking for the secret
    tty.require_tty("creds set")
    secret = tty.ask_secret(f"secret for {args.target}{' (enable)' if args.enable else ''}: ", "creds set")
    again = tty.ask_secret("again: ", "creds set")
    if secret != again:
        print("the two entries differ; nothing stored", file=sys.stderr)
        return 2
    entry = creds.set_secret(args.target, secret, enable=args.enable)
    print(f"stored in the OS keyring as netleash/{entry}")
    return 0


def cmd_alias_ok(args):
    from . import tty
    from .ops import UNCHECKABLE_ACCEPT_DAYS, AliasStore, alias_digest

    tty.require_tty("alias-ok")
    ops = _ops(args)
    dev = ops.inv.get(args.device)
    with ops._session(dev) as conn:
        state, lines = ops._alias_state(dev, conn)
    if state == "none":
        print(term_safe(f"{dev.name}: no exec aliases defined; nothing to accept"))
        return 0
    if state == "uncheckable":
        print(term_safe(f"{dev.name}: NetLeash CANNOT read the alias list with this account (error or no "
                        "reply). Check the device yourself (e.g. `show aliases exec` with a privileged account)."))
        print(term_safe(f"This acceptance lapses after {UNCHECKABLE_ACCEPT_DAYS} days while the account stays "
                        "unable to read aliases; a privileged read-only account avoids the repeat."))
        prompt = f"Type the device name ({dev.name}) to accept that this device has no harmful aliases: "
    else:
        print(term_safe(f"{dev.name} defines {len(lines)} alias(es):"))
        for ln in lines:
            print("  " + term_safe(ln, 200))
        prompt = f"Type the device name ({dev.name}) to accept exactly this list: "
    answer = tty.ask(term_safe(prompt), "alias-ok")
    if answer.strip() != dev.name:
        print("not accepted")
        return 1
    AliasStore().accept(dev.name, alias_digest(lines))
    print("accepted; any change to what the device reports needs a new alias-ok")
    return 0


# ---------------------------------------------------------------------------- S2: plans and approval
def _applier(args):
    from .apply import DEVICE_DEADLINE, Applier
    from .ops import Ops
    from .plans import PlanStore

    inv, pol = _load(args)
    deadline = getattr(args, "device_timeout", None) or DEVICE_DEADLINE
    ops = Ops(inv, pol, timeout=min(20, deadline))
    return inv, pol, ops, Applier(inv, pol, ops, PlanStore(), deadline=deadline)


def cmd_mcp(args):
    from .mcp_server import serve

    serve(args.inventory, args.policy)
    return 0


def cmd_plan(args):
    """A human proposes a plan from a file of config lines (same checks as the model's propose_change)."""
    from .mcp_server import Tools

    inv, pol = _load(args)
    with open(args.lines_file, encoding="utf-8") as f:
        lines = [ln.rstrip("\n") for ln in f if ln.strip()]
    res = Tools(inv, pol, actor="human").propose_change(args.device, lines, args.intent)
    if not res["ok"]:
        print(term_safe(f"refused [{res.get('rule') or res['error']}]: {res['message']}"), file=sys.stderr)
        return 2
    print(term_safe(f"plan {res['plan_id']} proposed; approve with: netleash approve {res['plan_id']}"))
    return 0


def cmd_plans(args):
    from .plans import PlanStore

    store = PlanStore()
    for pid in store.list():
        print(term_safe(f"{pid}  {store.current_state(pid)['state']}"))
    return 0


def _render_plan(plan, modes, sections) -> str:
    from .apply import EXPERIMENTAL_NOTE

    out = [EXPERIMENTAL_NOTE, "",
           f"PLAN {plan.id}  sha256 {plan.sha256()}",
           f"proposed by: {plan.author}  at {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(plan.created))}",
           "", "DEVICES (rollback mode):"]
    out += [f"  {d}  ({modes[d]})" for d in plan.devices]
    out += ["", "CONFIG LINES - exactly what will be sent, in this order:"]
    out += [f"  {i:3}  {ln}" for i, ln in enumerate(plan.lines, 1)]
    if plan.post_checks:
        out += ["", "POST-CHECKS (a failure rolls back):"]
        out += [f"  {pc.command}   must match /{pc.expect}/" for pc in plan.post_checks]
    out += ["", "POLICY: every line passed the floor, the deny list and the role's config allow-list."]
    for d, text in sections.items():
        out += ["", f"CURRENT CONFIG on {d} (redacted, sections the plan touches):"]
        out += ["  " + x for x in text.splitlines()]
    out += ["", "GUARDS: the management interface/VRF/ACL, any vty, global routing, default routes and routes",
            "covering this client's address are refused before anything is sent."]
    out += ["", "THE AI'S DESCRIPTION (model-written, UNTRUSTED, not checked; only the lines above count):"]
    intent_lines = plan.intent.splitlines() or [""]
    out += ["  | " + x[:200] for x in intent_lines[:20]]
    if len(intent_lines) > 20:
        out.append(f"  | ...[{len(intent_lines) - 20} more lines not shown]")
    return "\n".join(term_safe(x) for x in out)


def cmd_approve(args):
    from . import tty
    from .audit import AuditLog
    from .errors import PolicyRefused
    from .plans import PlanError

    tty.require_tty("approve")
    audit = AuditLog()
    inv, pol, ops, applier = _applier(args)
    plan = applier.store.load_verified(args.plan_id)  # read ONCE; shown and applied from memory (H3)
    st = applier.store.current_state(plan.id)
    if st["state"] != "proposed":
        raise PlanError(f"plan {plan.id} is {st['state']}, not proposed")
    try:
        modes = applier.preflight(plan, args.experimental_rollback, args.no_rollback)
    except (PolicyRefused, PlanError) as e:
        audit.append("human", "approve:refused", {"plan": plan.id, "sha256": plan.sha256()}, {"error": str(e)})
        raise
    print(_render_plan(plan, modes, applier.current_sections(plan)))
    print()

    def log_try(ok, reason):
        audit.append("human", "approve:code", {"plan": plan.id, "ok": ok, "reason": reason})

    if not tty.challenge(f"approve plan {plan.id}", on_attempt=log_try):
        print("not approved")
        return 1
    applier.store.transition(plan.id, "proposed", "applying")  # locked compare-and-set after the code
    audit.append("human", "approve:apply", {"plan": plan.id, "sha256": plan.sha256(), "modes": modes})
    state, results = applier.apply(plan, modes)
    for r in results:
        print(term_safe(f"=== {r.device}: applied={r.applied} rollback={r.rollback}"
                        + (f" error={r.error}: {r.message}" if r.error else "")))
        for ln in r.diff:
            print("  " + term_safe(ln))
        if r.rollback_diff:
            print("  remaining differences after rollback:")
            for ln in r.rollback_diff:
                print("  " + term_safe(ln))
    audit.append("human", f"approve:{state}", {"plan": plan.id},
                 {"state": state, "devices": [(r.device, r.rollback) for r in results]})
    print(term_safe(f"plan {plan.id}: {state}"))
    return {"applied": 0, "rolled_back": 3, "rejected": 2}.get(state, 4)


def cmd_rollback(args):
    """Human: return the devices of an APPLIED plan to the backups taken just before it."""
    from pathlib import Path

    from . import tty
    from .apply import DeviceResult, public_result, rollback_mode
    from .audit import AuditLog
    from .plans import PlanError

    tty.require_tty("rollback")
    audit = AuditLog()
    inv, pol, ops, applier = _applier(args)
    plan = applier.store.load_verified(args.plan_id)
    st = applier.store.state(plan.id)
    if st["state"] != "applied":
        raise PlanError(f"plan {plan.id} is {st['state']}; only an applied plan can be rolled back")
    modes = {d: rollback_mode(inv.get(d), args.experimental_rollback, False) for d in plan.devices}
    print(term_safe(f"Roll back plan {plan.id} on {', '.join(plan.devices)} to the backups taken before it."))
    if not tty.challenge(f"rollback plan {plan.id}",
                         on_attempt=lambda ok, why: audit.append("human", "rollback:code",
                                                                 {"plan": plan.id, "ok": ok, "reason": why})):
        print("not rolled back")
        return 1
    results = []
    for d in reversed(plan.devices):
        r = DeviceResult(d)
        backup = Path(st["backups"][d]).read_text()
        applier._rollback_one(inv.get(d), backup, modes[d], r)
        results.append(r)
        print(term_safe(f"=== {d}: rollback {r.rollback}"))
    state = "rolled_back" if all(r.rollback == "ok" for r in results) else "failed"
    applier.store.set_state(plan.id, state, results=[public_result(r) for r in results])
    audit.append("human", f"rollback:{state}", {"plan": plan.id})
    return 0 if state == "rolled_back" else 4


def cmd_clear(args):
    from . import tty
    from .audit import AuditLog
    from .plans import NeedsHuman

    tty.require_tty("clear")
    inv, _ = _load(args)
    dev = inv.get(args.device)
    if tty.ask(term_safe(f"Type {dev.name} to confirm you checked the device by hand: "), "clear").strip() != dev.name:
        print("not cleared")
        return 1
    found = NeedsHuman().clear(dev.name)
    AuditLog().append("human", "clear", {"device": dev.name, "was_marked": found})
    print(term_safe(f"{dev.name}: {'cleared' if found else 'was not marked'}"))
    return 0


def cmd_audit(args):
    from .audit import AuditLog

    log = AuditLog()
    if args.sub == "verify":
        ok, n, msg = log.verify()
        print(term_safe(msg))
        return 0 if ok else 5
    if args.sub == "head":
        print(log.head())
        return 0
    for e in log.tail(args.n):
        print(term_safe(json.dumps({k: e.get(k) for k in ("seq", "time", "actor", "event", "args")},
                                   sort_keys=True)))
    return 0


def cmd_ask(args):
    from . import ask
    from .mcp_server import Tools

    url = ask.check_url(args.url, args.allow_remote)
    print(term_safe(f"model: {args.model} at {url}"), file=sys.stderr)
    inv, pol = _load(args)
    tools = Tools(inv, pol, actor="local-model")
    answer = ask.run(args.question, tools, url, args.model,
                     on_event=lambda m: print(term_safe(m, 400), file=sys.stderr))
    print(term_safe(answer))
    return 0


def cmd_backups_prune(args):
    from .apply import prune_backups

    n = prune_backups(args.days)
    print(f"removed {n} backup(s) older than {args.days} days (backups contain secrets)")
    return 0


def _timeout_arg(v: str) -> int:
    n = int(v)
    if not 10 <= n <= 600:
        raise argparse.ArgumentTypeError("must be 10-600 seconds")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netleash", description="Network automation an AI can use but "
                                "cannot break your network with.")
    p.add_argument("--version", action="version", version=f"netleash {__version__}")
    p.add_argument("--inventory", "-i", default=DEFAULT_INVENTORY, help="inventory YAML (default netleash.yaml)")
    p.add_argument("--policy", "-p", default=DEFAULT_POLICY, help="policy YAML (default: built-in read-only)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("devices", help="list inventory devices")
    s.add_argument("--role")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_devices)

    s = sub.add_parser("show", help="run one policy-checked read command")
    s.add_argument("device")
    s.add_argument("command")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_show)

    s = sub.add_parser("facts", help="reachability, platform, version, alias status")
    s.add_argument("device")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_facts)

    s = sub.add_parser("config", help="redacted running-config")
    s.add_argument("device")
    s.add_argument("--section")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_config)

    s = sub.add_parser("check", help="dry policy check of a read command (no connection)")
    s.add_argument("device")
    s.add_argument("command")
    s.set_defaults(fn=cmd_check)

    inv = sub.add_parser("inventory", help="inventory helpers").add_subparsers(dest="sub", required=True)
    s = inv.add_parser("check")
    s.set_defaults(fn=cmd_inventory_check)
    s = inv.add_parser("init", help="print a skeleton inventory for a range (max 256 hosts)")
    s.add_argument("--range", required=True)
    s.add_argument("--platform", required=True)
    s.add_argument("--role", default="default")
    s.add_argument("--username", required=True)
    s.add_argument("--prefix", default="dev")
    s.set_defaults(fn=cmd_inventory_init)

    hk = sub.add_parser("hostkey", help="host key pinning (human)").add_subparsers(dest="sub", required=True)
    s = hk.add_parser("pin")
    s.add_argument("device")
    s.add_argument("--fingerprint", help="SHA256:... you got out of band; pins without a prompt if equal")
    s.add_argument("--from-known-hosts", action="store_true", help="import from ~/.ssh/known_hosts")
    s.add_argument("--replace", action="store_true")
    s.set_defaults(fn=cmd_hostkey_pin)
    s = hk.add_parser("list")
    s.set_defaults(fn=cmd_hostkey_list)

    cr = sub.add_parser("creds", help="credentials in the OS keyring (human)").add_subparsers(
        dest="sub", required=True)
    s = cr.add_parser("set")
    s.add_argument("target", help="device:<name> or role:<role>")
    s.add_argument("--enable", action="store_true", help="store the enable secret")
    s.set_defaults(fn=cmd_creds_set)

    s = sub.add_parser("alias-ok", help="review and accept a device's exec aliases (human)")
    s.add_argument("device")
    s.set_defaults(fn=cmd_alias_ok)

    s = sub.add_parser("mcp", help="run the MCP server on stdio (for Claude Code, Codex, ...)")
    s.set_defaults(fn=cmd_mcp)

    s = sub.add_parser("ask", help="ask a local model (Ollama) that can use the read-only tools")
    s.add_argument("question")
    s.add_argument("--model", default=os.environ.get("NETLEASH_MODEL", "qwen3:4b"))
    s.add_argument("--url", default=os.environ.get("NETLEASH_MODEL_URL", "http://127.0.0.1:11434/v1"))
    s.add_argument("--allow-remote", action="store_true", help="allow a non-local https model URL")
    s.set_defaults(fn=cmd_ask)

    s = sub.add_parser("plan", help="propose a change plan from a file of config lines (human)")
    s.add_argument("--device", action="append", required=True)
    s.add_argument("--lines-file", required=True)
    s.add_argument("--intent", required=True)
    s.set_defaults(fn=cmd_plan)

    s = sub.add_parser("plans", help="list plans")
    s.set_defaults(fn=cmd_plans)

    s = sub.add_parser("approve",
                       help="EXPERIMENTAL: review, confirm with a code, and APPLY a plan (human, terminal only)")
    s.add_argument("plan_id")
    s.add_argument("--no-rollback", action="store_true", help="allow devices with no automatic rollback")
    s.add_argument("--experimental-rollback", action="store_true",
                   help="use the IOS inverse-line rollback (tested only against a stub)")
    s.add_argument("--device-timeout", type=_timeout_arg, default=None,
                   help="seconds per device before it counts as failed and is rolled back (10-600, default 120)")
    s.set_defaults(fn=cmd_approve)

    s = sub.add_parser("rollback", help="return an applied plan's devices to their backups (human)")
    s.add_argument("plan_id")
    s.add_argument("--experimental-rollback", action="store_true")
    s.set_defaults(fn=cmd_rollback)

    s = sub.add_parser("clear", help="clear a device's needs-human mark after checking it by hand (human)")
    s.add_argument("device")
    s.set_defaults(fn=cmd_clear)

    au = sub.add_parser("audit", help="audit log").add_subparsers(dest="sub", required=True)
    au.add_parser("verify").set_defaults(fn=cmd_audit)
    au.add_parser("head").set_defaults(fn=cmd_audit)
    s = au.add_parser("tail")
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(fn=cmd_audit)

    bk = sub.add_parser("backups", help="config backups (contain secrets)").add_subparsers(dest="sub", required=True)
    s = bk.add_parser("prune")
    s.add_argument("--days", type=int, default=30)
    s.set_defaults(fn=cmd_backups_prune)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except NetLeashError as e:
        print(f"netleash: [{e.code}] {term_safe(str(e))}", file=sys.stderr)
        return 2
    except RuntimeError as e:
        print(f"netleash: {term_safe(str(e))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
