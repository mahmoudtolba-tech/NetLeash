"""netleash command line (human side).

Read commands print device output through term_safe(). Human-only steps (pinning host keys,
setting credentials, accepting aliases) need an interactive terminal.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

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
