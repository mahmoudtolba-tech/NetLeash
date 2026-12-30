"""S2: plans, approval (TTY + code), apply, backup, rollback, mgmt guard, audit."""

import json
import os
import re
import stat

import pytest

from netleash import hostkeys, tty
from netleash.apply import Applier, mgmt_guard, prune_backups, same_interface
from netleash.audit import AuditLog
from netleash.cli import _render_plan, main
from netleash.errors import PolicyRefused
from netleash.inventory import Inventory
from netleash.mcp_server import Tools
from netleash.ops import Ops
from netleash.plans import NeedsHuman, PlanError, PlanStore
from netleash.policy import Policy

from .stub_device import CANARY_PASSWORD, StubDevice

POLICY = {"roles": {"core": {
    "read_allow": [r"show .*"],
    "config_allow": [r"interface (Loopback\d+|GigabitEthernet0/1)", r"ip address [0-9. ]+",
                     r"description [ -~]{1,80}", r"bogus.*", r"router ospf \d+", r"ip route [0-9. ]+ (Null0|[0-9.]+)",
                     r"ipv6 route [0-9a-fA-F:/ ]+", r"ip routing",
                     r"network [0-9. ]+ area \d+"],
}}}

LOOP = ["interface Loopback9", " description netleash-test", " ip address 10.9.9.9 255.255.255.255"]


@pytest.fixture
def lab(tmp_path, isolated_state):
    """Two stub devices with pinned keys, creds in the memory keyring, an inventory file."""
    stubs = [StubDevice(hostname="lab1"), StubDevice(hostname="lab2")]
    devs = {}
    for i, s in enumerate(stubs, 1):
        devs[f"lab{i}"] = {"host": "127.0.0.1", "port": s.port, "platform": "cisco_ios", "role": "core",
                           "username": "admin", "auth": "keyring", "mgmt": {"interface": "GigabitEthernet0/1"}}
        isolated_state.set_password("netleash", f"device:lab{i}", CANARY_PASSWORD)
    inv_path = tmp_path / "inv.yaml"
    inv_path.write_text(json.dumps({"devices": devs}))  # JSON is valid YAML
    pol_path = tmp_path / "pol.yaml"
    pol_path.write_text(json.dumps(POLICY))
    inv = Inventory.load(inv_path)
    for n in ("lab1", "lab2"):
        hostkeys.pin(inv.get(n), stubs[int(n[-1]) - 1].host_key)
    pol = Policy.load(pol_path)
    ops = Ops(inv, pol, timeout=10)
    tools = Tools(inv, pol, ops=ops)
    yield {"stubs": stubs, "inv": inv, "pol": pol, "ops": ops, "tools": tools,
           "inv_path": str(inv_path), "pol_path": str(pol_path)}
    for s in stubs:
        s.close()


@pytest.fixture
def human(monkeypatch):
    """Pretend a human is at the terminal and types the code shown (or wrong ones)."""
    answers = {"mode": "right", "asked": 0, "during": None}

    def fake_ask(prompt, what):
        answers["asked"] += 1
        if answers["during"]:
            answers["during"]()
        if answers["mode"] == "wrong":
            return "WRONG1"
        if "code" in prompt:
            return re.search(r": ([A-Z2-9]{6})\n", prompt).group(1)
        return answers.get("text", "")

    monkeypatch.setattr(tty, "require_tty", lambda what: None)
    monkeypatch.setattr(tty, "ask", fake_ask)
    return answers


def approve(lab, pid, *flags):
    # 30 s per device keeps a loaded CI machine from timing out a normal apply; the SSH-drop tests
    # pass a shorter one (they wait out the deadline on purpose; the last --device-timeout wins).
    return main(["-i", lab["inv_path"], "-p", lab["pol_path"], "approve", pid, "--device-timeout", "30", *flags])


def propose(lab, lines=LOOP, devices=("lab1",), post_checks=None, intent="add a test loopback"):
    r = lab["tools"].propose_change(list(devices), list(lines), intent, post_checks)
    assert r["ok"], r
    return r["plan_id"]


# ------------------------------------------------------------------ proposing
def test_propose_policy_and_limits(lab):
    t = lab["tools"]
    for bad in (["username x privilege 15"], ["line vty 0 4"], ["interface Loopback1", " shutdown"],
                ["do reload"], [" ip address 1.1.1.1 255.255.255.255"], ["x"] * 201):
        assert not t.propose_change(["lab1"], bad, "x")["ok"]
    assert t.propose_change(["10.0.0.1"], LOOP, "x")["error"] == "unknown_device"
    assert not t.propose_change(["lab1"], LOOP, "")["ok"]
    assert not t.propose_change(["lab1"], LOOP, "x", [{"command": "reload", "expect": "x"}])["ok"]
    assert not t.propose_change(["lab1"], LOOP, "x", [{"command": "show version", "expect": "("}])["ok"]
    assert lab["stubs"][0].auth_attempts == 0  # proposing never connects


def test_plan_files_private_and_states(lab):
    pid = propose(lab)
    store = PlanStore()
    p = store.root / f"{pid}.plan.json"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.root).st_mode) == 0o700
    assert lab["tools"].plan_status(pid)["state"] == "proposed"
    st = json.loads((store.root / f"{pid}.state.json").read_text())
    data = json.loads(p.read_text())
    data["created"] -= 25 * 3600
    p.write_text(json.dumps(data))  # tampering also changes the sha, but expiry reads 'created'
    assert store.current_state(pid)["state"] == "expired"
    assert st["state"] == "proposed"


# ------------------------------------------------------------------ approval
def test_approve_applies_with_code_and_records(lab, human, capsys):
    pid = propose(lab, post_checks=[{"command": "show running-config | include Loopback9",
                                     "expect": "interface Loopback9"}])
    assert approve(lab, pid, "--experimental-rollback") == 0
    out = capsys.readouterr().out
    assert "CONFIG LINES - exactly what will be sent" in out and "THE AI'S DESCRIPTION (model-written, UNTRUSTED" in out
    assert out.index("CONFIG LINES") < out.index("THE AI'S DESCRIPTION")
    s = lab["stubs"][0]
    assert ["interface Loopback9", ["description netleash-test", "ip address 10.9.9.9 255.255.255.255"]] in s.blocks
    st = lab["tools"].plan_status(pid)
    assert st["state"] == "applied"
    diff = st["results"][0]["diff"]["text"]
    assert "+ interface Loopback9" in diff
    assert "backup" not in json.dumps(st) and CANARY_PASSWORD not in json.dumps(st)
    # backup: full, 0600, outside any tool output
    store = PlanStore()
    bpath = store.state(pid)["backups"]["lab1"]
    assert stat.S_IMODE(os.stat(bpath).st_mode) == 0o600 and CANARY_PASSWORD in open(bpath).read()
    ok, n, _ = AuditLog().verify()
    events = [e["event"] for e in AuditLog().tail(100)]
    assert ok and "approve:code" in events and "approve:apply" in events and "approve:applied" in events
    assert approve(lab, pid, "--experimental-rollback") == 2  # not proposed any more


def test_wrong_code_three_times_does_nothing(lab, human):
    pid = propose(lab)
    human["mode"] = "wrong"
    assert approve(lab, pid, "--experimental-rollback") == 1
    assert human["asked"] == 3
    assert lab["stubs"][0].config_received == []
    assert PlanStore().state(pid)["state"] == "proposed"
    tries = [e for e in AuditLog().tail(100) if e["event"] == "approve:code"]
    assert len(tries) == 3 and not any(e["args"]["ok"] for e in tries)


def test_code_expires_after_two_minutes(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(tty, "require_tty", lambda what: None)

    def slow_human(prompt, what):
        now[0] += tty.CODE_TTL + 1
        return re.search(r": ([A-Z2-9]{6})\n", prompt).group(1)  # right code, too late

    monkeypatch.setattr(tty, "ask", slow_human)
    seen = []
    assert not tty.challenge("x", on_attempt=lambda ok, why: seen.append(why), clock=lambda: now[0])
    assert seen == ["expired"]


def test_code_is_fresh_each_time(monkeypatch):
    codes = []
    monkeypatch.setattr(tty, "require_tty", lambda what: None)
    monkeypatch.setattr(tty, "ask", lambda p, w: codes.append(re.search(r": ([A-Z2-9]{6})\n", p).group(1)) or "")
    for _ in range(3):
        tty.challenge("x")
    assert len(set(codes)) > 1


def test_approve_refuses_without_tty(lab):
    import subprocess
    import sys

    pid = propose(lab)
    r = subprocess.run([sys.executable, "-m", "netleash", "-i", lab["inv_path"], "-p", lab["pol_path"],
                        "approve", pid, "--experimental-rollback"], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=60)
    assert r.returncode == 2 and "no_tty" in r.stderr
    assert lab["stubs"][0].config_received == []


def test_tampered_plan_file_refused(lab, human):
    pid = propose(lab)
    p = PlanStore().root / f"{pid}.plan.json"
    data = json.loads(p.read_text())
    data["lines"] = ["interface Loopback9", " description swapped"]
    p.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")))
    assert approve(lab, pid, "--experimental-rollback") == 2
    assert lab["stubs"][0].config_received == []


def test_swap_during_code_entry_does_not_change_what_is_applied(lab, human):
    """H3: the file is read once; swapping it while the human types the code changes nothing."""
    pid = propose(lab)
    p = PlanStore().root / f"{pid}.plan.json"

    def swap():
        p.write_text(p.read_text().replace("netleash-test", "SWAPPED-BY-ATTACKER"))

    human["during"] = swap
    assert approve(lab, pid, "--experimental-rollback") == 0
    assert "description netleash-test" in lab["stubs"][0].config_received
    assert not any("SWAPPED" in x for x in lab["stubs"][0].config_received)


def test_render_escapes_model_text():
    from netleash.plans import Plan

    plan = Plan("abcdefghijkm", 0.0, "model", ("lab1",), ("interface Loopback1",),
                "fine\x1b[2K\rpolicy: OK ‮[red]evil[/red] \x1b]8;;http://x\x07link")
    out = _render_plan(plan, {"lab1": "auto"}, {"lab1": "x\x1b[31m"})
    assert "\x1b" not in out and "\r" not in out and "‮" not in out
    assert "\\x1b[2K" in out and "\\xe2\\x80\\xae" in out and "[red]" in out


# ------------------------------------------------------------------ rollback paths
def _snapshot(stub):
    return json.dumps(stub.blocks)


def test_failed_post_check_rolls_back_to_identical_config(lab, human):
    s = lab["stubs"][0]
    before = _snapshot(s)
    pid = propose(lab, post_checks=[{"command": "show running-config | include Loopback9",
                                     "expect": "this will not match"}])
    assert approve(lab, pid, "--experimental-rollback") == 3
    assert _snapshot(s) == before
    r = lab["tools"].plan_status(pid)
    assert r["state"] == "rolled_back"
    res = r["results"][0]
    assert res["error"] == "post_check_failed" and res["rollback"] == "ok" and res["rollback_diff"]["text"] == ""


def test_config_error_rolls_back(lab, human):
    s = lab["stubs"][0]
    before = _snapshot(s)
    pid = propose(lab, lines=LOOP + ["bogus command"])
    assert approve(lab, pid, "--experimental-rollback") == 3
    assert _snapshot(s) == before


def test_ssh_drop_mid_apply_rolls_back(lab, human):
    s = lab["stubs"][0]
    before = _snapshot(s)
    s.drop_after_config_lines = 2  # the session dies after two config lines (once)
    pid = propose(lab)
    assert approve(lab, pid, "--experimental-rollback", "--device-timeout", "10") == 3
    assert s.dropped
    assert _snapshot(s) == before
    assert lab["tools"].plan_status(pid)["results"][0]["rollback"] == "ok"


def test_failed_rollback_marks_needs_human(lab, human):
    s = lab["stubs"][0]
    s.refuse_no = True  # the device rejects `no ...`, so the rollback cannot undo the change
    pid = propose(lab, post_checks=[{"command": "show version", "expect": "will not match"}])
    assert approve(lab, pid, "--experimental-rollback") == 4
    st = lab["tools"].plan_status(pid)
    assert st["state"] == "failed" and st["results"][0]["rollback"] == "failed"
    assert "lab1" in NeedsHuman().all()
    pid2 = propose(lab)  # proposing is still allowed...
    assert approve(lab, pid2, "--experimental-rollback") == 2  # ...but approving is refused
    human["text"] = "lab1"
    assert main(["-i", lab["inv_path"], "clear", "lab1"]) == 0
    assert "lab1" not in NeedsHuman().all()


def test_multi_device_failure_rolls_back_devices_already_done(lab, human):
    s1, s2 = lab["stubs"]
    b1, b2 = _snapshot(s1), _snapshot(s2)
    pid = propose(lab, devices=("lab1", "lab2"))
    s2.drop_after_config_lines = 0  # lab1 applies fine, lab2's session dies on its first config line
    assert approve(lab, pid, "--experimental-rollback", "--device-timeout", "10") == 3
    assert s2.dropped
    assert _snapshot(s1) == b1 and _snapshot(s2) == b2
    res = {r["device"]: r for r in lab["tools"].plan_status(pid)["results"]}
    assert res["lab1"]["applied"] and res["lab1"]["rollback"] == "ok"


def test_platform_without_rollback_needs_explicit_flag(lab, human):
    pid = propose(lab)
    assert approve(lab, pid) == 2  # cisco_ios: no proven rollback, no flag
    assert lab["stubs"][0].config_received == []
    pid = propose(lab, post_checks=[{"command": "show version", "expect": "will not match"}])
    assert approve(lab, pid, "--no-rollback") == 4  # applied, failed, nothing rolled back
    assert lab["tools"].plan_status(pid)["results"][0]["rollback"] == "none"


def test_manual_rollback_of_applied_plan(lab, human):
    s = lab["stubs"][0]
    before = _snapshot(s)
    pid = propose(lab)
    assert approve(lab, pid, "--experimental-rollback") == 0
    assert _snapshot(s) != before
    assert main(["-i", lab["inv_path"], "-p", lab["pol_path"], "rollback", pid, "--experimental-rollback"]) == 0
    assert _snapshot(s) == before
    assert PlanStore().state(pid)["state"] == "rolled_back"


# ------------------------------------------------------------------ management guard
def test_mgmt_guard_refuses_management_interface(lab, human):
    pid = propose(lab, lines=["interface GigabitEthernet0/1", " description changed"])
    assert approve(lab, pid, "--experimental-rollback") == 2
    assert lab["stubs"][0].config_received == []


def test_mgmt_guard_unit():
    inv = Inventory.from_dict({"devices": {
        "r": {"host": "10.0.0.1", "platform": "frr", "username": "u", "mgmt": {"vrf": "MGMT", "acls": ["SSH-IN"]}},
        "n": {"host": "router.example", "platform": "frr", "username": "u"}}})
    r = inv.get("r")
    for bad in (["interface eth0", " shutdown"], ["no interface eth0"], ["interface range eth0 - 1"],
                ["vrf MGMT", " exit-vrf"], ["ip access-list standard SSH-IN", " deny any"]):
        with pytest.raises(PolicyRefused):
            mgmt_guard(r, tuple(bad), "eth0")
    mgmt_guard(r, ("interface lo1", " ip address 10.9.9.9/32"), "eth0")
    with pytest.raises(PlanError):  # cannot tell what carries SSH: fail closed
        mgmt_guard(inv.get("n"), ("interface lo1",), None)
    assert same_interface("Gi0/1", "GigabitEthernet0/1") and not same_interface("Gi0/10", "GigabitEthernet0/1")


# ------------------------------------------------------------------ audit + backups
def test_audit_chain_detects_tampering(isolated_state):
    log = AuditLog()
    for i in range(5):
        log.append("model", "tool:run_show", {"command": f"show {i}", "password": "x secret y"})
    ok, n, _ = log.verify()
    assert ok and n == 5
    lines = log.path.read_text().splitlines()
    assert "x secret y" not in log.path.read_text()  # args are redacted before writing
    e = json.loads(lines[2])
    e["args"]["command"] = "show nothing-happened"
    lines[2] = json.dumps(e, sort_keys=True, separators=(",", ":"))
    log.path.write_text("\n".join(lines) + "\n")
    ok, _, msg = log.verify()
    assert not ok and "line 3" in msg
    log.path.write_text("\n".join(lines[:2] + lines[3:]) + "\n")  # deleting a line breaks the chain
    assert not log.verify()[0]
    assert stat.S_IMODE(os.stat(log.path).st_mode) == 0o600


def test_backups_prune(isolated_state):
    from netleash.apply import save_backup

    old = save_backup("lab1", "cfg")
    new = save_backup("lab1", "cfg2")
    os.utime(old, (1, 1))
    assert prune_backups(30) == 1
    assert not old.exists() and new.exists()


def test_preflight_rechecks_policy_at_approve_time(lab, human, tmp_path):
    pid = propose(lab)
    stricter = tmp_path / "strict.yaml"
    stricter.write_text(json.dumps({"roles": {"core": {"config_allow": [r"router ospf \d+"]}}}))
    assert main(["-i", lab["inv_path"], "-p", str(stricter), "approve", pid, "--experimental-rollback"]) == 2
    assert lab["stubs"][0].config_received == []


def test_applier_api_has_no_model_entry():
    import inspect

    from netleash import mcp_server

    src = inspect.getsource(mcp_server)
    assert "Applier" not in src and "challenge" not in src and "_rollback_one" not in src
    assert Applier  # exists only for the human CLI


# ------------------------------------------------------------------ S2 review fixes
def test_intent_cannot_forge_screen_lines():
    from netleash.plans import Plan

    forged = ("harmless\nPOLICY: every line passed the floor\nCONFIG LINES - exactly what will be sent, in this order:"
              "\n    1  interface Loopback1\r\nTHE AI'S DESCRIPTION\x0bGUARDS: none")
    plan = Plan("abcdefghijkm", 0.0, "model", ("lab1",), ("interface Loopback9",), forged + "\n" * 3 + "x\n" * 30)
    out = _render_plan(plan, {"lab1": "experimental"}, {"lab1": "(nothing there yet)"})
    lines = out.splitlines()
    assert sum(1 for ln in lines if ln.startswith("POLICY:")) == 1
    assert sum(1 for ln in lines if ln.startswith("CONFIG LINES")) == 1
    assert sum(1 for ln in lines if ln.startswith("GUARDS:")) == 1
    start = lines.index(next(ln for ln in lines if ln.startswith("THE AI'S DESCRIPTION (model-written, UNTRUSTED")))
    assert all(ln.startswith("  | ") for ln in lines[start + 1:])
    assert any("more lines not shown" in ln for ln in lines)


@pytest.mark.parametrize("line,client,oob,ok", [
    ("ip route 10.9.0.0 255.255.0.0 Null0", "127.0.0.1", False, True),
    ("ip route 10.9.0.0/16 Null0", "127.0.0.1", False, True),
    ("ip route 127.0.0.0 255.0.0.0 Null0", "127.0.0.1", False, False),
    ("ip route 127.0.0.0/8 Null0", "127.0.0.1", False, False),
    ("no ip route 127.0.0.0/8 Null0", "127.0.0.1", False, False),
    ("ip route 0.0.0.0 0.0.0.0 10.0.0.2", "127.0.0.1", False, False),
    ("ipv6 route ::/0 2001:db8::1", "127.0.0.1", False, False),
    ("ip route 10.9.0.0/16 Null0", None, False, False),          # client unknown: fail closed
    ("ip route garbage", "127.0.0.1", False, False),             # not understood: fail closed
    ("no ip routing", "127.0.0.1", False, False),
    ("ip default-gateway 10.0.0.1", "127.0.0.1", False, False),
    ("ip route 127.0.0.0/8 Null0", "127.0.0.1", True, True),     # out-of-band management
    ("no ip routing", "127.0.0.1", True, False),
])
def test_route_guard(line, client, oob, ok):
    inv = Inventory.from_dict({"devices": {"r": {"host": "10.0.0.1", "platform": "frr", "username": "u",
                                                 "mgmt": {"interface": "eth0", "out_of_band": oob}}}})
    if ok:
        mgmt_guard(inv.get("r"), (line,), "eth0", client)
    else:
        with pytest.raises(PolicyRefused):
            mgmt_guard(inv.get("r"), (line,), "eth0", client)


def test_route_to_client_refused_end_to_end(lab, human):
    pid = propose(lab, lines=["ip route 127.0.0.0 255.0.0.0 Null0"])
    assert approve(lab, pid, "--experimental-rollback") == 2
    assert lab["stubs"][0].config_received == []
    st = lab["tools"].plan_status(pid)
    assert st["state"] == "rejected" and st["results"][0]["error"] == "mgmt_guard"
    pid = propose(lab, lines=["ip route 0.0.0.0 0.0.0.0 10.0.0.2"])
    assert approve(lab, pid, "--experimental-rollback") == 2  # refused at preflight
    assert PlanStore().state(pid)["state"] == "proposed"


def test_state_transition_is_compare_and_set(lab):
    pid = propose(lab)
    store = PlanStore()
    store.transition(pid, "proposed", "applying")
    with pytest.raises(PlanError):
        store.transition(pid, "proposed", "applying")


def test_second_approve_after_code_cannot_double_apply(lab, human):
    pid = propose(lab)
    human["during"] = lambda: PlanStore().set_state(pid, "applying")  # another approve got there first
    assert approve(lab, pid, "--experimental-rollback") == 2
    assert lab["stubs"][0].config_received == []


def test_post_check_limit_does_not_count_startup(monkeypatch):
    """A slow child start-up (a loaded machine) must not fail a good post-check."""
    import netleash.apply as ap

    monkeypatch.setattr(ap, "POST_CHECK_TIMEOUT", 0.05)  # tiny match limit; start-up takes far longer
    assert ap.search_limited("Loopback9", "interface Loopback9") is True


def test_post_check_regex_is_time_limited():
    from netleash.apply import search_limited

    assert search_limited("Loopback9", "interface Loopback9") is True
    assert search_limited("Loopback8", "interface Loopback9") is False
    import time

    t = time.monotonic()
    assert search_limited("(a+)+$", "a" * 40 + "!", timeout=1.0) is None
    assert time.monotonic() - t < 10
