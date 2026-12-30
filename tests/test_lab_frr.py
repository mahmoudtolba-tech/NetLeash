"""FRR lab (real FRR + OpenSSH in a local container). Marked `lab`: never runs in CI.

Run locally:  pytest -m lab -q -rf
Container limits (agreed with security 12-30): locally built digest-pinned image; an --internal
docker network (no outbound path) reached from the host on the container's bridge IP, nothing
published; --rm; no --privileged/host net/pid/mounts; --cap-drop ALL plus only LAB_CAPS;
no-new-privileges; default seccomp/AppArmor. The lab password is a per-run canary.
The network is removed after the run; the image tag is ours only (rmi by tag, never prune).
"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

from netleash import cfgdiff, hostkeys, tty
from netleash.cli import main
from netleash.inventory import Inventory
from netleash.mcp_server import Tools
from netleash.ops import Ops
from netleash.plans import PlanStore
from netleash.policy import Policy

pytestmark = pytest.mark.lab

LAB_DIR = Path(__file__).parent / "lab"
IMAGE = "netleash-lab-frr:test"
NETWORK = "netleash-lab"
# NET_ADMIN: zebra programs routes in the container's own namespace (security OK 12-30).
# The rest: sshd privilege separation and FRR dropping to the frr user (all in Docker's default
# set). OK'd by security 12-30.
# DAC_OVERRIDE is NOT used: the lab frr.conf is 0644.
LAB_CAPS = ["NET_ADMIN", "SETUID", "SETGID", "CHOWN", "FOWNER", "SYS_CHROOT", "KILL"]

POLICY = {"roles": {"lab": {
    "read_allow": [r"show .*"],
    "config_allow": [r"ip route [0-9./]+ Null0", r"interface (lo|lo\d+|eth0)", r"description [ -~]{1,80}",
                     r"router ospf", r"network [0-9./]+ area \d+", r"bogus.*"],
}}}


def _docker(*args, check=True, **kw):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check, timeout=600, **kw)


@pytest.fixture(scope="module")
def frr(tmp_path_factory):
    if not shutil.which("docker"):
        pytest.skip("docker not available")
    if _docker("image", "inspect", IMAGE, check=False).returncode != 0:
        _docker("build", "-t", IMAGE, str(LAB_DIR))
    if _docker("network", "inspect", NETWORK, check=False).returncode != 0:
        _docker("network", "create", "--internal", NETWORK)
    password = "CANARY-FRR-LAB-" + secrets.token_hex(8)
    name = "netleash-lab-" + secrets.token_hex(4)
    cmd = ["run", "-d", "--rm", "--name", name, "--network", NETWORK,
           "--cap-drop", "ALL", *sum((["--cap-add", c] for c in LAB_CAPS), []),
           "--security-opt", "no-new-privileges", "--sysctl", "net.ipv4.ip_forward=1",
           "--pids-limit", "256", "--memory", "512m", "-e", f"LAB_PASSWORD={password}", IMAGE]
    _docker(*cmd)
    try:
        ip = _docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).stdout.strip()
        deadline = time.time() + 60
        while time.time() < deadline:
            logs = _docker("logs", name, check=False)
            if "Server listening" in logs.stdout + logs.stderr:
                break
            time.sleep(1)
        else:
            pytest.fail("lab container did not start sshd:\n" + logs.stderr[-2000:])
        yield {"name": name, "host": ip, "port": 22, "password": password}
    finally:
        _docker("rm", "-f", name, check=False)
        _docker("network", "rm", NETWORK, check=False)


@pytest.fixture
def lab(frr, tmp_path, isolated_state, monkeypatch):
    inv_path = tmp_path / "inv.yaml"
    inv_path.write_text(json.dumps({"devices": {"frr1": {
        "host": frr["host"], "port": frr["port"], "platform": "frr", "role": "lab", "username": "netops",
        "auth": "keyring", "mgmt": {"interface": "eth0"}}}}))
    pol_path = tmp_path / "pol.yaml"
    pol_path.write_text(json.dumps(POLICY))
    inv = Inventory.load(inv_path)
    dev = inv.get("frr1")
    hostkeys.pin(dev, hostkeys.fetch_remote_key(dev))
    isolated_state.set_password("netleash", "device:frr1", frr["password"])
    pol = Policy.load(pol_path)
    ops = Ops(inv, pol, timeout=20)

    def fake_ask(prompt, what):
        import re

        m = re.search(r": ([A-Z2-9]{6})\n", prompt)
        return m.group(1) if m else "frr1"

    monkeypatch.setattr(tty, "require_tty", lambda what: None)
    monkeypatch.setattr(tty, "ask", fake_ask)
    return {"inv": inv, "pol": pol, "ops": ops, "tools": Tools(inv, pol, ops=ops),
            "inv_path": str(inv_path), "pol_path": str(pol_path), **frr}


def _running(lab) -> str:
    with lab["ops"]._session(lab["inv"].get("frr1")) as conn:
        return conn.send_command("show running-config")


def _approve(lab, pid):
    return main(["-i", lab["inv_path"], "-p", lab["pol_path"], "approve", pid, "--device-timeout", "60"])


def test_read_and_redaction(lab):
    r = lab["tools"].run_show("frr1", "show running-config")
    assert r["ok"] and "router ospf" in r["output"]["text"]
    assert lab["password"] not in json.dumps(r)
    assert lab["tools"].device_facts("frr1")["aliases"] == "none"


def test_apply_and_real_diff(lab):
    before = _running(lab)
    pid = lab["tools"].propose_change(["frr1"], ["ip route 10.60.0.0/24 Null0", "interface lo",
                                                 " description changed by netleash"], "lab apply",
                                      [{"command": "show running-config", "expect": r"10\.60\.0\.0/24"}])["plan_id"]
    assert _approve(lab, pid) == 0
    st = lab["tools"].plan_status(pid)
    assert st["state"] == "applied"
    assert "+ ip route 10.60.0.0/24 Null0" in st["results"][0]["diff"]["text"]
    # put it back for the next tests (human rollback path)
    assert main(["-i", lab["inv_path"], "-p", lab["pol_path"], "rollback", pid]) == 0
    assert cfgdiff.diff(before, _running(lab)) == []


def test_failed_post_check_rolls_back_with_empty_diff(lab):
    """Design test 6: backup vs post-rollback running-config diff is EMPTY."""
    before = _running(lab)
    pid = lab["tools"].propose_change(["frr1"], ["ip route 10.61.0.0/24 Null0", "router ospf",
                                                 " network 10.61.0.0/24 area 0"], "lab rollback",
                                      [{"command": "show running-config", "expect": "will-not-match"}])["plan_id"]
    assert _approve(lab, pid) == 3
    st = lab["tools"].plan_status(pid)
    assert st["state"] == "rolled_back" and st["results"][0]["rollback"] == "ok"
    assert st["results"][0]["rollback_diff"]["text"] == ""
    assert cfgdiff.diff(before, _running(lab)) == []
    backup = Path(PlanStore().state(pid)["backups"]["frr1"]).read_text()
    assert cfgdiff.diff(backup, _running(lab)) == []


def test_config_error_rolls_back(lab):
    before = _running(lab)
    pid = lab["tools"].propose_change(["frr1"], ["ip route 10.62.0.0/24 Null0", "bogus command"],
                                      "lab error")["plan_id"]
    assert _approve(lab, pid) == 3
    assert cfgdiff.diff(before, _running(lab)) == []


def test_ssh_drop_mid_apply_rolls_back(lab):
    """Kill the netops session inside the lab container while the plan is being applied."""
    before = _running(lab)
    lines = ["ip route 10.63.0.0/24 Null0", "interface lo"] + [f" description step {i}" for i in range(40)]
    pid = lab["tools"].propose_change(["frr1"], lines, "lab drop")["plan_id"]
    backups = PlanStore().root.parent / "backups" / "frr1"
    seen = set(backups.glob("*.cfg")) if backups.exists() else set()

    def killer():
        deadline = time.time() + 60
        while time.time() < deadline:
            if backups.exists() and set(backups.glob("*.cfg")) - seen:
                time.sleep(0.5)
                _docker("exec", lab["name"], "pkill", "-KILL", "-u", "netops", check=False)
                return
            time.sleep(0.1)

    threading.Thread(target=killer, daemon=True).start()
    rc = _approve(lab, pid)
    assert rc in (3, 0)  # 0 only if the whole plan landed before the kill
    if rc == 3:
        assert lab["tools"].plan_status(pid)["results"][0]["rollback"] == "ok"
        assert cfgdiff.diff(before, _running(lab)) == []


def test_mgmt_interface_refused(lab):
    pid = lab["tools"].propose_change(["frr1"], ["interface eth0", " description no"], "touch mgmt")["plan_id"]
    assert _approve(lab, pid) == 2
    assert PlanStore().state(pid)["state"] == "proposed"
