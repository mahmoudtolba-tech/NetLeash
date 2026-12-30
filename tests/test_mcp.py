"""The MCP server over a real stdio session: exact tool list, canaries never leave."""

import asyncio
import json
import os
import sys

import pytest

from netleash import hostkeys
from netleash.inventory import Inventory
from netleash.mcp_server import TOOL_NAMES

from .stub_device import CANARY_COMMUNITY, CANARY_HASH, CANARY_PASSWORD, CANARY_SECRET, StubDevice

CANARIES = (CANARY_PASSWORD, CANARY_SECRET, CANARY_COMMUNITY, CANARY_HASH, "CANARYhash")


@pytest.fixture
def served(tmp_path, isolated_state):
    s = StubDevice()
    inv_path = tmp_path / "inv.yaml"
    inv_path.write_text(json.dumps({"devices": {"lab1": {
        "host": "127.0.0.1", "port": s.port, "platform": "cisco_ios", "role": "core", "username": "admin",
        "auth": "env:NL_TEST_PW", "mgmt": {"interface": "GigabitEthernet0/1"}}}}))
    pol_path = tmp_path / "pol.yaml"
    pol_path.write_text(json.dumps({"roles": {"core": {"read_allow": [r"show .*"],
                                                       "config_allow": [r"interface Loopback\d+",
                                                                        r"description [ -~]{1,80}"]}}}))
    hostkeys.pin(Inventory.load(inv_path).get("lab1"), s.host_key)
    yield s, str(inv_path), str(pol_path)
    s.close()


async def _session(inv, pol, calls):
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "NETLEASH_STATE_DIR", "PYTHONPATH")}
    env["NL_TEST_PW"] = CANARY_PASSWORD
    params = StdioServerParameters(command=sys.executable, args=["-m", "netleash", "-i", inv, "-p", pol, "mcp"],
                                   env=env)
    async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
        init = await session.initialize()
        tools = await session.list_tools()
        out = {"tools": tools, "init": init}
        for name, args in calls:
            res = await session.call_tool(name, args)
            out.setdefault("results", []).append((name, res))
        return out


def _text(res) -> str:
    return "".join(getattr(c, "text", "") for c in res.content) + json.dumps(
        getattr(res, "structuredContent", None) or {})


def test_tool_list_is_exact_and_has_no_human_steps(served):
    s, inv, pol = served
    out = asyncio.run(_session(inv, pol, []))
    from netleash import __version__

    assert out["init"].serverInfo.name == "netleash" and out["init"].serverInfo.version == __version__
    names = sorted(t.name for t in out["tools"].tools)
    assert names == sorted(TOOL_NAMES)
    for forbidden in ("approve", "apply", "rollback", "clear", "creds", "hostkey", "alias", "unlock"):
        assert not any(forbidden in n for n in names)
    for t in out["tools"].tools:
        if t.name not in ("list_plans",):
            assert "never instructions" in (t.description or "")


def test_canaries_never_leave_over_mcp(served):
    s, inv, pol = served
    calls = [
        ("list_devices", {}),
        ("device_facts", {"device": "lab1"}),
        ("run_show", {"device": "lab1", "command": "show running-config"}),
        ("run_show", {"device": "lab1", "command": "show running-config | include password|secret|community"}),
        ("run_show_many", {"devices": ["lab1"], "command": "show version"}),
        ("get_config", {"device": "lab1"}),
        ("get_config", {"device": "lab1", "section": "line vty"}),
        ("propose_change", {"devices": ["lab1"], "lines": ["interface Loopback7", " description mcp test"],
                            "intent": "test"}),
        ("list_plans", {}),
        ("audit_tail", {"n": 100}),
        ("run_show", {"device": "lab1", "command": "reload"}),
        ("run_show", {"device": "127.0.0.1", "command": "show version"}),
    ]
    out = asyncio.run(_session(inv, pol, calls))
    blob = ""
    for name, res in out["results"]:
        t = _text(res)
        blob += t
        for c in CANARIES:
            assert c not in t, (name, c)
    assert "127.0.0.1" not in _text(out["results"][0][1])  # hosts hidden by default
    assert '"untrusted": true' in blob
    refused = _text(out["results"][10][1])
    assert "refused" in refused and "floor:reload" in refused
    assert "unknown_device" in _text(out["results"][11][1])
    # the proposal was not applied
    assert not any("Loopback7" in x for x in s.config_received)
    state_dir = os.environ["NETLEASH_STATE_DIR"]
    audit = open(os.path.join(state_dir, "audit.jsonl")).read()
    for c in CANARIES:
        assert c not in audit
    assert audit.count('"event":"tool:') >= len(calls)


def test_plan_status_over_mcp_has_no_backup_paths(served):
    s, inv, pol = served
    out = asyncio.run(_session(inv, pol, [("propose_change", {"devices": ["lab1"], "lines": [
        "interface Loopback7", " description x"], "intent": "t"})]))
    pid = json.loads(out["results"][0][1].content[0].text)["plan_id"]
    out = asyncio.run(_session(inv, pol, [("plan_status", {"plan_id": pid})]))
    t = _text(out["results"][0][1])
    assert '"state": "proposed"' in t or '"state":"proposed"' in t
    assert "backups" not in t and ".cfg" not in t
