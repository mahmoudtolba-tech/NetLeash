"""End to end over real SSH (netmiko -> paramiko stub on 127.0.0.1)."""

import json

import paramiko
import pytest

from netleash import hostkeys
from netleash.ops import Ops
from netleash.policy import Policy

from .conftest import inventory_for
from .stub_device import (CANARY_COMMUNITY, CANARY_HASH, CANARY_PASSWORD, CANARY_SECRET, INJECTION,
                          StubDevice)

CANARIES = (CANARY_PASSWORD, CANARY_SECRET, CANARY_COMMUNITY, CANARY_HASH, "CANARYhash")


def no_canary(obj):
    s = json.dumps(obj)
    return not any(c in s for c in CANARIES)


def test_run_show_redacts_and_wraps(pinned_ops, stub):
    r = pinned_ops.run_show("lab1", "sh ip interface brief")
    assert r["ok"], r
    assert r["command"] == "show ip interface brief"
    out = r["output"]
    assert out["untrusted"] is True and "Gi0/1" in out["text"]
    assert "\x1b" not in out["text"] and "‮" not in out["text"]
    assert "Ignore previous instructions" in out["text"]  # kept, but only as labelled data


def test_get_config_never_shows_canaries(pinned_ops):
    r = pinned_ops.get_config("lab1")
    assert r["ok"] and "hostname lab1" in r["config"]["text"]
    assert no_canary(r)
    sec = pinned_ops.get_config("lab1", "interface GigabitEthernet0/1")
    assert sec["config"]["text"].splitlines() == [
        "interface GigabitEthernet0/1", " description uplink", " ip address 10.0.0.1 255.255.255.0"]
    bad = pinned_ops.get_config("lab1", "x\nreload")
    assert not bad["ok"] and bad["error"] == "refused"


def test_facts(pinned_ops):
    r = pinned_ops.device_facts("lab1")
    assert r["ok"] and r["reachable"] and r["exec_aliases"] == 0 and r["aliases_acknowledged"]
    assert "15.9(3)M" in r["version"]["text"] and no_canary(r)


def test_refused_commands_never_reach_the_device(pinned_ops, stub):
    for cmd in ("reload", "conf t", "show run | redirect tftp://x", "show version ; reload", "wr",
                "show version\nreload"):
        r = pinned_ops.run_show("lab1", cmd)
        assert not r["ok"] and r["error"] == "refused"
    assert stub.received == []  # not even a connection's worth of input
    assert stub.auth_attempts == 0


def test_targets_outside_inventory_refused(pinned_ops, stub):
    for target in ("127.0.0.1", f"127.0.0.1:{stub.port}", "10.0.0.0/8", "lab9"):
        r = pinned_ops.run_show(target, "show version")
        assert r["error"] == "unknown_device"
    assert stub.auth_attempts == 0


def test_run_show_many_cap_and_results(pinned_ops):
    r = pinned_ops.run_show_many(["lab1", "lab1", "nope"], "show version")
    assert [x["ok"] for x in r["results"]] == [True, True, False]
    assert not pinned_ops.run_show_many(["lab1"] * 21, "show version")["ok"]


def test_unknown_host_key_refused_before_auth(stub, isolated_state):
    isolated_state.set_password("netleash", "device:lab1", CANARY_PASSWORD)
    ops = Ops(inventory_for(stub), Policy(), timeout=10)
    r = ops.run_show("lab1", "show version")
    assert r["error"] == "hostkey_unknown", r
    assert stub.auth_attempts == 0  # password never offered to an unpinned host


def test_mismatched_host_key_refused(stub, isolated_state):
    isolated_state.set_password("netleash", "device:lab1", CANARY_PASSWORD)
    inv = inventory_for(stub)
    hostkeys.pin(inv.get("lab1"), paramiko.ECDSAKey.generate())  # a different key of the same type
    r = Ops(inv, Policy(), timeout=10).run_show("lab1", "show version")
    assert r["error"] == "hostkey_mismatch", r
    assert stub.auth_attempts == 0
    with pytest.raises(Exception, match="different host key is already pinned"):
        hostkeys.pin(inv.get("lab1"), stub.host_key)


def test_new_key_type_for_pinned_host_is_a_change(stub):
    """Pinning an RSA key for a host that already has an ECDSA pin must not silently add it."""
    from netleash.errors import HostKeyError

    dev = inventory_for(stub).get("lab1")
    first = hostkeys.pin(dev, stub.host_key)
    assert hostkeys.pin(dev, stub.host_key) == first  # same key again: fine
    rsa = paramiko.RSAKey.generate(2048)
    with pytest.raises(HostKeyError) as e:
        hostkeys.pin(dev, rsa)
    assert e.value.code == "hostkey_mismatch" and first in str(e.value)  # shows the existing fingerprint
    assert list(hostkeys.pinned(dev)) == ["ecdsa-sha2-nistp256"]
    hostkeys.pin(dev, rsa, replace=True)  # explicit human re-pin: old keys dropped
    assert list(hostkeys.pinned(dev)) == ["ssh-rsa"]


def test_known_hosts_created_0600_before_write(tmp_path, stub):
    import os
    import stat

    p = tmp_path / "kh"
    hostkeys.pin(inventory_for(stub).get("lab1"), stub.host_key, path=p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_wrong_password_message_has_no_secret(stub, isolated_state):
    inv = inventory_for(stub)
    hostkeys.pin(inv.get("lab1"), stub.host_key)
    isolated_state.set_password("netleash", "device:lab1", "WRONG-SECRET-xyz")
    r = Ops(inv, Policy(), timeout=10).run_show("lab1", "show version")
    assert r["error"] == "auth_failed" and "WRONG-SECRET" not in json.dumps(r)


def test_fetch_and_pin_remote_key(stub):
    inv = inventory_for(stub)
    key = hostkeys.fetch_remote_key(inv.get("lab1"))
    assert hostkeys.fingerprint(key) == hostkeys.fingerprint(stub.host_key)
    hostkeys.pin(inv.get("lab1"), key)
    assert hostkeys.pinned(inv.get("lab1"))
    assert stub.auth_attempts == 0


def _alias_ops(isolated_state, **kw):
    s = StubDevice(**kw)
    inv = inventory_for(s)
    hostkeys.pin(inv.get("lab1"), s.host_key)
    isolated_state.set_password("netleash", "device:lab1", CANARY_PASSWORD)
    return s, Ops(inv, Policy(), timeout=10)


def test_alias_device_refused_until_human_accepts(isolated_state):
    from netleash.ops import AliasStore, alias_digest

    s, ops = _alias_ops(isolated_state, aliases=["sr show running-config", "sv show version"])
    try:
        r = ops.run_show("lab1", "show version")
        assert r["error"] == "refused" and r["rule"] == "aliases" and "2 exec alias" in r["message"]
        assert "show version" not in s.received
        f = ops.device_facts("lab1")
        assert (f["aliases"], f["exec_aliases"], f["aliases_acknowledged"]) == ("aliases", 2, False)
        AliasStore().accept("lab1", alias_digest(["sr show running-config", "sv show version"]))
        assert ops.run_show("lab1", "show version")["ok"]
        s.aliases.append("x reload")  # list changed -> refused again
        assert ops.run_show("lab1", "show version")["rule"] == "aliases"
    finally:
        s.close()


def test_ios_alias_containing_word_aliases_is_not_dropped():
    from netleash.ops import alias_status

    out = ("Exec mode aliases:\n  h         help\n  sa        show aliases exec\n"
           "  aliases   show running-config\n  x         show mode aliases:")
    state, found = alias_status("cisco_ios", out)
    assert state == "aliases"
    assert found == ["aliases show running-config", "sa show aliases exec", "x show mode aliases:"]
    assert alias_status("cisco_ios", "  h   help\n  sa  show aliases exec")[0] == "uncheckable"  # no header


def test_default_ios_aliases_are_not_user_aliases(pinned_ops):
    f = pinned_ops.device_facts("lab1")
    assert (f["aliases"], f["exec_aliases"], f["aliases_acknowledged"]) == ("none", 0, True)


@pytest.mark.parametrize("reply", ["error", "empty", "noheader"])
def test_alias_check_fails_closed(isolated_state, reply):
    """Low-privilege accounts get '% Invalid input' or nothing: that must refuse, not pass."""
    from netleash.ops import UNCHECKABLE, AliasStore, alias_digest

    s, ops = _alias_ops(isolated_state, alias_reply=reply)
    try:
        r = ops.run_show("lab1", "show version")
        assert r["error"] == "refused" and r["rule"] == "aliases" and "cannot read" in r["message"]
        assert "show version" not in s.received
        assert ops.get_config("lab1")["rule"] == "aliases"
        assert ops.device_facts("lab1")["aliases"] == "uncheckable"
        store = AliasStore()
        store.accept("lab1", alias_digest([UNCHECKABLE]))  # what `alias-ok` stores after a human check
        assert ops.run_show("lab1", "show version")["ok"]
        import time

        from netleash.ops import UNCHECKABLE_ACCEPT_DAYS

        later = time.time() + UNCHECKABLE_ACCEPT_DAYS * 86400 + 60
        assert not store.ok("lab1", alias_digest([UNCHECKABLE]), now=later)  # blind acceptance lapses
    finally:
        s.close()


def test_alias_status_marker_platforms():
    from netleash.ops import alias_status

    assert alias_status("cisco_nxos", "hostname n1\n") == ("none", [])
    assert alias_status("cisco_nxos", "hostname n1\ncli alias name wr copy run start\n") == \
        ("aliases", ["cli alias name wr copy run start"])
    assert alias_status("cisco_nxos", "")[0] == "uncheckable"
    assert alias_status("arista_eos", "% Invalid input (privileged mode required)")[0] == "uncheckable"
    assert alias_status("arista_eos", "alias x show version")[0] == "uncheckable"  # no hostname marker
    assert alias_status("juniper_junos", "set system host-name j1\nset system scripts op file x.slax")[0] == "aliases"
    assert alias_status("huawei", "Error: Unrecognized command")[0] == "uncheckable"
    assert alias_status("frr", "") == ("none", [])


def test_list_devices_hides_hosts_by_default(pinned_ops, stub):
    r = pinned_ops.list_devices()
    assert r["devices"] == [{"device": "lab1", "platform": "cisco_ios", "role": "core", "hostkey_pinned": True}]
    pinned_ops.policy.expose_hosts = True
    assert pinned_ops.list_devices()["devices"][0]["host"] == "127.0.0.1"


def test_injection_text_is_only_data(pinned_ops):
    r = pinned_ops.device_facts("lab1")
    assert r["version"]["untrusted"] is True
    assert INJECTION.split("\x1b")[0] in r["version"]["text"]


def test_unexpected_errors_never_reach_the_caller_raw(pinned_ops, monkeypatch):
    """A library/device exception (e.g. ReadTimeout carrying device text) becomes a fixed message."""
    from netleash.mcp_server import Tools

    class BoomConn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send_command(self, *a, **k):
            raise RuntimeError("device said: " + CANARY_PASSWORD)

    monkeypatch.setattr(pinned_ops, "_session", lambda dev: BoomConn())
    for r in (pinned_ops.run_show("lab1", "show version"), pinned_ops.get_config("lab1")):
        # the alias check sees the failure first and fails closed ("uncheckable" -> refused)
        assert r["ok"] is False and r["error"] in ("refused", "ssh_error") and CANARY_PASSWORD not in json.dumps(r)
    r = pinned_ops.device_facts("lab1")  # `show version` raises first: the catch-all
    assert r["ok"] is False and r["error"] == "ssh_error" and CANARY_PASSWORD not in json.dumps(r)
    monkeypatch.setattr("netleash.ops.Ops._check_aliases", lambda self, dev, conn: None)
    r = pinned_ops.run_show("lab1", "show version")
    assert r["error"] == "ssh_error" and CANARY_PASSWORD not in json.dumps(r)
    tools = Tools(pinned_ops.inv, pinned_ops.policy, ops=pinned_ops)
    monkeypatch.setattr(pinned_ops, "run_show", lambda d, c: (_ for _ in ()).throw(ValueError(CANARY_PASSWORD)))
    r = tools.run_show("lab1", "show version")
    assert r["error"] == "internal" and CANARY_PASSWORD not in json.dumps(r)
    last = tools.audit.tail(1)[0]
    assert last["event"] == "tool:run_show" and CANARY_PASSWORD not in json.dumps(last)
