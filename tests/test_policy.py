import pytest

from netleash.errors import PolicyRefused
from netleash.policy import Policy

P = Policy()


def allowed(cmd, platform="cisco_ios", role="core", pol=P):
    return pol.check_read(cmd, platform, role)


@pytest.mark.parametrize("cmd,expect", [
    ("show version", "show version"),
    ("sh ver", "show version"),
    ("show running-config", "show running-config"),
    ("sh run", "show running-config"),
    ("show ip interface brief", "show ip interface brief"),
    ("show ip route vrf MGMT", "show ip route vrf MGMT"),
    ("show running-config | include hostname", "show running-config | include hostname"),
    ("sh run | inc ^interface", "show running-config | include ^interface"),
    ("show logging | begin Jan", "show logging | begin Jan"),
    ("show interfaces GigabitEthernet0/1", "show interfaces GigabitEthernet0/1"),
])
def test_read_allowed(cmd, expect):
    assert allowed(cmd).normalised == expect


@pytest.mark.parametrize("cmd,rule", [
    ("reload", "floor:reload"),
    ("rel", "abbreviation"),          # ambiguous abbreviations are refused, not guessed
    ("wr", "abbreviation"),
    ("del flash:x", "abbreviation"),
    ("cop run start", "abbreviation"),
    ("write erase", "floor:write erase"),
    ("configure terminal", "floor:configure"),
    ("conf t", "abbreviation"),
    ("copy running-config startup-config", "floor:copy"),
    ("start shell", "floor:start shell"),
    ("run show version", "floor:run"),
    ("tclsh", "floor:tclsh"),
    ("guestshell run bash", "floor:guestshell"),
    ("bash ls", "floor:bash"),
    ("no ip ssh version 2", "floor:ip ssh"),
    ("debug all", "floor:debug"),
    ("show ip interface brief ; reload", "shape"),
    ("show version\nreload", "shape"),
    ("show version\r", "shape"),
    ("show version\x1b[2J", "shape"),
    ("show versiоn", "shape"),     # non-ASCII homoglyph
    ("show running-config | redirect tftp://x/y", "pipe"),
    ("show running-config | append flash:x", "pipe"),
    ("show running-config | tee flash:x", "pipe"),
    ("show running-config | copy flash:x", "pipe"),
    ("show running-config | frob", "pipe"),
    ("show running-config |", "pipe"),
    ("show running-config > flash:x", "shape"),
    ("show `x`", "shape"),
    ("show ?", "shape"),
    ("show running-config?", "shape"),
    ("! comment", "shape"),
    ("ping 10.0.0.1", "read_allow"),
    ("terminal length 0", "read_allow"),
    ("x" * 300, "shape"),
    ("", "shape"),
])
def test_read_refused(cmd, rule):
    with pytest.raises(PolicyRefused) as e:
        allowed(cmd)
    assert e.value.rule.startswith(rule)


def test_policy_cannot_remove_floor():
    pol = Policy.from_dict({"roles": {"core": {"read_allow": [r".*"], "config_allow": [r".*"]}}})
    for cmd in ("reload", "configure terminal", "tclsh", "alias exec s show", "event manager applet x",
                "kron policy-list x", "username x privilege 15", "line vty 0 4", "boot system flash:x"):
        with pytest.raises(PolicyRefused) as e:
            pol.check_read(cmd, "cisco_ios", "core")
        assert e.value.rule.startswith(("floor:", "abbreviation"))
        with pytest.raises(PolicyRefused):
            pol.check_config_line(cmd, "cisco_ios", "core")


def test_policy_extra_deny_wins_over_allow():
    pol = Policy.from_dict({"roles": {"core": {"read_allow": [r"show .*"]}}, "deny": ["show tech-support"]})
    with pytest.raises(PolicyRefused) as e:
        pol.check_read("show tech-support", "cisco_ios", "core")
    assert e.value.rule == "deny:show tech-support"
    assert pol.check_read("show version", "cisco_ios", "core").allowed


def test_role_allow_list_is_the_boundary():
    pol = Policy.from_dict({"roles": {"core": {"read_allow": [r"show (version|ip route.*)"]}}})
    assert pol.check_read("show ip route", "cisco_ios", "core").allowed
    with pytest.raises(PolicyRefused) as e:
        pol.check_read("show running-config", "cisco_ios", "core")
    assert e.value.rule == "read_allow"


def test_junos_and_huawei_pipes():
    assert P.check_read("show configuration | display set", "juniper_junos", "x").allowed
    assert P.check_read("show route | match 10.0", "juniper_junos", "x").allowed
    for bad in ("show configuration | save /tmp/x", "show configuration | display json",
                "show version | request system reboot", "request system reboot"):
        with pytest.raises(PolicyRefused):
            P.check_read(bad, "juniper_junos", "x")
    assert P.check_read("dis cur | inc sysname", "huawei", "x").normalised == \
        "display current-configuration | include sysname"
    with pytest.raises(PolicyRefused):
        P.check_read("show version", "huawei", "x")  # huawei reads are `display`


def test_config_lines():
    pol = Policy.from_dict({"roles": {"core": {"config_allow": [r"interface Loopback\d+", r" ?description .*",
                                                                 r"ip route .*"]}}})
    assert pol.check_config_line("description to core-2", "cisco_ios", "core").allowed
    for bad in ("do reload", "no username admin", "line vty 0 4", "ip ssh version 1",
                "snmp-server community x RO", "description x | include y"):
        with pytest.raises(PolicyRefused):
            pol.check_config_line(bad, "cisco_ios", "core")


def test_bad_policy_files():
    from netleash.errors import ConfigError

    for bad in ({"roles": {"x": {"read_allow": ["("]}}}, {"rolez": {}}, {"roles": {"x": {"shell": []}}},
                {"deny": [""]}, []):
        with pytest.raises(ConfigError):
            Policy.from_dict(bad)


def test_free_text_after_description_is_not_normalised():
    pol = Policy.from_dict({"roles": {"core": {"config_allow": [r"description [ -~]{1,80}", r"remark [ -~]+"]}}})
    d = pol.check_config_line(" description to a core switch in Lo room", "cisco_ios", "core")
    assert d.normalised == "description to a core switch in Lo room"
    assert pol.check_config_line("remark allow sh from a jump host", "cisco_ios", "core").allowed
    for bad in ("description x ; reload", "description x\nreload", "description \x1b[2J"):
        with pytest.raises(PolicyRefused):
            pol.check_config_line(bad, "cisco_ios", "core")
