"""Docker-free tests of the FRR lab guard logic (runs in CI)."""

import copy
import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("lab_guard", Path(__file__).parent / "lab" / "guard.py")
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

NET = {"Name": "netleash-lab", "Internal": True}
GOOD = {
    "AppArmorProfile": "docker-default",
    "Config": {"Env": ["PATH=/usr/sbin:/usr/bin"]},
    "Mounts": [],
    "NetworkSettings": {"Ports": {"22/tcp": None}},
    "HostConfig": {
        "SecurityOpt": ["no-new-privileges", "apparmor=docker-default"],
        "Privileged": False, "Devices": [], "CapDrop": ["ALL"],
        "CapAdd": ["CAP_" + c for c in guard.LAB_CAPS], "ReadonlyRootfs": True,
        "Binds": None, "Mounts": None, "Tmpfs": {p: o for p, o in guard.TMPFS.items()},
        "PortBindings": {}, "PublishAllPorts": False, "NetworkMode": "netleash-lab",
        "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": "", "AutoRemove": True,
    },
}


def test_good_container_passes():
    assert guard.check_container(GOOD, NET) == []


def _bad(path, value):
    info = copy.deepcopy(GOOD)
    d = info
    for k in path[:-1]:
        d = d[k]
    d[path[-1]] = value
    return info


@pytest.mark.parametrize("path,value,expect", [
    (("AppArmorProfile",), "unconfined", "AppArmor"),
    (("HostConfig", "SecurityOpt"), ["apparmor=docker-default"], "no-new-privileges"),
    (("HostConfig", "SecurityOpt"), ["no-new-privileges", "seccomp=unconfined"], "unconfined"),
    (("HostConfig", "Privileged"), True, "privileged"),
    (("HostConfig", "Devices"), [{"PathOnHost": "/dev/kmsg"}], "devices"),
    (("HostConfig", "CapDrop"), [], "CapDrop"),
    (("HostConfig", "CapAdd"), ["CAP_" + c for c in guard.LAB_CAPS] + ["CAP_DAC_OVERRIDE"], "CapAdd"),
    (("HostConfig", "CapAdd"), ["SYS_ADMIN"], "CapAdd"),
    (("HostConfig", "ReadonlyRootfs"), False, "read-only"),
    (("Mounts",), [{"Type": "bind", "Source": "/", "Destination": "/host"}], "mounts"),
    (("HostConfig", "Binds"), ["/:/host"], "mounts"),
    (("HostConfig", "Tmpfs"), {"/root": ""}, "tmpfs"),
    (("HostConfig", "PortBindings"), {"22/tcp": [{"HostIp": "127.0.0.1", "HostPort": "2222"}]}, "published"),
    (("NetworkSettings", "Ports"), {"22/tcp": [{"HostIp": "0.0.0.0", "HostPort": "2222"}]}, "published"),
    (("HostConfig", "NetworkMode"), "host", "network mode"),
    (("HostConfig", "NetworkMode"), "bridge", "network mode"),
    (("HostConfig", "PidMode"), "host", "host pid"),
    (("HostConfig", "AutoRemove"), False, "--rm"),
    (("Config", "Env"), ["PATH=/x", "LAB_PASSWORD=CANARY"], "password"),
])
def test_each_guard_fails_closed(path, value, expect):
    problems = guard.check_container(_bad(path, value), NET)
    assert problems and any(expect in p for p in problems), problems


def test_network_must_be_internal():
    assert any("internal" in p for p in guard.check_container(GOOD, {"Name": "netleash-lab", "Internal": False}))


def test_run_args_are_the_guarded_shape():
    a = guard.run_args("n", "netleash-lab", "img")
    assert a[:3] == ["run", "-d", "--rm"] and "--read-only" in a and "--privileged" not in a
    assert "-p" not in a and "-v" not in a and "--mount" not in a and "--device" not in a
    caps = [a[i + 1] for i, x in enumerate(a) if x == "--cap-add"]
    assert caps == guard.LAB_CAPS and a[a.index("--cap-drop") + 1] == "ALL"
    assert "no-new-privileges" in a and "apparmor=docker-default" in a
    assert "-e" not in a and not any("PASSWORD" in x for x in a)
