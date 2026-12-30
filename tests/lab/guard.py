"""Guards for the opt-in FRR lab container (test code only).

Why each guard exists (security ruling 2026-12-30, option 2: one disposable container):
- caps exactly LAB_CAPS, after --cap-drop ALL: FRR's daemons need NET_ADMIN, NET_RAW,
  NET_BIND_SERVICE and SYS_ADMIN at start-up; sshd and FRR need SETUID/SETGID/CHOWN/FOWNER/
  SYS_CHROOT/KILL to drop privileges. Nothing else: no DAC_OVERRIDE, no --privileged, no devices.
- AppArmor profile "docker-default" and no "*=unconfined" security option: with SYS_ADMIN, the
  AppArmor profile is what denies mount and similar escapes; seccomp stays the builtin default.
- no-new-privileges: no setuid binary can gain privileges inside.
- read-only root filesystem + tmpfs only where FRR/sshd write: nothing persists, nothing to plant.
- no mounts other than those tmpfs: the host filesystem is never visible.
- an --internal network and no published ports: the container has no outbound path and nothing
  listens on the host; the test reaches sshd on the bridge IP.
- the per-run canary password is never in the container's environment (`docker inspect` would show
  it): the test writes it into a tmpfs file over `docker exec -i` stdin, and the entrypoint reads
  and deletes it.
- --rm, one container, under the heavy lock, never in CI.
If any check fails, the lab removes the container and stops before any test talks to it.
"""

from __future__ import annotations

LAB_CAPS = ["SETUID", "SETGID", "CHOWN", "FOWNER", "SYS_CHROOT", "KILL",
            "NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "SYS_ADMIN"]
TMPFS = {"/run": "rw,nosuid,nodev,size=16m", "/var/tmp": "rw,nosuid,nodev,size=16m",
         "/var/lib/frr": "rw,nosuid,nodev,size=8m", "/var/log/frr": "rw,nosuid,nodev,size=8m",
         "/etc/frr": "rw,nosuid,nodev,size=1m"}


def run_args(name: str, network: str, image: str) -> list[str]:
    """The only way the lab starts its container."""
    args = ["run", "-d", "--rm", "--name", name, "--network", network,
            "--cap-drop", "ALL"]
    for c in LAB_CAPS:
        args += ["--cap-add", c]
    args += ["--security-opt", "no-new-privileges", "--security-opt", "apparmor=docker-default",
             "--read-only"]
    for path, opts in TMPFS.items():
        args += ["--tmpfs", f"{path}:{opts}"]
    args += ["--pids-limit", "256", "--memory", "512m", "--sysctl", "net.ipv4.ip_forward=1",
             image]
    return args


def _norm_cap(c: str) -> str:
    c = c.upper()
    return c[4:] if c.startswith("CAP_") else c


def check_container(info: dict, network_info: dict) -> list[str]:
    """Return a list of problems (empty = all guards hold). `info` is `docker inspect <container>`[0],
    `network_info` is `docker network inspect <network>`[0]."""
    problems = []
    hc = info.get("HostConfig", {}) or {}
    if info.get("AppArmorProfile") != "docker-default":
        problems.append(f"AppArmor profile is {info.get('AppArmorProfile')!r}, not docker-default")
    sec = hc.get("SecurityOpt") or []
    if not any(s.replace(":", "=") in ("no-new-privileges", "no-new-privileges=true") for s in sec):
        problems.append("no-new-privileges is not set")
    if any("unconfined" in s for s in sec):
        problems.append(f"an unconfined security option is set: {sec}")
    if hc.get("Privileged"):
        problems.append("container is privileged")
    if hc.get("Devices"):
        problems.append("devices are mapped")
    drop = [_norm_cap(c) for c in (hc.get("CapDrop") or [])]
    if drop != ["ALL"]:
        problems.append(f"CapDrop is {drop}, not [ALL]")
    add = sorted(_norm_cap(c) for c in (hc.get("CapAdd") or []))
    if add != sorted(LAB_CAPS):
        problems.append(f"CapAdd is {add}, not exactly {sorted(LAB_CAPS)}")
    if not hc.get("ReadonlyRootfs"):
        problems.append("root filesystem is not read-only")
    if info.get("Mounts") or hc.get("Binds") or hc.get("Mounts"):
        problems.append("there are mounts or binds")
    tmpfs = hc.get("Tmpfs") or {}
    if set(tmpfs) - set(TMPFS):
        problems.append(f"unexpected tmpfs paths {sorted(set(tmpfs) - set(TMPFS))}")
    ports = (info.get("NetworkSettings", {}) or {}).get("Ports") or {}
    if hc.get("PortBindings") or any(v for v in ports.values()):  # {"22/tcp": None} = exposed, not published
        problems.append("ports are published")
    if hc.get("PublishAllPorts"):
        problems.append("publish-all is set")
    mode = hc.get("NetworkMode")
    if mode in ("host", "bridge", "default", None) or mode != network_info.get("Name"):
        problems.append(f"network mode is {mode!r}, not the lab network")
    if not network_info.get("Internal"):
        problems.append("the lab network is not --internal")
    if "host" in (hc.get("PidMode"), hc.get("IpcMode"), hc.get("UTSMode"), hc.get("UsernsMode")):
        problems.append("host pid/ipc/uts namespace in use")
    env = (info.get("Config", {}) or {}).get("Env") or []
    if any("PASSWORD" in e.split("=", 1)[0].upper() for e in env):
        problems.append("a password is in the container environment")
    if not hc.get("AutoRemove"):
        problems.append("--rm (AutoRemove) is not set")
    return problems
