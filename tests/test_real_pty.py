"""The human steps on a REAL pseudo-terminal (no mocks of tty.ask/require_tty): `hostkey pin` and
a full `approve` with the code typed back, the way a person does it."""

import json
import os
import pty
import re
import select
import sys
import time

import pytest

from .stub_device import CANARY_PASSWORD, StubDevice

pytestmark = pytest.mark.skipif(not hasattr(pty, "fork"), reason="needs a POSIX pty")


def _run_on_pty(argv, env, answer, timeout=90.0):
    """Run `python -m netleash <argv>` on a new pty; `answer(output_so_far)` returns text to type or None."""
    pid, fd = pty.fork()
    if pid == 0:  # child
        os.execve(sys.executable, [sys.executable, "-m", "netleash", *argv], env)
    out = b""
    sent = set()
    deadline = time.time() + timeout
    status = None
    try:
        while time.time() < deadline:
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                out += data
                reply = answer(out.decode(errors="replace"), sent)
                if reply is not None:
                    os.write(fd, reply.encode())
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:
                status = st
                # drain what is left
                while select.select([fd], [], [], 0.2)[0]:
                    try:
                        data = os.read(fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    out += data
                break
    finally:
        if status is None:
            os.kill(pid, 9)
            _, status = os.waitpid(pid, 0)
        os.close(fd)
    return os.waitstatus_to_exitcode(status), out.decode(errors="replace")


@pytest.fixture
def pty_lab(tmp_path):
    s = StubDevice()
    inv = tmp_path / "inv.yaml"
    inv.write_text(json.dumps({"devices": {"lab1": {
        "host": "127.0.0.1", "port": s.port, "platform": "cisco_ios", "role": "core", "username": "admin",
        "auth": "env:NL_PTY_PW", "mgmt": {"interface": "GigabitEthernet0/1"}}}}))
    pol = tmp_path / "pol.yaml"
    pol.write_text(json.dumps({"roles": {"core": {"read_allow": [r"show .*"],
                                                  "config_allow": [r"interface Loopback\d+",
                                                                   r"description [ -~]{1,80}"]}}}))
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "PYTHONPATH", "NETLEASH_STATE_DIR")}
    env.update({"NL_PTY_PW": CANARY_PASSWORD, "TERM": "dumb"})
    yield s, str(inv), str(pol), env
    s.close()


def _say_yes(text, sent):
    if "Type 'yes'" in text and "yes" not in sent:
        sent.add("yes")
        return "yes\n"
    return None


def test_hostkey_pin_on_a_real_terminal(pty_lab):
    s, inv, pol, env = pty_lab
    rc, out = _run_on_pty(["-i", inv, "hostkey", "pin", "lab1"], env, _say_yes)
    assert rc == 0, out
    assert "pinned" in out and "Traceback" not in out


def test_approve_on_a_real_terminal(pty_lab):
    s, inv, pol, env = pty_lab
    rc, out = _run_on_pty(["-i", inv, "hostkey", "pin", "lab1"], env, _say_yes)
    assert rc == 0, out
    from netleash.inventory import Inventory
    from netleash.mcp_server import Tools
    from netleash.policy import Policy

    r = Tools(Inventory.load(inv), Policy.load(pol)).propose_change(
        ["lab1"], ["interface Loopback5", " description from a real pty"], "pty test")
    assert r["ok"], r

    def answer(text, sent):
        m = re.search(r"Type this code to confirm \(approve plan \w+\): ([A-Z2-9]{6})", text)
        if m and m.group(1) not in sent:
            sent.add(m.group(1))
            return m.group(1) + "\n"
        return None

    rc, out = _run_on_pty(["-i", inv, "-p", pol, "approve", r["plan_id"], "--experimental-rollback",
                           "--device-timeout", "30"], env, answer)
    assert rc == 0, out
    assert "Traceback" not in out and f"plan {r['plan_id']}: applied" in out
    assert "description from a real pty" in s.config_received
