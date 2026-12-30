import subprocess
import sys
import zipfile
from pathlib import Path

import yaml

from netleash.cli import main

ROOT = Path(__file__).resolve().parent.parent


def write_inv(tmp_path, port=22):
    p = tmp_path / "inv.yaml"
    p.write_text(yaml.safe_dump({"devices": {"lab1": {"host": "127.0.0.1", "port": port, "platform": "cisco_ios",
                                                       "role": "core", "username": "admin", "auth": "keyring"}}}))
    return str(p)


def run_cli(*args, env_extra=None, stdin=subprocess.DEVNULL):
    import os

    env = dict(os.environ)
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-m", "netleash", *args], capture_output=True, text=True,
                          stdin=stdin, env=env, timeout=60)


def test_human_steps_refuse_without_tty(tmp_path):
    inv = write_inv(tmp_path)
    env = {"NETLEASH_STATE_DIR": str(tmp_path / "st")}
    for args in (["creds", "set", "device:lab1"], ["alias-ok", "lab1"]):
        r = run_cli("-i", inv, *args, env_extra=env)
        # creds set checks the keyring backend first; either refusal is fine, a prompt is not
        assert r.returncode == 2 and ("no_tty" in r.stderr or "[credentials]" in r.stderr), r.stderr


def test_creds_set_refuses_bad_backend_before_asking(monkeypatch, tmp_path):
    import keyring

    from netleash import tty
    from netleash.errors import CredentialError

    class PlaintextKeyring(keyring.backend.KeyringBackend):
        priority = 1

        def get_password(self, s, u):
            return None

        def set_password(self, s, u, p):
            raise AssertionError("must not store")

        def delete_password(self, s, u):
            pass

    PlaintextKeyring.__module__ = "keyrings.alt.file"
    keyring.set_keyring(PlaintextKeyring())
    asked = []
    monkeypatch.setattr(tty, "require_tty", lambda what: None)
    monkeypatch.setattr(tty, "ask_secret", lambda p, w: asked.append(p) or "x")
    assert main(["-i", write_inv(tmp_path), "creds", "set", "device:lab1"]) == 2
    assert asked == []  # refused before any secret was typed
    assert CredentialError


def test_hostkey_pin_without_tty_or_fingerprint_refuses(tmp_path, stub):
    inv = write_inv(tmp_path, stub.port)
    r = run_cli("-i", inv, "hostkey", "pin", "lab1", env_extra={"NETLEASH_STATE_DIR": str(tmp_path / "st")})
    assert r.returncode == 2 and "no_tty" in r.stderr
    r = run_cli("-i", inv, "hostkey", "pin", "lab1", "--fingerprint", "SHA256:wrong",
                env_extra={"NETLEASH_STATE_DIR": str(tmp_path / "st")})
    assert r.returncode == 2 and "does NOT match" in r.stderr


def test_check_is_dry(tmp_path, capsys):
    inv = write_inv(tmp_path)
    assert main(["-i", inv, "check", "lab1", "sh run | inc hostname"]) == 0
    assert "show running-config | include hostname" in capsys.readouterr().out
    assert main(["-i", inv, "check", "lab1", "reload"]) == 2


def test_inventory_init_capped(capsys):
    assert main(["inventory", "init", "--range", "10.0.0.0/30", "--platform", "frr", "--username", "u"]) == 0
    out = yaml.safe_load(capsys.readouterr().out)
    assert list(out["devices"]) == ["dev-1", "dev-2"]
    assert main(["inventory", "init", "--range", "10.0.0.0/16", "--platform", "frr", "--username", "u"]) == 2


def test_cli_show_prints_safely(tmp_path, stub, isolated_state, capsys):
    from netleash import hostkeys
    from netleash.inventory import Inventory

    from .stub_device import CANARY_PASSWORD

    inv = write_inv(tmp_path, stub.port)
    hostkeys.pin(Inventory.load(inv).get("lab1"), stub.host_key)
    isolated_state.set_password("netleash", "device:lab1", CANARY_PASSWORD)
    assert main(["-i", inv, "show", "lab1", "show ip interface brief"]) == 0
    out = capsys.readouterr().out
    assert "Gi0/1" in out and "\x1b" not in out and "\\x1b" in out
    assert main(["-i", inv, "config", "lab1"]) == 0
    assert CANARY_PASSWORD not in capsys.readouterr().out


def test_no_legacy_or_secret_files_in_repo_or_wheel(tmp_path):
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    if tracked:
        for bad in ("auth.txt", "ip.txt", "commands.txt", "App.py"):
            assert bad not in tracked
        assert not [f for f in tracked if f.endswith((".pem", ".key"))]
    r = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-w",
                        str(tmp_path), str(ROOT)], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        import pytest

        pytest.skip("wheel build tooling not available: " + r.stderr[-200:])
    whl = next(tmp_path.glob("netleash-*.whl"))
    names = zipfile.ZipFile(whl).namelist()
    assert not [n for n in names if (n.endswith((".txt", ".pem", ".key", ".cfg")) and ".dist-info/" not in n)
                or "tests/" in n
                or "CANARY" in n], names


def test_examples_load():
    from netleash.inventory import Inventory
    from netleash.policy import Policy

    inv = Inventory.load(ROOT / "examples" / "netleash.yaml")
    pol = Policy.load(ROOT / "examples" / "policy.yaml")
    assert pol.check_read("show ip interface brief", "cisco_ios", inv.get("core-1").role).allowed
    assert pol.check_config_line("ip route 10.1.0.0/24 Null0", "frr", "edge").allowed
