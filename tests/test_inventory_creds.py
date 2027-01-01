import os
import stat

import keyring
import pytest

from netleash import creds
from netleash.errors import ConfigError, CredentialError, UnknownDevice
from netleash.inventory import Inventory, expand_cidr


def inv(**dev):
    base = {"host": "192.0.2.1", "platform": "cisco_ios", "username": "ops"}
    base.update(dev)
    return Inventory.from_dict({"devices": {"r1": base}})


@pytest.mark.parametrize("key", ["password", "secret", "enable_password", "api_token", "ssh_key", "Credential"])
def test_inventory_refuses_secret_keys(key):
    with pytest.raises(ConfigError, match="credential"):
        inv(**{key: "x"})


def test_inventory_refuses_nested_secret_keys():
    with pytest.raises(ConfigError):
        Inventory.from_dict({"devices": {"r1": {"host": "h", "platform": "cisco_ios", "username": "u",
                                                "description": {"password": "x"}}}})


@pytest.mark.parametrize("dev", [
    {"platform": "linux"}, {"host": "-oProxyCommand=x"}, {"host": "a b"}, {"port": 0}, {"port": "22"},
    {"username": ""}, {"auth": "plain:x"}, {"enable": "agent"}, {"role": "a/b"}, {"frob": 1},
])
def test_inventory_validation(dev):
    with pytest.raises(ConfigError):
        inv(**dev)


def test_only_inventory_names_are_targets():
    i = inv()
    assert i.get("r1").host == "192.0.2.1"
    for bad in ("192.0.2.1", "10.0.0.0/8", "../r1", "r1 ", None, 5):
        with pytest.raises(UnknownDevice):
            i.get(bad)


def test_cidr_cap():
    assert len(expand_cidr("10.0.0.0/24")) == 254
    assert expand_cidr("10.0.0.5") == ["10.0.0.5"]
    with pytest.raises(ConfigError):
        expand_cidr("10.0.0.0/23")
    with pytest.raises(ConfigError):
        expand_cidr("10.0.0.0/8")


def test_keyring_role_fallback_and_enable(isolated_state):
    d = inv(role="core", enable="keyring").get("r1")
    isolated_state.set_password("netleash", "role:core", "pw-role")
    isolated_state.set_password("netleash", "role:core:enable", "en-role")
    c = creds.for_device(d)
    assert (c.password, c.enable) == ("pw-role", "en-role")
    isolated_state.set_password("netleash", "device:r1", "pw-dev")
    assert creds.for_device(d).password == "pw-dev"
    assert "pw-dev" not in repr(creds.for_device(d))


def test_env_auth(monkeypatch):
    d = inv(auth="env:NL_PW").get("r1")
    with pytest.raises(CredentialError):
        creds.for_device(d)
    monkeypatch.setenv("NL_PW", "from-env")
    assert creds.for_device(d).password == "from-env"


def test_agent_auth():
    c = creds.for_device(inv(auth="agent").get("r1"))
    assert c.use_agent and c.password is None


def test_plaintext_keyring_backend_refused():
    class PlaintextKeyring(keyring.backend.KeyringBackend):
        priority = 1

        def get_password(self, s, u):
            return "x"

        def set_password(self, s, u, p):
            pass

        def delete_password(self, s, u):
            pass

    PlaintextKeyring.__module__ = "keyrings.alt.file"
    keyring.set_keyring(PlaintextKeyring())
    with pytest.raises(CredentialError, match="not acceptable"):
        creds.for_device(inv().get("r1"))
    with pytest.raises(CredentialError):
        creds.set_secret("device:r1", "x")


def test_set_secret_targets(isolated_state):
    assert creds.set_secret("device:r1", "s1") == "device:r1"
    assert creds.set_secret("role:core", "s2", enable=True) == "role:core:enable"
    for bad in ("r1", "device:../x", "host:r1"):
        with pytest.raises(CredentialError):
            creds.set_secret(bad, "x")


def test_state_dir_private_and_not_in_git(tmp_path, monkeypatch):
    from netleash import paths

    p = paths.known_hosts_path()
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(p.parent).st_mode) == 0o700
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.setenv("NETLEASH_STATE_DIR", str(repo / "state"))
    with pytest.raises(RuntimeError, match="git work tree"):
        paths.state_dir()
