from __future__ import annotations

import keyring
import keyring.backend
import pytest

from netleash.inventory import Inventory
from netleash.policy import Policy

from .stub_device import CANARY_PASSWORD, StubDevice


class MemoryKeyring(keyring.backend.KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        self.store.pop((service, username), None)


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setenv("NETLEASH_STATE_DIR", str(state))
    kr = MemoryKeyring()
    keyring.set_keyring(kr)
    yield kr


@pytest.fixture
def stub():
    s = StubDevice()
    yield s
    s.close()


def inventory_for(*stubs: StubDevice, platform: str = "cisco_ios") -> Inventory:
    devs = {}
    for i, s in enumerate(stubs, 1):
        devs[f"lab{i}"] = {"host": "127.0.0.1", "port": s.port, "platform": platform, "role": "core",
                           "username": "admin", "auth": "keyring"}
    return Inventory.from_dict({"devices": devs})


@pytest.fixture
def pinned_ops(stub, isolated_state):
    """Ops on one stub device with its host key pinned and its password in the (memory) keyring."""
    from netleash import hostkeys
    from netleash.ops import Ops

    inv = inventory_for(stub)
    hostkeys.pin(inv.get("lab1"), stub.host_key)
    isolated_state.set_password("netleash", "device:lab1", CANARY_PASSWORD)
    return Ops(inv, Policy(), timeout=10)
