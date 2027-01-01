"""Error types. Messages never contain credentials."""

from __future__ import annotations


class NetLeashError(Exception):
    """Base error. `code` is a short stable word a client can act on."""

    code = "error"

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        if code:
            self.code = code


class ConfigError(NetLeashError):
    code = "config"


class PolicyRefused(NetLeashError):
    code = "refused"

    def __init__(self, message: str, rule: str):
        super().__init__(message)
        self.rule = rule


class UnknownDevice(NetLeashError):
    code = "unknown_device"


class HostKeyError(NetLeashError):
    code = "hostkey"


class CredentialError(NetLeashError):
    code = "credentials"


class DeviceError(NetLeashError):
    code = "device"
