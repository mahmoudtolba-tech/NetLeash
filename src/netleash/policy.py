"""Command policy: what a model (or a human) may send to a device.

Order of checks for every command:
  1. shape: printable ASCII only, length cap, no ';', no '>' / '<', no control characters;
  2. tokenise and normalise abbreviations with the platform table; ambiguous or unknown
     abbreviations are refused, never guessed;
  3. pipes: only the per-platform pipe vocabulary (`| include`, ...);
  4. the hard-coded FLOOR (device shells, aliases/schedulers, management-plane breakers,
     boot/erase...) that no policy file can remove;
  5. the policy's extra `deny` (wins over allow);
  6. the role's allow-list (`read_allow` for run_show, `config_allow` for plan lines),
     matched against the whole normalised command. The allow-list is the boundary;
     the deny list is the backstop.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .errors import ConfigError, PolicyRefused

MAX_COMMAND_LEN = 256

# Platform families.
FAMILY = {
    "cisco_ios": "ios",
    "cisco_xe": "ios",
    "cisco_nxos": "ios",
    "cisco_xr": "ios",
    "arista_eos": "ios",
    "frr": "ios",
    "juniper_junos": "junos",
    "huawei": "huawei",
}

# Keywords we recognise. A lowercase alphabetic token that is a strict prefix of one of
# these (and is not itself one of them) is an abbreviation. Only the explicit, unambiguous
# abbreviations in ABBREV are expanded; every other abbreviation is refused.
VOCAB = {
    "ios": """
        show configure terminal running-config startup-config version interfaces interface ip ipv6
        route brief detail summary neighbors bgp ospf isis protocols vlan vlans mac address-table
        arp cdp lldp inventory clock logging users processes cpu memory environment platform
        access-lists access-list vrf spanning-tree etherchannel port-channel ntp snmp standby
        vrrp hsrp rip mpls ldp all reload erase write delete format boot copy debug undebug crypto
        key zeroize username aaa line vty no default do request system shell start bash guestshell
        tclsh python run alias event manager kron scheduler archive file prompt transport input
        access-class enable secret password community user authentication-key test replace
        configuration ssh exec memory clear end exit hostname description shutdown router network
        neighbor remote-as redistribute static loopback include exclude begin section count
        tech-support history session aliases cli
        address area mask secondary mtu speed duplex encapsulation dot1q switchport mode access trunk
        allowed native passive-interface router-id prefix-list route-map permit deny match set metric
        cost bandwidth unnumbered helper-address nat inside outside name state active priority
        preempt timers hello-interval dead-interval authentication maximum-paths distance
        default-information originate connected subnet le ge seq address-family unicast ipv4 activate
        update-source next-hop-self soft keepalive
    """.split(),
    "junos": """
        show configuration interfaces terse route bgp ospf isis summary neighbor system version
        chassis hardware alarms log arp lldp vlans ethernet-switching extensive detail brief
        request reboot halt power-off zeroize shell start run commit rollback load set delete
        edit file copy rename restart clear scripts op event-options login user authentication
        services ssh match except count display no-more save exec
    """.split(),
    "huawei": """
        display current-configuration saved-configuration version interface brief ip routing-table
        bgp ospf peer vlan arp lldp neighbor device cpu-usage memory-usage alarm logbuffer
        reboot reset delete format startup save system-view undo user-interface aaa local-user
        command-alias include exclude begin count
    """.split(),
}

ABBREV = {
    "ios": {"sh": "show", "sho": "show", "run": "running-config", "runn": "running-config",
            "start": "startup-config", "ver": "version", "br": "brief",
            "inc": "include", "incl": "include", "exc": "exclude", "excl": "exclude",
            "beg": "begin", "sec": "section"},
    "junos": {"sh": "show", "conf": "configuration", "int": "interfaces"},
    "huawei": {"dis": "display", "disp": "display", "cur": "current-configuration",
               "int": "interface", "inc": "include", "exc": "exclude", "beg": "begin"},
}
# Keywords whose remaining words are free text (descriptions, ACL remarks, names): not normalised.
FREE_TEXT_AFTER = {"description", "remark", "name"}
# In IOS "show run" means running-config, but "start" as a first word means a shell.
FIRST_WORD_NO_ABBREV = {"run", "runn", "start"}

PIPE_ALLOW = {
    "ios": {("include",), ("exclude",), ("begin",), ("section",), ("count",)},
    "junos": {("match",), ("except",), ("count",), ("display", "set"), ("no-more",)},
    "huawei": {("include",), ("exclude",), ("begin",), ("count",)},
}

# Hard floor: word sequences refused wherever they start the command (after an optional
# leading `no` / `default` / `undo`), whatever the policy file says. Matching is by prefix
# per token, so abbreviations of these never slip through.
FLOOR = [
    # device shells and interpreters
    "start shell", "run", "bash", "guestshell", "tclsh", "python", "request system shell",
    "shell", "terminal shell",
    # scheduled or aliased execution
    "alias", "cli alias", "command-alias", "event manager", "event-options", "kron", "scheduler",
    "archive", "file prompt", "set system scripts", "set event-options",
    # management plane
    "ip ssh", "ssh", "line vty", "line", "user-interface", "transport input", "access-class", "aaa",
    "username", "local-user", "enable secret", "enable password", "crypto key", "crypto",
    "snmp-server community", "snmp-server user", "ntp authentication-key",
    "set system login", "set system services",
    # boot / erase / destructive / state-changing
    "boot", "reload", "reboot", "erase", "delete", "format", "write erase", "write", "copy",
    "configure replace", "configure", "debug", "undebug", "test", "clear", "reset", "save",
    "request", "commit", "rollback", "load", "rename", "restart", "system-view", "do",
]

READ_DEFAULT = {
    "ios": [r"show( .*)?"],
    "junos": [r"show( .*)?"],
    "huawei": [r"display( .*)?"],
}

_ALLOWED_CHARS = re.compile(r"^[\x20-\x7e]*$")


@dataclass
class Decision:
    allowed: bool
    normalised: str
    rule: str
    reason: str = ""


def _split_words(text: str) -> list[str]:
    return text.split()


def _prefix_match(tokens: list[str], pattern: list[str]) -> bool:
    if len(tokens) < len(pattern):
        return False
    for tok, word in zip(tokens, pattern, strict=False):  # length checked above
        t = tok.lower()
        if word == "*":
            continue
        if not word.startswith(t):
            return False
    return True


def _strip_negation(tokens: list[str]) -> list[str]:
    if tokens and tokens[0].lower() in ("no", "default", "undo"):
        return tokens[1:]
    return tokens


@dataclass
class RolePolicy:
    read_allow: list[re.Pattern] = field(default_factory=list)
    config_allow: list[re.Pattern] = field(default_factory=list)


class Policy:
    def __init__(self, roles: dict[str, dict] | None = None, deny: list[str] | None = None,
                 expose_hosts: bool = False):
        self.raw_roles = roles or {}
        self.deny = [d.split() for d in (deny or [])]
        self.expose_hosts = bool(expose_hosts)
        self._compiled: dict[str, RolePolicy] = {}
        for name, r in self.raw_roles.items():
            self._compiled[name] = RolePolicy(
                read_allow=[self._compile(p) for p in r.get("read_allow", [])],
                config_allow=[self._compile(p) for p in r.get("config_allow", [])],
            )

    @staticmethod
    def _compile(p: str) -> re.Pattern:
        try:
            return re.compile(p, re.IGNORECASE)
        except re.error as e:
            raise ConfigError(f"policy pattern {p!r} is not a valid regex: {e}") from None

    @classmethod
    def load(cls, path: str | Path | None) -> Policy:
        if path is None:
            return cls()
        p = Path(path)
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except FileNotFoundError:
            raise ConfigError(f"policy file not found: {p}") from None
        except yaml.YAMLError as e:
            raise ConfigError(f"policy {p} is not valid YAML: {e}") from None
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data) -> Policy:
        if not isinstance(data, dict):
            raise ConfigError("policy must be a mapping")
        extra = set(data) - {"roles", "deny", "expose_hosts"}
        if extra:
            raise ConfigError(f"policy: unknown top-level keys {sorted(extra)}")
        roles = data.get("roles") or {}
        if not isinstance(roles, dict):
            raise ConfigError("policy: roles must be a mapping")
        for name, r in roles.items():
            if not isinstance(r, dict) or set(r) - {"read_allow", "config_allow"}:
                raise ConfigError(f"policy role {name}: only read_allow and config_allow are allowed")
            for k in ("read_allow", "config_allow"):
                v = r.get(k, [])
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    raise ConfigError(f"policy role {name}: {k} must be a list of strings")
        deny = data.get("deny") or []
        if not isinstance(deny, list) or not all(isinstance(x, str) and x.strip() for x in deny):
            raise ConfigError("policy: deny must be a list of non-empty strings")
        return cls(roles, deny, data.get("expose_hosts", False))

    # ------------------------------------------------------------------ checks
    def normalise(self, command: str, platform: str) -> tuple[list[str], list[list[str]]]:
        """Return (main tokens, pipe segments). Raises PolicyRefused on bad shape."""
        if not isinstance(command, str):
            raise PolicyRefused("command must be a string", "shape")
        if len(command) > MAX_COMMAND_LEN:
            raise PolicyRefused(f"command longer than {MAX_COMMAND_LEN} characters", "shape")
        if not _ALLOWED_CHARS.match(command):
            raise PolicyRefused("command has control or non-ASCII characters", "shape")
        if ";" in command:
            raise PolicyRefused("';' is refused", "shape")
        if "?" in command:
            raise PolicyRefused("'?' (device help) is refused", "shape")
        if ">" in command or "<" in command or "`" in command:
            raise PolicyRefused("redirection characters are refused", "shape")
        if command.strip().startswith(("!", "#")):
            raise PolicyRefused("comments are refused", "shape")
        family = FAMILY.get(platform)
        if family is None:
            raise PolicyRefused(f"unknown platform {platform}", "platform")
        parts = command.split("|")
        main = self._normalise_tokens(_split_words(parts[0]), family, first=True)
        if not main:
            raise PolicyRefused("empty command", "shape")
        pipes = []
        for seg in parts[1:]:
            words = _split_words(seg)
            if not words:
                raise PolicyRefused("empty pipe", "pipe")
            # Only the pipe keyword (and the second word of a two-word pipe such as Junos
            # `display set`) is normalised; the rest is the filter pattern.
            head = self._normalise_tokens(words[:1], family, first=False)
            if head[0] == "display" and len(words) > 1:
                head.append(words[1])
            allowed = PIPE_ALLOW[family]
            if (head[0].lower(),) in allowed:
                pipes.append([head[0].lower(), *words[1:]])
            elif len(head) > 1 and (head[0].lower(), head[1].lower()) in allowed:
                pipes.append([head[0].lower(), head[1].lower(), *words[2:]])
            else:
                raise PolicyRefused(f"pipe '| {words[0]}' is not on the {family} pipe allow-list", "pipe")
        return main, pipes

    def _normalise_tokens(self, words: list[str], family: str, first: bool) -> list[str]:
        vocab = VOCAB[family]
        abbrev = ABBREV[family]
        out = []
        for i, w in enumerate(words):
            if out and out[-1] in FREE_TEXT_AFTER:
                out.extend(words[i:])  # free text: kept exactly as written
                break
            lw = w.lower()
            if lw in abbrev and not (first and i == 0 and lw in FIRST_WORD_NO_ABBREV):
                out.append(abbrev[lw])
                continue
            if lw in vocab:
                out.append(lw)
                continue
            if re.fullmatch(r"[a-z-]+", lw):
                cands = [v for v in vocab if v.startswith(lw)]
                if cands:
                    raise PolicyRefused(
                        f"abbreviation '{w}' is ambiguous or unknown here (could be {', '.join(sorted(cands)[:4])}); "
                        "type the full keyword", "abbreviation")
            out.append(w)
        return out

    def _floor_or_deny(self, tokens: list[str]) -> str | None:
        stripped = _strip_negation(tokens)
        for pat in FLOOR:
            pw = pat.split()
            if _prefix_match(stripped, pw) or _prefix_match(tokens, pw):
                return f"floor:{pat}"
        for pw in self.deny:
            if _prefix_match(stripped, [w.lower() for w in pw]) or _prefix_match(tokens, [w.lower() for w in pw]):
                return "deny:" + " ".join(pw)
        return None

    def role(self, role: str) -> RolePolicy:
        return self._compiled.get(role) or self._compiled.get("default") or RolePolicy()

    def check_read(self, command: str, platform: str, role: str) -> Decision:
        """Decide a read-only command for run_show. Raises PolicyRefused, returns Decision."""
        main, pipes = self.normalise(command, platform)
        hit = self._floor_or_deny(main)
        if hit:
            raise PolicyRefused(f"command hits {hit}", hit)
        normalised = " ".join(main + [t for seg in pipes for t in (["|"] + seg)])
        rp = self.role(role)
        patterns = rp.read_allow or [re.compile(p, re.IGNORECASE) for p in READ_DEFAULT[FAMILY[platform]]]
        main_text = " ".join(main)
        for p in patterns:
            if p.fullmatch(main_text):
                return Decision(True, normalised, f"read_allow:{p.pattern}")
        raise PolicyRefused(f"'{main_text}' is not on the read allow-list for role {role}", "read_allow")

    def check_config_line(self, line: str, platform: str, role: str) -> Decision:
        """Decide one config line for a change plan (used by plans in S2)."""
        main, pipes = self.normalise(line, platform)
        if pipes:
            raise PolicyRefused("pipes are not allowed in config lines", "pipe")
        hit = self._floor_or_deny(main)
        if hit:
            raise PolicyRefused(f"line hits {hit}", hit)
        text = " ".join(main)
        for p in self.role(role).config_allow:
            if p.fullmatch(text):
                return Decision(True, text, f"config_allow:{p.pattern}")
        raise PolicyRefused(f"'{text}' is not on the config allow-list for role {role}", "config_allow")
