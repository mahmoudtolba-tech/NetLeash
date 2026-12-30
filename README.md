# NetLeash

**Network automation an AI can use but cannot break your network with.**

Connect Claude Code, Codex, Gemini CLI, Antigravity or a local model to your routers and
switches. NetLeash is built around the safety of that connection:

- **Read-only by default**, and that is the supported path: the model runs only commands your policy
  allows, by device *name*.
- **Changes are plans only a human can approve, in a terminal.** The model can propose; it has no
  tool to approve, apply or roll back.
- **Backup and automatic rollback** for changes. Change and rollback are **EXPERIMENTAL: tested
  against a simulated device in CI; not yet proven on a real network OS** (see
  [What is proven](#what-is-proven-and-what-is-not)).
- **A hash-chained, tamper-evident audit log** of every tool call and every human step.
- **Strict host keys** and **credentials the model never sees** (OS keyring, env var or ssh-agent).
- Works across [Netmiko](https://github.com/ktbyers/netmiko) platforms for reading, and with a
  local model through Ollama.

> Formerly *NetCommander*. Version 3.0 is a rewrite; the old GUI and scripts are gone.

See [Related work](#related-work) for close neighbours.

## 60-second quickstart

```bash
pipx install netleash        # after the PyPI release; until then: pipx install . (from a clone)

cat > netleash.yaml <<'YAML'
devices:
  core-1:
    host: 192.0.2.10
    platform: cisco_ios        # cisco_ios/xe/nxos/xr, arista_eos, juniper_junos, huawei, frr
    role: core
    username: netops
    auth: keyring              # keyring | env:VARNAME | agent   (never a password in this file)
    mgmt: {interface: GigabitEthernet0/0}   # what carries SSH; plans may never touch it
YAML

netleash hostkey pin core-1          # compare the fingerprint with the device console
netleash creds set device:core-1     # stored in your OS keyring
netleash show core-1 "show ip interface brief"
```

No OS keyring (a headless server or container)? NetLeash refuses plain-text keyring backends, so
use `auth: env:NETLEASH_PW_CORE1` in the inventory and export that variable in the shell that runs
NetLeash, or `auth: agent` with ssh-agent.

Which clients were checked for 3.0 (qa, 2026-12-30): **RAN, connects** = installed and the
client reported NetLeash connected; **config** = the client accepted the config, no live session;
**docs only** = config written from the client's documentation, not run.

### Claude Code: RAN, connects

```bash
claude mcp add netleash -- netleash -i /abs/path/netleash.yaml -p /abs/path/policy.yaml mcp
```

Recommended `.claude/settings.json` (this **reduces accidental use**; it is not protection, see
[Honest limits](#honest-limits)):

```json
{
  "permissions": {
    "deny": ["Bash(netleash approve:*)", "Bash(netleash rollback:*)", "Bash(netleash clear:*)",
             "Bash(netleash hostkey:*)", "Bash(netleash creds:*)", "Bash(netleash alias-ok:*)"]
  }
}
```

### Codex: config (`~/.codex/config.toml`)

```toml
[mcp_servers.netleash]
command = "netleash"
args = ["-i", "/abs/path/netleash.yaml", "-p", "/abs/path/policy.yaml", "mcp"]
```

### Gemini CLI: RAN, connects (`~/.gemini/settings.json`)

```json
{ "mcpServers": { "netleash": { "command": "netleash",
    "args": ["-i", "/abs/path/netleash.yaml", "-p", "/abs/path/policy.yaml", "mcp"] } } }
```

Gemini CLI only starts MCP servers in a **trusted folder**; in an untrusted one NetLeash shows as
"Disabled".

### Antigravity: docs only

The same `mcpServers` block goes in `~/.gemini/config/mcp_config.json` (Manage MCP Servers, then
View raw config).

### A local model (Ollama), no MCP client needed: RAN (qwen3:4b)

```bash
ollama pull qwen3:4b
netleash ask "Which interfaces on core-1 are down?"
```

`ask` calls the same tools with the same redaction and audit. It talks only to `127.0.0.1` unless
you pass `--allow-remote` with an `https://` URL (the API key, if any, comes from
`NETLEASH_MODEL_API_KEY`).

## How a change works (EXPERIMENTAL)

> Tested against a simulated device in CI; not yet proven on a real network OS. Try it on lab gear first.

1. The model calls `propose_change` with config lines (indented lines belong to the line above),
   an intent and optional post-checks such as `{"command": "show ip route", "expect": "10\\.9\\.9\\.0"}`.
   Every line is checked against the policy. Nothing is sent to a device.
2. You run `netleash approve <plan-id>` in a terminal. It reads the plan once, checks its hash and
   shows the exact numbered lines, the post-checks, the current (redacted) config they touch, and
   the model's description last, labelled "not checked". You type a fresh 6-character code shown
   only there (valid 2 minutes, 3 tries).
3. NetLeash backs up the running config, applies the lines, runs the post-checks and shows the
   real diff. Any error, SSH drop, failed post-check or timeout rolls back that device and every
   device already done. A rollback counts only if the running config then **equals the backup**;
   otherwise the device is marked `needs-human` and gets no new plans until `netleash clear`.

Backups are 0600 files under `~/.local/state/netleash/backups` and **contain secrets**; they are
never shown to the model. `netleash backups prune` keeps 30 days. NetLeash does not save the
running config to startup; you do that when you are happy.

## What the model can and cannot do

| MCP tool | What it does |
|---|---|
| `list_devices` | names, platform, role, host key pinned (no IPs unless the policy says `expose_hosts: true`) |
| `device_facts` | TCP reachability, redacted version, alias status |
| `run_show`, `run_show_many` | policy-checked read commands, output redacted and wrapped as untrusted data |
| `get_config` | redacted running config, optionally one section |
| `propose_change`, `plan_status`, `list_plans` | plans and their results |
| `audit_tail` | the last audit entries |

**There is no tool** to approve, apply, roll back, read credentials, reach a raw IP or CIDR, or
edit the inventory or policy. A test asserts the exact tool list.

### The command policy

Order: shape checks (printable ASCII only; `;`, `?`, redirection and control characters refused)
→ abbreviations expanded from a fixed table, ambiguous ones refused → pipes only from a per-platform
list (`| include/exclude/begin/section/count`, Junos `| match`, `| display set`) → a **built-in floor
no policy can lift** (device shells, aliases and schedulers, management-plane, boot/erase/reload,
copy, configure, ...) → your `deny` list → your per-role allow-lists. The allow-list is the
boundary; the deny list is the backstop. A device with exec aliases is refused until you review
them (`netleash alias-ok`). Plans that could cut NetLeash's own SSH session are refused: the
management interface, VRF or ACL, any vty, `ip routing` on/off, default routes, and routes whose
prefix contains the address NetLeash connects from (set `mgmt: {out_of_band: true}` only if devices
are reached over a separate management network that no plan's routes can affect).

```yaml
# policy.yaml
roles:
  core:
    read_allow:   ['show (version|ip route.*|ip interface brief|interfaces.*|running-config.*)']
    config_allow: ['interface Loopback\d+', 'description [ -~]{1,80}']
deny: ['show tech-support']
```

## What is proven, and what is not

- **Read-only mode is the default and the supported path.** It is tested against a simulated
  IOS-style device (a test SSH server).
- **Change and rollback are EXPERIMENTAL: tested against a simulated device in CI; not yet proven
  on a real network OS.** On that simulated device the running config after rollback equals the
  backup. `approve` therefore needs `--experimental-rollback` (inverse-line rollback for Cisco
  IOS/IOS-XE and FRR) or, on any platform, `--no-rollback`.
- Change plans support IOS-style CLIs (IOS, FRR) in 3.0. Reading works for the listed platforms,
  but tests cover a simulated IOS device only.
- Prompt-injection text in device output is returned inside an `untrusted` envelope. That is a
  label for defence in depth, **not a guarantee**.

## Honest limits

- **If an AI also has an unrestricted shell as your OS user** (Claude Code's Bash, Codex exec), no
  tool running as that user can fully stop it from acting like you: it can open its own terminal
  and read the approval code. The deny rules above only reduce accidental use (`env`, `sh -c`, or
  `python -m` get round them). **The strong setup is an MCP client profile with no shell tool.**
- The audit log is tamper-*evident*, not tamper-proof: anyone with your account can rewrite the
  whole chain. `netleash audit head` prints the head hash so you can note it elsewhere;
  `netleash audit verify` checks the chain.
- A low-privilege account that cannot read a device's alias list makes that device refused until
  you vouch for it with `alias-ok`; that acceptance lapses after 7 days.
- The management guard judges routes by the address NetLeash connects **from**. Behind NAT the
  device may see another address; routes to that one are not caught. If NetLeash cannot read its
  own address, every route change is refused.
- Redaction masks lines after words like `password`, `secret`, `key`, `community` and hashes; it errs
  wide and may hide harmless text.

## Related work

Described from each project's own README, as of our survey on 2026-12-30:

- [rustjunosmcp](https://github.com/mechubsec/rustjunosmcp): Junos only; read-only by default,
  per-device allow and deny lists, human approval the model cannot give itself, automatic rollback
  through Junos `commit confirmed`, strict host keys. If you only run Junos, look at it.
- [netmiko_mcp](https://github.com/ktbyers/netmiko_mcp) (by Netmiko's author): read-only by default,
  global allow and deny lists.
- [cisco-pyats-mcp-network-automation](https://github.com/CiscoDevNet/cisco-pyats-mcp-network-automation)
  (Cisco DevNet): read-only by default, global allow and deny lists, strict host keys.
- [junos-mcp-server](https://github.com/Juniper/junos-mcp-server) (Juniper): an MCP server for Junos devices.

## Development

```bash
pip install --require-hashes --no-deps -r requirements/ci.lock && pip install --no-deps --no-build-isolation .
ruff check src tests && pytest -q
pytest -m lab -q     # FRR container lab (see below), not run in CI
```

Tests use a simulated SSH device on 127.0.0.1; nothing touches a real network. The FRR container lab
(`-m lab`, opt-in) needs SYS_ADMIN for FRR's daemons; run it at your own choice (see `tests/test_lab_frr.py`).

## Licence

MIT, see [LICENSE](https://github.com/mahmoudtolba-tech/NetLeash/blob/main/LICENSE).
