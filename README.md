# NetLeash

**Network automation an AI can use but cannot break your network with.**

> **Status: 3.0 in development (formerly NetCommander).** This branch is being rebuilt in slices.
> What exists today is the read-only core (slice 1). The MCP server, change plans with human
> approval, backup/rollback, the audit log and the quickstarts for Claude Code, Codex and a local
> model arrive in the next slices. Until then this README only describes what is built and tested.

## What works now (slice 1)

- **Inventory by name** (`netleash.yaml`). Tools address devices only by inventory name, never by
  raw IP or CIDR. The loader **refuses any key that looks like a credential**.
- **Credentials** from the OS keyring (`netleash creds set device:<name>`), an `env:VAR` reference,
  or ssh-agent. Never in files, never in output. A plain-text keyring backend is refused.
- **Strict host keys.** NetLeash keeps its own `known_hosts` and rejects unknown or changed keys
  *before* any password is offered. A human pins a key with `netleash hostkey pin <device>`.
- **Policy-checked read commands** (`netleash show <device> "<command>"`):
  - only printable ASCII; `;`, redirection characters and control characters are refused;
  - abbreviations are normalised from a fixed table, and ambiguous ones are refused, never guessed;
  - pipes only from a per-platform list (`| include/exclude/begin/section/count`, Junos `| match`,
    `| display set`);
  - a built-in floor that no policy file can lift (device shells, aliases and schedulers,
    management-plane commands, boot/erase/reload/copy/configure, ...);
  - an optional `policy.yaml` per role: the allow-list is the boundary, the deny list is the backstop;
  - devices with exec aliases defined are refused until a human reviews them (`netleash alias-ok`);
    the acceptance is bound to the exact alias list. If the account cannot read the alias list at all
    (an error or empty reply, common for low-privilege accounts), the device is refused too; a human
    may vouch for it with `alias-ok`, and that acceptance lapses after 7 days.
- **Redaction.** Passwords, secrets, keys, SNMP communities and hashes are masked in all device
  output, including `netleash config`.
- **Untrusted-data envelope.** Device output is returned as
  `{"untrusted": true, "source": ..., "text": ...}`, with control characters escaped and a 64 KiB cap.
  This is a label for defence in depth, not a guarantee against prompt injection.
- **Terminal-safe printing.** Device text printed to your terminal cannot carry escape sequences.

## Try it (slice 1)

```bash
pip install .            # Python 3.10+
cat > netleash.yaml <<'YAML'
devices:
  r1:
    host: 192.0.2.10
    platform: cisco_ios     # cisco_ios/xe/nxos/xr, arista_eos, juniper_junos, huawei, frr
    role: core
    username: netops
    auth: keyring           # keyring | env:VARNAME | agent
YAML
netleash hostkey pin r1               # check the fingerprint against the device console
netleash creds set device:r1          # stored in your OS keyring
netleash check r1 "sh run | inc hostname"   # dry policy check, no connection
netleash show r1 "show ip interface brief"
netleash config r1 --section "interface GigabitEthernet0/1"
```

## Honest limits

- Platform support is through [Netmiko](https://github.com/ktbyers/netmiko). Slice 1 is tested against
  an IOS-like test server; other platforms are untested until the lab slice.
- If an AI also has an unrestricted shell as your OS user, no tool running as that user can fully
  stop it from acting like you. The human-only steps are meant for MCP-only clients; the full
  guidance comes with the MCP slice.

## Development

```bash
pip install --require-hashes --no-deps -r requirements/ci.lock && pip install --no-deps --no-build-isolation .
ruff check src tests && pytest -q
```

Tests run against a local paramiko test server on 127.0.0.1; nothing touches a real device.

## Licence

MIT, see [LICENSE](LICENSE).
