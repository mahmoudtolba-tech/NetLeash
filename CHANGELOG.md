# Changelog

All notable changes to this project are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [3.0.0] - 2027-01-01

A rewrite. The project was called **NetCommander** and is now **NetLeash**: network automation an AI can use but cannot break your network with.
Nothing from the 2.x code is kept, so there is no upgrade path from 2.x: install 3.0.0 fresh.

### Added
- **Read-only by default**, and that is the supported path: the model runs only commands your policy allows, on devices it reaches by inventory *name* (no raw IPs or CIDRs).
- Command policy: shape checks, abbreviation expansion from a fixed table (ambiguous ones refused), per-platform pipe list, a built-in floor no policy can lift (device shells, aliases and schedulers, management plane, boot/erase/reload, copy, configure, ...), then your deny list and your per-role allow-lists. Devices with exec aliases are refused until you review them with `netleash alias-ok`; the acceptance holds only for exactly the list you reviewed. A device whose alias list NetLeash cannot read stays refused until you vouch for it, and that vouch lapses after 7 days.
- `netleash mcp`: a stdio MCP server with the tools `list_devices`, `device_facts`, `run_show`, `run_show_many`, `get_config`, `propose_change`, `plan_status`, `list_plans` and `audit_tail`. There is no tool to approve, apply, roll back, read credentials, reach a raw IP or CIDR, or edit the inventory or policy; a test asserts the exact tool list.
  - Tested to connect from Claude Code and Gemini CLI (in a trusted folder). The README also shows setup lines for Codex (config accepted, no live session) and Antigravity (from its docs, not run).
- Device output is redacted (passwords, secrets, keys, communities, hashes) and returned inside an `untrusted` envelope. That label is defence in depth, not a guarantee.
- **Change plans (EXPERIMENTAL)**: the model can only propose. `netleash approve <plan-id>` in a terminal shows the exact numbered lines, the post-checks and the current (redacted) config, and needs a fresh one-time code. NetLeash then backs up the running config, applies, runs the post-checks and rolls back every device on any error, SSH drop, failed post-check or timeout. A rollback counts only if the running config then equals the backup; otherwise the device is marked `needs-human`.
  - **Tested against a simulated device in CI; not yet proven on a real network OS.** `approve` needs `--experimental-rollback` (inverse-line rollback for Cisco IOS/IOS-XE and FRR) or `--no-rollback`.
  - Plans that could cut NetLeash's own SSH session are refused (management interface, VRF or ACL, vty lines, `ip routing`, default routes, routes covering the address NetLeash connects from).
  - Backups are 0600 files and contain secrets; they are never shown to the model. `netleash backups prune` keeps 30 days.
- Strict host keys: `netleash hostkey pin`, no silent trust on first use.
- Credentials the model never sees: OS keyring (plain-text keyring backends are refused), an environment variable, or ssh-agent. Never a password in the inventory.
- Tamper-evident audit: a hash chain of every tool call and every human step. `netleash audit verify` and `netleash audit head`.
- `netleash ask`: a question loop against a local Ollama model with the same tools, redaction and audit. It talks only to `127.0.0.1` unless `--allow-remote` with an `https://` URL; proxies from the environment and HTTP redirects are not followed. Tested with qwen3:4b (the default model).
- A CI workflow (matrix Python 3.11-3.13) with SHA-pinned actions, read-only permissions and hash-locked dependencies. Tests use a simulated SSH device on 127.0.0.1; an opt-in FRR container lab is not run in CI.
- MIT licence.

### Removed
- The 2.x GUI, profiles, templates, installers, the C++ ping module and the `auth.txt`/`ip.txt`/`commands.txt` sample files.
- Silent acceptance of unknown SSH host keys, the Fernet key stored next to the encrypted profiles, and the unbounded CIDR expansion of 2.x.

[3.0.0]: https://github.com/mahmoudtolba-tech/NetLeash/releases/tag/v3.0.0
