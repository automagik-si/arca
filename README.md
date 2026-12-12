<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme/arca-logo-night.svg">
    <img src="assets/readme/arca-logo-day.svg" alt="Arca" width="240">
  </picture>
</p>

<h1 align="center">Be your own cloud.</h1>

<p align="center">
  <strong>Open-source personal distributed compute for your machines and AI agents.</strong><br>
  Single Rust binary. Iroh QUIC P2P mesh. Firecracker microVMs and Incus containers — on Linux hosts you own.
</p>

<p align="center">
  <a href="https://automagik.si/arca/">Website</a> ·
  <a href="docs/QUICKSTART.md">Quickstart</a> ·
  <a href="docs/OPERATING.md">Guide</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="https://github.com/automagik-si/arca/releases">Releases</a>
</p>

---

## Copy to your agent

Paste this into Claude Code, Codex, or any coding agent on a Linux box (or Linux VM on Mac/Windows):

```text
Install Automagik Arca on this Linux machine from https://github.com/automagik-si/arca:
1. Download and inspect https://get.automagik.si/arca, then run `sh install.sh` (add `--install-incus` if Incus is not installed yet).
2. Run `arca status` to verify the node is healthy and connect its local MCP server to my agent.
3. Show me how to enable passkey-approved changes (`arca init --enable-changes`) and pair my other machines (`arca link serve`, then `arca link pair` / `arca link join`).
Show me each command before running anything privileged.
```

## Or install in one line

Linux (`x86_64` and `aarch64`):

```sh
curl -fsSL https://get.automagik.si/arca | sh
```

Watch-only by default — your agents can inspect your fleet immediately without changing anything. Run `arca init --enable-changes` (or pass `--enable-changes` / `--install-incus` to `install.sh`) when you want passkey-approved writes. On macOS or Windows, run a node inside a Linux VM or drive your fleet remotely over MCP.

## Pair your fleet

Start `arca link serve` on the inviting machine before `arca link pair` (when `fleet.enabled: true` is set, `arca serve` owns the link endpoint instead and `arca link serve` is not needed). `arca link join <link>` works both against a running `arca link serve` and standalone; keep `arca link serve` (or `arca serve` with `fleet.enabled`) running on both nodes to maintain the link:

```sh
arca link serve         # keep running on each machine (standalone mode)
arca link pair          # on machine A — prints a one-time pairing link & QR
arca link join <link>   # on machine B — pairs over the Iroh QUIC P2P mesh
arca link peers         # live direct LAN/WAN & relay paths across your fleet
```

## Why Arca

- **Pool the hardware you already own.** Turn desk rigs, Linux boxes, VMs, and bare-metal servers into one private distributed compute fleet.
- **Iroh QUIC P2P mesh (`arca link`).** Direct Iroh QUIC connections with NAT traversal and relay fallback — no open public SSH, no cloud middleman.
- **MCP-native, passkey-approved.** Every node speaks MCP. Agents inspect and propose; mutations wait for your WebAuthn passkey and write an append-only audit journal.
- **MicroVMs, containers & services.** Firecracker microVMs, Incus containers, Postgres, NATS, Omni, Automagik, Cloudflare tunnels, agent workspaces, and ephemeral CI runners from pinned templates.
- **Single Rust binary.** Apache-2.0, zero external control-plane dependency (pre-1.0 active development) — runs on Linux `x86_64` / `aarch64` (`glibc >= 2.34`) or dedicated bare metal with [**Arca OS**](https://github.com/automagik-si/arca-os).

## Part of Automagik

[Automagik](https://github.com/automagik-si/automagik) builds open building blocks for personal superintelligence. Use Arca on its own or together with the rest of the family:

| Project | What it gives you |
|---|---|
| [**Arca OS**](https://github.com/automagik-si/arca-os) | Immutable bare-metal Linux OS for dedicated Arca compute hosts (Firecracker-native Arca OS 2 and IncusOS-based image) |
| [**Automagik**](https://github.com/automagik-si/automagik) | Desktop app & persistent AI agent team — ships as an Arca service template |
| [**Omni**](https://github.com/automagik-si/omni) | Connect WhatsApp, Telegram, Slack, and Discord to your self-hosted agents — ships as an Arca service template |
| [**Genie**](https://github.com/automagik-si/genie) | Structured `/wish` engineering loop (`wish` -> `branch` -> `test` -> `review` -> PR) for your repositories |

Learn more at [automagik.si/arca](https://automagik.si/arca/).

---

<p align="center">
  Apache-2.0 · Self-hosted · <a href="CHANGELOG.md">Changelog</a> · <a href="docs/BUILDING.md">Build from source</a>
</p>

<p align="center">
  <a href="https://weunfold.ai/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/open-intelligence/open-intelligence-badge-ivory.svg"><img src="assets/open-intelligence/open-intelligence-badge-ink.svg" alt="Open Intelligence" width="170" height="32"></picture></a>
</p>
