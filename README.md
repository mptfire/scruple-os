# ScrupleOS

![ScrupleOS Hero Banner](scruple_os/static/assets/og-banner.png)

Watch-only Scruple (XSL / ℈) mining fleet, chain, rich-list and wallet telemetry dashboard for **local machines**, **Docker**, **Umbrel**, **Start9**, and **VPS** deployments with hardened Nostr authentication (NIP-07 + opt-in vendored NIP-46 QR/Bunker).

## Key Properties

- **Zero-custody & read-only:** Never reads wallet files, mnemonics, SQIsign secret keys, passphrases, or node RPC cookies on the dashboard server. Watch-only balances and 24-block coinbase maturity countdowns come strictly from read-only node RPC queries computed locally.
- **Deploy anywhere:** Runs locally on `127.0.0.1:8787` with zero external dependencies, or behind TLS on Umbrel, Start9, Docker, or a VPS with fail-closed Nostr NIP-98 authentication and signed per-rig HTTPS telemetry ingest.
- **Purple mineral branding:** Full mineral-cut purple branding kit (`assets/brand/`, `scruple_os/static/brand.css`, PWA icons, SVG logo, auth badge) with zero external CDNs.
- **No C-extension lock-in:** Uses `coincurve` when installed and ships a built-in pure-Python BIP-340 Schnorr verifier fallback.

## Quickstart

**Try it offline in one command** (synthetic data, no node, no config, loopback only):

```bash
pipx install scruple-os
scruple-os demo            # http://127.0.0.1:8790/
```

`scruple-os demo` generates 7 days of synthetic fleet telemetry and serves the full dashboard on loopback with zero network access. Screenshots below are all from demo mode.

> **Nostr-authenticated servers:** install the optional fast BIP-340 backend with `pipx install "scruple-os[server]"` (pulls `coincurve`; a pure-Python BIP-340 fallback works without it, but the C backend is recommended for public VPS/Nostr logins).

| Mining | Skyline |
|---|---|
| ![Mining](assets/screenshots/mining.png) | ![Skyline](assets/screenshots/skyline.png) |
| **Field** | **Rich List** |
| ![Field](assets/screenshots/field.png) | ![Rich List](assets/screenshots/richlist.png) |
| **Chain Overview** | |
| ![Chain](assets/screenshots/chain.png) | |

Or clone the repository:

```bash
git clone https://github.com/mptfire/scruple-os.git
cd scruple-os
```

- **Local PC (Linux — same box as Scruple node):**
  ```bash
  ./install.sh --with-systemd
  ./.venv/bin/scruple-os init --non-interactive --target local --transport local --watch-address xsl1:... --pool-miner-api
  ./.venv/bin/scruple-os collect --once --config scruple-os.toml
  ./.venv/bin/scruple-os serve --config scruple-os.toml
  ```
- **Local PC (Windows PowerShell — standalone or push to Umbrel/Start9/VPS):**
  ```powershell
  .\install.ps1
  .\.venv\Scripts\scruple-os init --non-interactive --target local --transport local --watch-address xsl1:... --pool-miner-api
  .\.venv\Scripts\scruple-os collect --watch 60 --config scruple-os.toml
  # In a second terminal:
  .\.venv\Scripts\scruple-os serve --config scruple-os.toml
  ```
  *(Pass `--push-url https://<dashboard>/api/v1/ingest --push-token-file <rig.token>` to push this Windows rig's hardware + node stats to an Umbrel/Start9/VPS server.)*
- **Pool-only (any OS, no local hardware sensors):**
  ```bash
  ./.venv/bin/scruple-os init --non-interactive --target local --transport pool-only --rig-id pool-fleet --watch-address xsl1:...
  ./.venv/bin/scruple-os collect --watch 60 --config scruple-os.toml &
  ./.venv/bin/scruple-os serve --config scruple-os.toml
  ```

Open `http://127.0.0.1:8787/` (use **Settings** to manage watch-only wallets, optional local Scruple node RPC, pool tracking, schedule/Watts, and sanitized logs).

## Platform & Mode Matrix

| Feature | Linux (`local` / `ssh`) | Windows (`local`) | macOS (`local`) | Pool-Only (`pool-only`, any OS) | Umbrel / Start9 / VPS (Server) |
|---|---|---|---|---|---|
| Pool workers (pool stats API, H/s, shares, uptime, diff) | Yes (opt-in) | Yes (opt-in) | Yes (opt-in) | Yes | Yes (from pushed rigs) |
| Watch-only balance, UTXOs & 24-block maturity | Local node `.cookie` RPC | Local node `.cookie` RPC (`%APPDATA%\scruple`) | Local node `.cookie` RPC | Optional local node `.cookie` RPC | Computed on rig before push (`.cookie` never leaves rig) |
| CPU model, RAM & load | `/proc/cpuinfo`, `/proc/meminfo` | WMI / CIM (`Win32_Processor`, `Win32_OperatingSystem`) | `sysctl`, `os.getloadavg()` | — | From pushed host rigs |
| CPU temps & package watts | `hwmon` + `intel-rapl` (or `rated_tdp_watts`) | LibreHardwareMonitor / OpenHardwareMonitor WMI (or ACPI / `rated_tdp_watts`) | `rated_tdp_watts` only | — | From pushed host rigs |
| Hugepages, governor & systemd logs | Yes (`journalctl --user`, disabled on VPS) | Process status only (`scruple*`) | — | — | Scrubbed on `vps` (`/api/v1/logs` disabled) |

## AI Agent / Automated Setup

Ask your AI coding agent to read and execute [`AGENT_SETUP.md`](AGENT_SETUP.md) for step-by-step playbooks across **Local Node**, **Pool-Only**, **LAN SSH**, **Docker / UmbrelOS / Start9**, and **Public VPS** deployments with zero-custody guardrails.

## Deployment Targets

- **Local (`127.0.0.1:8787`):** `./install.sh --with-systemd` + `scruple-os init`
- **Docker:** `docker compose up -d` (named volume, non-root `1000:1000`, `read_only`, `cap_drop: ALL`) — see `.env.example` for local-loopback vs Nostr-LAN presets; prebuilt image `ghcr.io/mptfire/scruple-os:1.0.0`
- **Umbrel:** native app kit (`deploy/umbrel/`) or Portainer DinD stack (`deploy/umbrel/docker-compose.portainer-dind.yml`, pulls ghcr image)
- **UmbrelOS:** [`deploy/umbrel/`](deploy/umbrel/README.md)
- **Start9 (StartOS):** planned — not yet supported
- **VPS (Caddy + TLS, root domain or subpath):** [`deploy/vps/`](deploy/vps/README.md) — `docker compose -f deploy/vps/docker-compose.yml up -d`, host publish 127.0.0.1 only

## Lockout Recovery

```bash
scruple-os allowlist list --config scruple-os.toml
scruple-os allowlist add npub1... --config scruple-os.toml
```

## Documentation & Brand Kit

- HTTP & Ingest API reference: [`API.md`](API.md)
- Security invariants: [`SECURITY.md`](SECURITY.md)
- Purple branding kit & tokens: [`brand/BRAND.md`](brand/BRAND.md)
