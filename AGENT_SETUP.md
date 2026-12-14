# ScrupleOS AI Agent Deployment Guide

Autonomous installation and configuration runbook for AI coding agents deploying **ScrupleOS** on behalf of a Scruple (XSL) miner.

---

## 1. Hard Agent Safety Rules (Never Violate)

1. **Zero Custody:** Never read, copy, log, transmit, or reference `wallet.json`, recovery seeds, SQIsign secret keys, spending passphrases, or Nostr private keys (`nsec1...`). Accept only public `xsl1:` / Bech32m `xsl1p...` payout addresses and public Nostr `npub1...` / 64-char hex pubkeys.
2. **Protect Node RPC `.cookie` Secrets:**
   - Keep the Scruple node JSON-RPC bound strictly to `127.0.0.1:18332`.
   - Never copy `.cookie` onto a remote dashboard, VPS, or another machine. On remote SSH collectors (`transport = "ssh"`), ScrupleOS runs a read-only query directly on the rig so `.cookie` never leaves the rig.
3. **Fail Closed on Exposure:** Never bind to `0.0.0.0` or deploy to Umbrel, Start9, or a VPS without `auth.mode = "nostr"` and a verified `allowed_npubs` list (unless the user explicitly confirms LAN-only `unsafe_lan_no_auth = true`).
4. **File Permissions & Git Hygiene:** Enforce `chmod 600` on `scruple-os.toml` and per-rig token files. Never commit `scruple-os.toml`, `*.token`, or `data/` logs.
5. **Read-Only Dashboard Guarantees:** ScrupleOS never issues mining control, wallet spend, or OS write commands to miners or nodes. Do not add mutating RPC calls or privilege escalation.
6. **External Pool API Privacy Trade-Off:** `pool_miner_api_enabled` is `false` by default in `scruple-os.example.toml` for solo-only privacy. Enabling it polls `https://scruple.eu/api/v1/miner/<YOUR_XSL_ADDRESS>` every 60 seconds, which links the collector's polling IP (home or VPS) to that payout address on `scruple.eu`.
7. **No Third-Party Explorer APIs:** On-chain balances, UTXOs, and coinbase maturity come strictly from the user's own Scruple node RPC (`127.0.0.1:18332` + local `.cookie`). Without a node, ScrupleOS simply shows less information (pool stats only) — never query external explorer APIs for balances or UTXOs.

---

## Platform & Mode Capability Matrix

| Capability | Linux (`local` / `ssh`) | Windows (`local`) | macOS (`local`) | `pool-only` (any OS) | Umbrel / Start9 / VPS (`server` + ingest) |
|---|---|---|---|---|---|
| Zero-custody pool workers (`scruple.eu`) | Yes | Yes | Yes | Yes | Yes |
| Local node RPC (`.cookie` watch-only UTXOs) | `~/scruple/mainnet-data`, `~/.local/share/scruple`, `~/.scruple` | `%APPDATA%\scruple`, `%LOCALAPPDATA%\scruple` | `~/Library/Application Support/scruple`, `~/.scruple` | Optional (`rpc_url` in Settings) | Run on rig; `.cookie` stays on rig |
| CPU model, MHz, RAM & load | Yes | Yes (WMI/CIM, stdlib fallback) | Yes (`sysctl`, stdlib) | No | Received from each pushing rig |
| CPU temps & live power (W / kWh) | `hwmon` + RAPL | LibreHardwareMonitor / OpenHardwareMonitor (else ACPI / `rated_tdp_watts`) | `rated_tdp_watts` estimate | `rated_tdp_watts` estimate (kWh/d only) | Received from each pushing rig |
| Hugepages, CPU governor & `systemd` logs | Yes | — | — | — | Scrubbed/disabled on `vps` |

---

## 2. Pre-Flight Questions (Ask the User First)

Before installing or generating config, ask the user only what is unknown:

1. **Deployment target:** Where should the dashboard run?
   - `local` (desktop/workstation), `ssh` (LAN dashboard polling a remote rig), `pool-only` (no Linux node/SSH — Windows/Mac/Linux pool workers only), `docker` / `umbrel` / `start9` (self-hosted appliance), or `vps` (public HTTPS server).
2. **Mining setup:** Are they solo mining on their own Scruple node (`scruple-node` at `127.0.0.1:18332`), pool mining on `scruple.eu`, or both?
3. **Watch-only Scruple wallet address(es):** Public `xsl1:...` or `xsl1p...` address(es) for balance/maturity tracking and pool worker discovery.
4. **Remote auth identity (required for non-loopback targets):** Their Nostr public key (`npub1...`) and target dashboard URL (e.g. `https://dash.example/scruple`).
5. **Optional hardware metadata:** Rated package/rig Watts (only if RAPL power sensors are unavailable) and optional mining window hours (omit for 24/7).

---

## 3. Playbook 1 — Local PC / Same Box as Scruple Node (`transport = "local"`)

Use when the dashboard or push collector runs directly on the user's **Linux**, **Windows**, or **macOS** machine hosting `scruple-miner` and/or `scruple-node`.

- **Linux:**
```bash
./install.sh --with-systemd
./.venv/bin/scruple-os init --non-interactive \
  --target local \
  --transport local \
  --rig-id <RIG_ID> \
  --watch-address <YOUR_XSL_ADDRESS> \
  --pool-miner-api
./.venv/bin/scruple-os check-config --config scruple-os.toml
```

- **Windows (PowerShell, zero extra dependencies):** `scruple-os collect` automatically uses built-in Windows WMI/CIM (CPU model, clock, load, RAM, scrubbed `scruple*` process status, plus LibreHardwareMonitor/OpenHardwareMonitor temp & wattage when running) and auto-detects `%APPDATA%\scruple\.cookie`:
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -e .
.\.venv\Scripts\scruple-os init --non-interactive --target local --transport local --rig-id <WIN_RIG_ID> --watch-address <YOUR_XSL_ADDRESS> --pool-miner-api
.\.venv\Scripts\scruple-os collect --watch 60 --config scruple-os.toml
```
*(To push from a Windows or Linux rig into an Umbrel/Start9/VPS dashboard instead of running `serve` locally, append `--push-url https://<DASHBOARD>/api/v1/ingest --push-token-file <TOKEN_FILE>`.)*

- Omit `--pool-miner-api` if the user mines solo only and wants zero outbound requests to `scruple.eu`.
- Leave `--node-data-dir` blank to auto-detect `~/scruple/mainnet-data`, `~/.local/share/scruple`, or `~/.scruple` containing `.cookie`, or pass `--node-data-dir <PATH>` explicitly.
- Run once to verify before enabling timers:
  ```bash
  ./.venv/bin/scruple-os collect --once --config scruple-os.toml
  systemctl --user enable --now scruple-os-server.service scruple-os-collector.timer
  ```
- **Verify:** Open `http://127.0.0.1:8787/` and check:
  ```bash
  curl -sf http://127.0.0.1:8787/api/v1/fleet
  ```

---

## 4. Playbook 2 — Pool-Only Setup (Windows / Mac / Docker / No Local Node, `transport = "pool-only"`)

Use when the user has no Linux Scruple node or SSH target (for example, Windows/Mac CPU workers pointed at `scruple.eu`). Workers are auto-discovered from `https://scruple.eu/api/v1/miner/<YOUR_XSL_ADDRESS>`.

```bash
./install.sh
./.venv/bin/scruple-os init --non-interactive \
  --target local \
  --transport pool-only \
  --rig-id pool-fleet \
  --watch-address <YOUR_XSL_ADDRESS>
./.venv/bin/scruple-os check-config --config scruple-os.toml
./.venv/bin/scruple-os collect --once --config scruple-os.toml
```

Run the collector loop and web UI (or via systemd/Docker):
```bash
./.venv/bin/scruple-os collect --watch 60 --config scruple-os.toml &
./.venv/bin/scruple-os serve --config scruple-os.toml
```

- **Verify:** `GET http://127.0.0.1:8787/api/v1/fleet` reports `active_workers >= 1` and lists active pool workers by `worker_name`.
- Users can later add/remove wallet addresses or set rated Watts inside the dashboard **Settings** modal (`POST /api/v1/settings`).

---

## 5. Playbook 3 — LAN Dashboard Polling a Remote Solo Rig over SSH (`transport = "ssh"`)

Use when the dashboard runs on one trusted LAN machine and monitors a mining rig over passwordless SSH (`BatchMode=yes`).

1. **Pre-check SSH connectivity first (fail if password prompt is required):**
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 <RIG_HOST> hostname
   ```
2. **Initialize config:**
   ```bash
   ./install.sh
   ./.venv/bin/scruple-os init --non-interactive \
     --target local \
     --transport ssh \
     --ssh-host <RIG_HOST> \
     --rig-id <RIG_ID> \
     --node-data-dir "~/scruple/mainnet-data" \
     --watch-address <YOUR_XSL_ADDRESS> \
     --pool-miner-api
   ```
   *(Keep `~/scruple/mainnet-data` with `~` when `<RIG_HOST>` uses a different local home directory; ScrupleOS resolves `~` on `<RIG_HOST>` remotely so `.cookie` never leaves the rig.)*
3. **Collect once and launch continuous 60s polling + server:**
   ```bash
   ./.venv/bin/scruple-os collect --once --config scruple-os.toml
   ./.venv/bin/scruple-os collect --watch 60 --config scruple-os.toml &
   ./.venv/bin/scruple-os serve --config scruple-os.toml
   ```

---

## 6. Playbook 4 — Docker / UmbrelOS / Start9 (Self-Hosted Appliance)

All container bundles run non-root (`1000:1000`), `read_only: true`, `cap_drop: ALL`, with `auth.mode = "nostr"` and optional NIP-46 Amber QR/Bunker login.

### Standard Docker
```bash
cp scruple-os.example.toml scruple-os.toml
docker compose up -d --build
```
Set `SCRUPLE_OS_MODE=server`, `SCRUPLE_OS_AUTH_MODE=nostr`, `SCRUPLE_OS_ALLOWED_NPUBS=<YOUR_NPUB>`, and `SCRUPLE_OS_EXPECTED_URL=https://<DASHBOARD_HOST>/api/v1/auth/login`.

### UmbrelOS & Start9
- **UmbrelOS:** Follow [`deploy/umbrel/README.md`](deploy/umbrel/README.md) (`deploy/umbrel/umbrel-app.yml`, `deploy/umbrel/docker-compose.yml`).
- **Start9 (StartOS):** Follow [`deploy/start9/instructions.md`](deploy/start9/instructions.md) (`deploy/start9/manifest.yaml`).
- **Where the Scruple node runs (if not on Umbrel/Start9 itself):**
  - **(a) Node on a home PC / LAN rig:** Run `scruple-os collect --watch 60 --push-url` on that PC alongside `scruple-node`. That rig queries `127.0.0.1:18332` using its local `.cookie` (never copying `.cookie` to Umbrel/Start9) and pushes signed snapshots over HTTP(S) to `/api/v1/ingest`.
  - **(b) No Scruple node anywhere:** Leave local node disabled (`transport = "pool-only"` or no node pushed). ScrupleOS shows minimal pool worker/payout info only, with zero third-party explorer API calls.
- **Ingest token setup for LAN/home rigs pushing into Umbrel/Start9:**
  ```bash
  ./.venv/bin/scruple-os gen-token > rig.token && chmod 600 rig.token
  ```
  Register the token under `[rig_tokens]` in `${APP_DATA_DIR}/data/ingest-tokens.toml`, then run Playbook 5's rig-side push collector pointing at the Umbrel/Start9 HTTPS URL.

---

## 7. Playbook 5 — Public VPS (Caddy + TLS + Nostr NIP-98/NIP-46 + Push Ingest)

On a public VPS, ScrupleOS runs strictly watch-only behind TLS (`deploy_target = "vps"`), strips `lan_ip`, `node_rpc_endpoint`, and raw hostnames before storing/serving telemetry, and accepts only HMAC-SHA256 signed pushes over HTTPS.

### On the VPS
```bash
./install.sh
./.venv/bin/scruple-os init --non-interactive \
  --target vps \
  --bind 127.0.0.1 \
  --port 8787 \
  --base-path /scruple \
  --behind-tls \
  --allowed-npub <YOUR_NPUB> \
  --expected-url https://<DASHBOARD_DOMAIN>/scruple/api/v1/auth/login \
  --rig-id <RIG_ID> \
  --watch-address <YOUR_XSL_ADDRESS> \
  --nip46-enabled \
  --enable-ingest \
  --output scruple-os.toml
./.venv/bin/scruple-os check-config --config scruple-os.toml
```
Configure Caddy with `deploy/vps/Caddyfile.snippet` and run `deploy/vps/scruple-os-vps.service`.

### Verify Public VPS Hardening
1. Unauthenticated API must fail closed with `401`:
   ```bash
   curl -i https://<DASHBOARD_DOMAIN>/scruple/api/v1/fleet
   curl -i -X POST https://<DASHBOARD_DOMAIN>/scruple/api/v1/settings
   ```
2. Root HTML header must contain strict CSP without `'unsafe-inline'`:
   `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; ...`

### On Each Home Mining Rig (Outbound Signed Push Only)
Copy only the generated per-rig hex token for `<RIG_ID>` to `~/.config/scruple-os/rig.token` (`chmod 600`) on the mining rig:
```bash
scruple-os collect --watch 60 \
  --rig-id <RIG_ID> \
  --node-data-dir ~/scruple/mainnet-data \
  --watch-address <YOUR_XSL_ADDRESS> \
  --push-url https://<DASHBOARD_DOMAIN>/scruple/api/v1/ingest \
  --push-token-file ~/.config/scruple-os/rig.token
```
*(No inbound ports need to be opened on the home router or node.)*

---

## 8. Post-Deploy Verification & Lockout Recovery

- **Check active config without leaking secrets:**
  ```bash
  scruple-os check-config --config scruple-os.toml
  ```
- **Force immediate collection & verify headers (local mode):**
  ```bash
  curl -sf -X POST http://127.0.0.1:8787/api/v1/refresh
  curl -sI http://127.0.0.1:8787/static/app.js | grep -i cache-control
  ```
- **Nostr lockout recovery (VPS / server host):**
  ```bash
  scruple-os allowlist list --config scruple-os.toml
  scruple-os allowlist add <NEW_NPUB_OR_HEX> --config scruple-os.toml
  systemctl restart scruple-os
  ```
