# ScrupleOS on UmbrelOS

Two supported paths:

## 1. Native Umbrel app (`docker-compose.yml` + `umbrel-app.yml`, app_proxy)

- Pulls the prebuilt image `${SCRUPLE_OS_IMAGE:-ghcr.io/mptfire/scruple-os:1.0.0}` (no local build).
- `app_proxy` enforces Umbrel login; the container defaults to `SCRUPLE_OS_MODE=local`, `SCRUPLE_OS_AUTH_MODE=none`, `SCRUPLE_OS_UNSAFE_LAN_NO_AUTH=true` and exposes **no** host port — only Umbrel's authenticated proxy can reach it.
- **Data directory ownership:** native apps bind-mount `${APP_DATA_DIR}/data:/data`; the container runs as uid 1000. umbrelOS normally creates `${APP_DATA_DIR}` owned by 1000 — verify before first start (`stat -c '%u' "${APP_DATA_DIR}"` → `1000`). If Docker creates the dir as `root:root`, the container will hit `PermissionError` on `/data` — fix on the host with `sudo chown -R 1000:1000 "${APP_DATA_DIR}/data"` and restart the app.
- **Private Wallets page under `app_proxy`:** enabling `SCRUPLE_OS_PRIVATE_WALLETS_ENABLED=true` still requires setting `SCRUPLE_OS_PRIVATE_PAGE_TOKEN_HASH` (SHA-256 hex of the unlock passphrase). Because the container runs with `unsafe_lan_no_auth=true`, the config guard fails closed without a private token.
- Manual install (before any store listing): copy the folder to your Umbrel apps dir / run `docker compose -f deploy/umbrel/docker-compose.yml up -d` with `SCRUPLE_OS_IMAGE` set to the published image.

# ScrupleOS on UmbrelOS

Unprivileged, read-only container deployment (no Docker socket, no wallet files).

## Quick Setup

1. Build or load the image from the repo root:
   ```bash
   docker build -t scruple-os:1.0.0 .
   ```
2. Create `${APP_DATA_DIR}/data/ingest-tokens.toml` with a token from `scruple-os gen-token`:
   ```toml
   [rig_tokens]
   rig-1 = "<64-hex-token>"
   ```
3. Set `SCRUPLE_OS_ALLOWED_NPUBS=<your-npub1...>` and `SCRUPLE_OS_EXPECTED_URL=http://umbrel.local:8787/api/v1/auth/login` (or your HTTPS reverse-proxy URL).
4. On your mining rig, run the collector pointing at Umbrel:
   ```bash
   scruple-os collect --watch 60 --rig-id rig-1 \
     --node-data-dir ~/scruple/mainnet-data \
     --push-url https://scruple.your-tailnet.ts.net/api/v1/ingest \
     --push-token-file ~/.config/scruple-os/rig.token
   ```
   (Use `--watch 60` so samples stay well inside `stale_after_secs = 300`.)

## Portainer (DinD) deployment — Umbrel Portainer app

`./docker-compose.portainer-dind.yml` is the variant for the Umbrel's **Portainer app**
(endpoint 1 = Docker-in-Docker). Unlike the app-store kit above it has **no `app_proxy`** and
uses a **named volume** (`scruple-os-data`), because bind-mounted data is lost when the
Portainer app restarts/updates. Direct port publish `8787:8787` → `http://192.168.x.x:8787`
(probe the port first — Umbrel host apps are not visible in Portainer).

Required stack environment (Portainer → Stacks → Environment variables):
- `SCRUPLE_OS_ALLOWED_NPUBS` — owner npub (NIP-98 allowlist)
- `SCRUPLE_OS_EXPECTED_URL` — `http://192.168.x.x:8787/api/v1/auth/login`
- `SCRUPLE_OS_INGEST_RIG_TOKENS` — `<rig-id>:<64-hex token>` (from `scruple-os gen-token`)
- `SCRUPLE_OS_WATCH_ONLY_ADDRESSES` — comma-separated payout addresses to watch

Build for `linux/amd64` and load the image into the Portainer DinD docker (verify the
`/images/load` output for `{"error":...}`; HTTP 200 can still fail).
- **Umbrel App Store PR note:** `getumbrel/umbrel-apps` submissions additionally require gallery images and an image pinned by `@sha256:` digest (multi-arch manifest digest from the published release). The in-repo kit omits these for the initial GitHub launch; add them before opening the store PR.

