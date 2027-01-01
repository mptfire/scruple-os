# ScrupleOS VPS Deployment Guide

## 1. Initialize Server Config

```bash
scruple-os init --non-interactive \
  --target vps \
  --bind 127.0.0.1 \
  --port 8787 \
  --base-path /scruple \
  --behind-tls \
  --allowed-npub npub1... \
  --enable-ingest \
  --output /opt/scruple-os/scruple-os.toml
```

Enable `trust_proxy_headers = true` in `[server]` when behind Caddy or Nginx so IP rate limiting reads `X-Forwarded-For`.

## 2. Reverse Proxy

Include `deploy/vps/Caddyfile.snippet` inside your TLS site block and reload Caddy.

## 3. Home Rig Telemetry Push (No SSH Required)

On each mining rig:
```bash
scruple-os collect --watch 60 \
  --rig-id rig-1 \
  --node-data-dir ~/scruple/mainnet-data \
  --push-url https://example.com/scruple/api/v1/ingest \
  --push-token-file ~/.config/scruple-os/rig.token
```

Telemetry must arrive through the authenticated HMAC ingest endpoint (do not copy logs manually into `/opt/scruple-os/data/logs/`). Run with `--watch 60` so sample age stays well below `stale_after_secs = 300`.

## Docker Compose (recommended VPS path)

1. Copy `.env.example` to `.env` and fill in `SCRUPLE_OS_ALLOWED_NPUBS`, `SCRUPLE_OS_EXPECTED_URL`, `SCRUPLE_OS_WATCH_ONLY_ADDRESSES`.
   - `SCRUPLE_OS_EXPECTED_URL` must match byte-for-byte the URL the browser signs in with (root domain: `https://<domain>/api/v1/auth/login`; subpath: `https://<domain>/scruple/api/v1/auth/login` with `SCRUPLE_OS_BASE_PATH=/scruple`).
2. `docker compose -f deploy/vps/docker-compose.yml up -d` (publishes **only** `127.0.0.1:8787`; Caddy terminates TLS).
3. Install Caddy and include `deploy/vps/Caddyfile.domain` (root domain) or `deploy/vps/Caddyfile.snippet` (subpath), then `caddy validate --config /etc/caddy/Caddyfile && systemctl reload caddy`.
4. Give each rig its own HMAC token over HTTPS (`scruple-os token add rig-1` on the server, or edit `/data/ingest-tokens.toml` inside the volume) and push with `--watch 60` (keep rigs NTP-synced; `max_skew_secs = 60`).

### VPS address unmasking (D6 opt-in)

By default VPS mode masks wallet addresses and strips `per_address` from JSONL logs at rest. Setting `SCRUPLE_OS_VPS_UNMASK_ADDRESSES=true` (requires `SCRUPLE_OS_AUTH_MODE=nostr`) captures `per_address` into a bounded **RAM-only per-rig sidecar** before at-rest scrubbing and serves it **only** to an authenticated Nostr session. Trade-off: the RAM sidecar is empty after a restart/redeploy until the next collector push (≤60 s), and addresses appear only in authenticated API responses — never in on-disk VPS JSONL logs.
