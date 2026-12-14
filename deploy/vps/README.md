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
scruple-os collect --watch 300 \
  --rig-id rig-1 \
  --node-data-dir ~/scruple/mainnet-data \
  --push-url https://example.com/scruple/api/v1/ingest \
  --push-token-file ~/.config/scruple-os/rig.token
```

Or continue using `rsync` over SSH into `/opt/scruple-os/data/logs/`.
