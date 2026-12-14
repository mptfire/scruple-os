# ScrupleOS on UmbrelOS

Unprivileged, read-only container deployment (no Docker socket, no wallet files).

## Quick Setup

1. Build or load the image from the repo root:
   ```bash
   docker build -t scruple-os:0.1.0 .
   ```
2. Create `${APP_DATA_DIR}/data/ingest-tokens.toml` with a token from `scruple-os gen-token`:
   ```toml
   [rig_tokens]
   rig-1 = "<64-hex-token>"
   ```
3. Set `SCRUPLE_OS_ALLOWED_NPUBS=<your-npub1...>` and `SCRUPLE_OS_EXPECTED_URL=http://umbrel.local:8787/api/v1/auth/login` (or your HTTPS reverse-proxy URL).
4. On your mining rig, run the collector pointing at Umbrel:
   ```bash
   scruple-os collect --watch 300 --rig-id rig-1 \
     --node-data-dir ~/scruple/mainnet-data \
     --push-url https://scruple.your-tailnet.ts.net/api/v1/ingest \
     --push-token-file ~/.config/scruple-os/rig.token
   ```
