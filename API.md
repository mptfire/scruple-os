# ScrupleOS HTTP & Telemetry API (`v1`)

All endpoints return JSON (`application/json; charset=utf-8`) unless otherwise noted. When `auth.mode = "nostr"`, protected endpoints require either an authenticated `scruple_sid` cookie (`HttpOnly; SameSite=Strict`) or an explicit route token (`POST /api/v1/ingest`, `GET /metrics`).

## Authentication Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/auth/status` | Public | Returns `{ok, auth_required, authenticated, deploy_target, nip46_enabled, nip46_relays}`. Never exposes allowlist. |
| `POST` | `/api/v1/auth/challenge` | Public (rate-limited) | Returns `{ok, challenge, url, method: "POST", kind: 27235, expires_in}`. Single-use 32-byte nonce. |
| `POST` | `/api/v1/auth/login` | NIP-98 (`Authorization: Nostr <b64>`) | Verifies signed `kind: 27235` event (`u`, `method`, `payload` SHA-256, `challenge`, `created_at` <= 60s, Schnorr sig, allowlist). Sets `scruple_sid` cookie. Returns generic `401` on failure. |
| `POST` | `/api/v1/auth/logout` | Cookie | Revokes session token server-side and clears `scruple_sid`. |

## Telemetry & Watch-Only Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/fleet` | `nostr` if server | Aggregated multi-rig totals (`total_hashrate_hps`, `active_rigs`, `active_workers`, `blocks_found_total`, `daily_usage`, `watch_only`, `pool_miner`, `rigs[]`, `workers[]`, `security_warnings[]`). |
| `GET` | `/api/v1/rig/<rig_id>` | `nostr` if server | Latest telemetry record for `<rig_id>` plus `{fresh: {stale, age_secs}}`. Returns `400` on invalid `rig_id`, `404` if missing. |
| `GET` | `/api/v1/state` | `nostr` if server | Newest record across all rigs (legacy alias `/api/state`). |
| `GET` | `/api/v1/wallet` | `nostr` if server | Watch-only `mature_xsl`, `immature_xsl`, `total_xsl`, `masked_address`, `immature_blocks[]` (with `blocks_remaining`), and `recent_events[]`. |
| `GET` | `/api/v1/history?hours=6&rig=<id>` | `nostr` if server | Bounded points `{t, rig_id, hps, tctl}` plus `{summary: {count, avg_hps, peak_hps, min_hps, avg_temp, peak_temp, min_temp, span_secs}}`. Rejects invalid `hours` with `400`. |
| `GET` | `/api/v1/logs?rig=<id>` | `nostr` if server | Sanitized recent miner/node log tail (`lines[]`, scrubbed of paths and tokens; returns `disabled: true, lines: []` on `vps`). |
| `GET` | `/api/v1/config` | `nostr` if server | Sanitized runtime configuration (`server`, `watch_only`, `collector`, `settings_writable`). Never returns tokens or `.cookie` paths. |
| `POST` | `/api/v1/settings` | `nostr` if server | Rate-limited update for allowlisted dashboard fields (`watch_only_addresses`, `watch_only_mask_addresses`, `pool_miner_api_enabled`, `window_start_hour`, `window_end_hour`, `rated_tdp_watts`, plus loopback-only `rpc_url` and `node_data_dir` outside `vps` mode); validates Scruple addresses (`nsec1` rejected) and writes atomically to TOML when configured. |
| `POST` | `/api/v1/refresh` | `nostr` if server | Rate-limited immediate single telemetry collection (lock-guarded; push-only no-op in `vps` mode). |
| `GET` | `/api/v1/health` | `nostr` if server | Server uptime, schema version, last record timestamp, auth mode, Schnorr backend (`coincurve` or `pure-python`). |
| `GET` | `/metrics` | Cookie or `Bearer <scrape_token>` | Prometheus text exposition (`0.0.4`) with `rig="<rig_id>"` labels only (zero addresses or paths). |

## Signed Per-Rig Ingest

`POST /api/v1/ingest` (enabled when `ingest.enabled = true`, rate-limited, bounded body):

Required headers:
- `X-Scruple-Rig`: `<rig_id>` (`^[a-zA-Z0-9._-]{1,48}$`)
- `X-Scruple-Timestamp`: Unix epoch seconds (must be within `+/- ingest.max_skew_secs`)
- `X-Scruple-Nonce`: Single-use nonce (16–128 chars)
- `X-Scruple-Signature`: Hex HMAC-SHA256 of `"{rig_id}\n{timestamp}\n{nonce}\n{sha256_hex(raw_body)}"` using the rig's secret token.

The server overwrites `record["rig_id"]` with the authenticated rig ID and appends to `<log_dir>/<rig_id>-YYYYMMDD.jsonl`.

## Static & Branding Routes

All HTML and JS routes enforce strict CSP (`script-src 'self'; style-src 'self'` with zero `'unsafe-inline'`).

- `GET /` — Dashboard HTML (`text/html`, `Cache-Control: no-store`)
- `GET /static/app.js` — Dashboard frontend script (`application/javascript`, `Cache-Control: no-store`)
- `GET /static/brand.css` — Purple Design System CSS (`text/css`)
- `GET /static/assets/<file>` — Validated local icons/logos/badges (`.png`, `.svg`, `.ico`)
- `GET /favicon.ico`, `GET /site.webmanifest` — Favicon & PWA manifest
- `GET /static/nip46.bundle.js` — Served only when `auth.nip46_enabled = true` (`404` otherwise)
