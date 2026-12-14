# Security Policy & Invariants

ScrupleOS is designed as a minimal, auditable, strictly read-only monitoring surface.

## Core Security Invariants

1. **Zero Custody:** ScrupleOS never reads, stores, transmits, or accepts private keys (`wallet.json`, BIP-39 mnemonics, SQIsign secret keys, wallet passphrases, or Nostr `nsec` keys).
2. **Read-Only Control Plane:** The dashboard exposes no endpoints to start/stop miners, modify pool targets, submit transactions, or mutate node state.
3. **Fail-Closed Remote Auth:** Non-loopback bindings refuse to start without Nostr NIP-98 authentication unless `--unsafe-lan-no-auth` is explicitly passed. `server` mode refuses to start with an empty or malformed `allowed_npubs` list and explicitly rejects `nsec1` keys.
4. **Replay-Resistant NIP-98 Challenge-Response:**
   - `/api/v1/auth/challenge` issues a 32-byte single-use nonce with a bounded TTL (`challenge_ttl_secs`, default 120s).
   - `/api/v1/auth/challenge` never exposes the allowlist.
   - `/api/v1/auth/login` verifies `kind == 27235`, `created_at` within `max_event_age_secs` (default 60s), exact `u`, `method`, `payload` SHA-256 digest, `challenge` tag, canonical NIP-01 `id`, BIP-340 Schnorr signature, and allowlist membership before consuming the nonce.
   - All authentication failures return a generic `401 Unauthorized` without disclosing whether the pubkey or signature failed.
5. **Hardened Session Cookies & HTTP Headers:**
   - Opaque revocable server-side session tokens (`HttpOnly`, `SameSite=Strict`, `Path` scoped to `base_path`, `Secure` when `behind_tls=true`).
   - Strict `Content-Security-Policy` with zero external CDNs, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
6. **No Path or Secret Leaks:** API errors never return internal filesystem paths (`source` file paths, `.cookie` paths, or host secrets). Watch-only addresses can be masked before VPS display.
