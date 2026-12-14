# ScrupleOS on Start9 (StartOS)

## Configuration

1. Open **Config** in StartOS and configure:
   - `SCRUPLE_OS_MODE=server`
   - `SCRUPLE_OS_DEPLOY_TARGET=start9`
   - `SCRUPLE_OS_ALLOWED_NPUBS`: your Nostr `npub1...` (never an `nsec1`).
   - `SCRUPLE_OS_EXPECTED_URL`: your Start9 `.local` HTTPS URL + `/api/v1/auth/login`.
   - `SCRUPLE_OS_BEHIND_TLS=true`
   - `SCRUPLE_OS_INGEST_ENABLED=true` and per-rig token in `/data/ingest-tokens.toml`.
2. Start the service and open the UI over HTTPS LAN (`.local`) or Tor.
3. Point your mining rigs' `scruple-os collect --push-url` at `/api/v1/ingest` using each rig's generated token.
