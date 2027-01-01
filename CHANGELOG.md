# Changelog

All notable changes to ScrupleOS are documented in this file.

## [1.0.0] - 2027-01-01

First public release.

### Added
- Watch-only Scruple (XSL) mining dashboard with local node RPC telemetry, multi-rig fleet view, and signed HTTPS telemetry ingest.
- Six dashboard boards: Mining, Wallets (optional, private unlock required), Skyline (hashrate candles with scopes), Field (holder/worker bubble field), Rich List, and Chain Overview.
- Solo vs Pool comparison computed from telemetry logs and the on-chain coinbase ledger.
- Optional Private Wallets & Activity page with server-enforced unlock, RAM-only snapshot storage, and per-wallet activity/balance history from `get_block` deltas.
- Nostr NIP-98 login (NIP-07 browser extension or opt-in vendored NIP-46 QR/Bunker bundle).
- Deployment manifests for Docker Compose, Umbrel (native app and Portainer DinD stack), VPS (systemd + Caddy), plus local install scripts.
- One-command offline preview (`scruple-os demo`) with synthetic data.
- `scripts/bump-version.py` and reproducible NIP-46 bundle build (`scripts/nip46/build.sh`).

### Known limitations
- Dashboards rely on a pruned Scruple node without `txindex`: historical address history before the prune floor is incomplete; live UTXO balances are complete.
- Pool worker statistics require a pool stats API; without one, pool-only rigs show less information.
- Start9 packaging is planned, not yet supported in 1.0.0.
