# Third-Party Notices

ScrupleOS itself is distributed under the MIT License (see `LICENSE`).

The vendored browser bundle `scruple_os/static/nip46.bundle.js` (built from `scripts/nip46/entry.mjs` with the pinned toolchain in `scripts/nip46/`) includes the following third-party packages. Their license texts are reproduced verbatim in `licenses/`.

| Package | Version | License | License file |
|---|---|---|---|
| `nostr-tools` | 2.26.1 | Unlicense (public domain) | `licenses/nostr-tools-LICENSE.txt` |
| `@noble/curves` | 2.0.1 | MIT | `licenses/noble-curves-LICENSE.txt` |
| `@noble/ciphers` | 2.1.1 | MIT | `licenses/noble-ciphers-LICENSE.txt` |
| `@noble/hashes` | 2.0.1 | MIT | `licenses/noble-hashes-LICENSE.txt` |
| `@scure/base` | 2.0.0 | MIT | `licenses/scure-base-LICENSE.txt` |
| `qrcode` | 1.5.4 | MIT | `licenses/qrcode-LICENSE.txt` |
| `dijkstrajs` | 1.0.3 | MIT | `licenses/dijkstrajs-LICENSE.txt` |

Full license texts:

- `nostr-tools@ 2.26.1` — `licenses/nostr-tools-LICENSE.txt`
- `@noble/curves@ 2.0.1` — `licenses/noble-curves-LICENSE.txt`
- `@noble/ciphers@ 2.1.1` — `licenses/noble-ciphers-LICENSE.txt`
- `@noble/hashes@ 2.0.1` — `licenses/noble-hashes-LICENSE.txt`
- `@scure/base@ 2.0.0` — `licenses/scure-base-LICENSE.txt`
- `qrcode@ 1.5.4` — `licenses/qrcode-LICENSE.txt`
- `dijkstrajs@ 1.0.3` — `licenses/dijkstrajs-LICENSE.txt`

Rebuild the bundle with `scripts/nip46/build.sh`; the resulting SHA-256 is recorded in `scruple_os/static/VENDORED-NIP46.txt`.
