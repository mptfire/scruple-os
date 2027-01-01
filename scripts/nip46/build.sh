#!/usr/bin/env bash
# Reproducible build of the vendored NIP-46 browser bundle.
# Requires Node.js + npm. Network is used only by `npm ci` to fetch the pinned packages.
set -euo pipefail
cd "$(dirname "$0")"
npm ci --ignore-scripts --no-audit --no-fund
npx esbuild entry.mjs \
  --bundle --format=iife --minify --platform=browser --target=es2020 \
  --outfile=../../scruple_os/static/nip46.bundle.js
sha256sum ../../scruple_os/static/nip46.bundle.js
