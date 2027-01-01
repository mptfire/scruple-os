# ScrupleOS logo — usage & asset mapping

Concept: **B — Mineral-cut stone**. A faceted octagonal/emerald-cut stone badge (Latin *scrupulus*, the small stone weight on balance scales) holding a clean single-crossbar Scruple-style S glyph (`℈` motif drawn as vector paths — never a dollar sign `$`, no vertical stroke).

## Palette
- Background `#0c0e11` (badge fill, UI background)
- Inner table `#161028` (dark gem table behind glyph)
- Facet tones `#22173c` · `#2a1c48` · `#2a1d49` · `#35255f` · `#412e73` · `#4d3987` (subtle top-lit bezel facets)
- Primary violet `#8b5cf6` · highlight lavender `#a78bfa` (glyph gradient from `#a78bfa` to `#8b5cf6`)
- Badge border `#35295a`
- Neutral text `#d8dee6` · muted `#8a94a0`

## Clear space & minimum sizes
- Clear space on all sides: ≥ 12.5% of icon width. Never add chip pins, glow halos or extra status dots inside the mark.
- `logo.svg` minimum 30×30 px in UI headers; `logo-mark-sm.svg` (simplified two-tone facets, bolder glyph) is used for 16/32 px favicons.
- Monochrome variants (`logo-mono-white.svg` on dark, `logo-mono-dark.svg` on light) must sit on plain solid backgrounds with full contrast.

## Files (in `assets/brand/` unless noted)
- `logo.svg` — master rounded dark badge (also drop-in at `scruple_os/static/assets/logo.svg`).
- `logo-mark-transparent.svg` — full-facet stone without outer tile, transparent background (512 viewBox).
- `logo-mark-sm.svg` — simplified small-size mark (16/32 px).
- `logo-mono-white.svg` / `logo-mono-dark.svg` — one-colour evenodd octagon ring + glyph on transparent.
- `lockup-horizontal.svg` — light-text `SCRUPLEOS` + `℈` lockup (`viewBox 0 0 640 128`); `lockup-horizontal-dark.svg` — dark-text version for light backgrounds. All lettering converted to `<path>` outlines.

## Drop-in mapping in `scruple_os/static/assets/`
- `logo.svg` — header `<img>` at 30×30 px (rounded dark tile, transparent outer corners).
- `badge-128.png` — 128×128 RGBA (login gate badge).
- `icon-192.png`, `icon-512.png` — opaque `#0c0e11` square icons inside maskable 80% safe zone (PWA manifest).
- `apple-touch-icon.png` — 180×180 opaque square (iOS applies its own mask).
- `favicon-16.png` (16×16), `favicon-32.png` (32×32) — from simplified small mark on dark rounded tile.
- `favicon.ico` — 3-frame ICO containing exactly 16×16, 32×32, 48×48.
- `og-banner.png` — 1200×630 social card (dark `#0c0e11`, logo tile, outlined `SCRUPLEOS` + `℈`, tagline `Watch-only Scruple mining telemetry`; source `assets/brand/og-banner.svg`).
