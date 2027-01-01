"use strict";

/* ScrupleOS Rich List page (Page 2) — DOM-safe rendering, strict CSP friendly. */
(() => {
  const $ = id => document.getElementById(id);
  const SVG_NS = "http:" + "//www.w3.org/2000/svg";
  const DASH = "—";
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const SPANS = [
    { days: 7, label: "7 days" },
    { days: 30, label: "1 month" },
    { days: 182, label: "6 months" },
    { days: 365, label: "1 year" },
  ];

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  function clearEl(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }
  function svgEl(tag, attrs, cls) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(k => n.setAttribute(k, String(attrs[k])));
    if (cls) n.setAttribute("class", cls);
    return n;
  }
  const int = n => (n === null || n === undefined || !isFinite(Number(n)) ? DASH : Math.round(Number(n)).toLocaleString("en-US"));

  function xslStr(grains, places = 8) {
    if (grains === null || grains === undefined) return DASH;
    const g = Math.round(Number(grains));
    const whole = Math.floor(g / 1e8);
    const frac = String(Math.abs(g % 1e8)).padStart(8, "0").slice(0, places);
    return int(whole) + (places > 0 ? "." + frac : "");
  }
  function xsl2Str(grains) {
    if (grains === null || grains === undefined) return DASH;
    const g = Number(grains);
    if (g > 0 && g < 1000000) return "<0.01";
    const cents = Math.round(g / 1e6);
    return int(Math.floor(cents / 100)) + "." + String(cents % 100).padStart(2, "0");
  }
  function edgeStr(grains) {
    const s = (Number(grains) / 1e8).toFixed(8).replace(/\.?0+$/, "");
    const parts = s.split(".");
    return int(Number(parts[0])) + (parts[1] ? "." + parts[1] : "");
  }
  function pctStr(part, total, digits = 2) {
    if (part === null || part === undefined || !total) return part === 0 ? "0%" : DASH;
    if (part === total) return "100%";
    const p = (Number(part) / Number(total)) * 100;
    if (p > 0 && p < 0.01) return "<0.01%";
    if (p < 100 && p > 99.99) return ">99.99%";
    return p.toFixed(digits) + "%";
  }
  function pct1(v) { return Number(v).toFixed(1) + "%"; }
  function rateStr(hps) {
    if (!hps || !isFinite(hps)) return DASH;
    const units = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s"];
    let v = Number(hps), i = 0;
    while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
    return (v >= 100 || i === 0 ? v.toFixed(0) : v >= 10 ? v.toFixed(2) : v.toFixed(2)) + " " + units[i];
  }
  function agoStr(unix) {
    const s = Math.max(0, Math.floor(Date.now() / 1000) - Number(unix || 0));
    if (s < 90) return "just now";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    if (s < 172800) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " d ago";
  }
  function dayUtc(ts) {
    const d = new Date(Number(ts) * 1000);
    return MONTHS[d.getUTCMonth()] + " " + d.getUTCDate();
  }
  function dateShort(at) {
    if (!at || !at.time) return DASH;
    return new Date(Number(at.time) * 1000).toISOString().slice(0, 10);
  }
  function stampUtc(ts) {
    return new Date(Number(ts) * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
  }

  let active = false;
  let pollTimer = null, tickTimer = null, inFlight = false, inFlightPos = false;
  let payload = null, posPayload = null;
  let concDays = 7, mineDays = 7, ageIdx = 0;
  let tableMode = "top100", shownCount = 100, tableQuery = "";

  function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(() => showToast("Address copied")).catch(() => {});
      }
    } catch (_) {}
  }
  let toastTimer = null;
  function showToast(msg) {
    let t = $("rlToast");
    if (!t) {
      t = el("div", "hidden"); t.id = "rlToast"; t.className = "rl-toast hidden";
      document.body.appendChild(t);
    }
    t.textContent = msg;
    t.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 2000);
  }

  // ---------- top strip + tiles + proof ----------
  function renderStatusAndTiles() {
    const wrap = payload;
    if (!wrap || !wrap.snapshot) return;
    const s = wrap.snapshot;
    const net = $("rlNet"); if (net) net.textContent = s.network || "mainnet";
    const hEl = $("rlHeight"); if (hEl) hEl.textContent = "Block " + int(s.height);
    const age = $("rlTipAge"); if (age) age.textContent = agoStr(s.tip_time);

    const st = $("rlFreshChip");
    if (st) {
      if (wrap.stale_cache || wrap.error) {
        st.className = "chip warn";
        st.textContent = "cached snapshot · upstream unreachable";
      } else {
        st.className = "chip ok";
        st.textContent = "snapshot updated " + int(wrap.cache_age_secs || 0) + "s ago";
      }
    }
    const cc = wrap.node_crosscheck, ccEl = $("rlNodeChip");
    if (ccEl) {
      if (!cc || cc.rig_height === null || cc.rig_height === undefined) ccEl.classList.add("hidden");
      else {
        ccEl.classList.remove("hidden");
        const diff = cc.height_diff || 0;
        if (Math.abs(diff) < 2) { ccEl.className = "pill ok"; ccEl.textContent = "node height ✓"; }
        else { ccEl.className = "pill warn"; ccEl.textContent = "node height diff " + (diff > 0 ? "+" : "") + diff; }
      }
    }

    const tiles = $("rlTiles");
    if (tiles) {
      clearEl(tiles);
      const conc = s.concentration || [];
      const items = [
        ["Supply", int(Math.round(Number(s.supply || 0) / 1e8)) + " XSL", ""],
        ["Addresses", int(s.addresses), "funded addresses"],
        ...conc.map(c => ["Top " + int(c.top) + " hold", pctStr(c.coins, s.supply), xsl2Str(c.coins) + " XSL"]),
      ];
      if (s.hashrate) items.push(["Hashrate", rateStr(s.hashrate.hps), s.hashrate.blocks ? ("avg " + int(s.hashrate.blocks) + " blocks") : ""]);
      items.forEach(([k, v, sub]) => {
        const box = el("div", "panel rl-tile");
        box.appendChild(el("div", "rl-k", k));
        box.appendChild(el("div", "rl-v", v));
        if (sub) box.appendChild(el("div", "rl-s", sub));
        tiles.appendChild(box);
      });
    }

    const pf = $("rlProof");
    if (pf) {
      clearEl(pf);
      const c = s.utxo_check || {};
      const rows = [
        ["Block", int(s.height) + " · " + (s.tip_hash || DASH), false],
        ["Digest", s.digest || DASH, false],
      ];
      rows.forEach(([k, v]) => {
        pf.appendChild(el("dt", "rl-pk", k));
        pf.appendChild(el("dd", "rl-pv", v));
      });
      pf.appendChild(el("dt", "rl-pk", "UTXO check"));
      const dd = el("dd", "rl-pv " + (c.match === false ? "text-bad" : "text-ok"),
        c.match === false
          ? ("unspent output count differs from node (" + int(c.indexer) + " vs " + int(c.node) + ")")
          : (int(c.indexer ?? s.utxos ?? 0) + " unspent outputs" + (c.indexer !== undefined ? ", same count as the node" : "")));
      pf.appendChild(dd);
    }
  }

  // ---------- position cards + lookup ----------
  function positionCard(p, isLookup) {
    const card = el("div", "rl-wcard" + (isLookup ? " rl-lcard" : ""));
    const head = el("div", "rl-wh");
    head.appendChild(el("strong", "rl-wlbl", p.label || (isLookup ? "Lookup address" : "Wallet")));
    if (!isLookup) head.appendChild(el("span", "pill ok", "You"));
    if (p.multisig) head.appendChild(el("span", "pill", "multisig"));
    if (p.outs === 0 && (p.ins || 0) > 0) head.appendChild(el("span", "pill ok", "0 outflows · HODL"));
    card.appendChild(head);

    const rankLine = el("div", "rl-wrank");
    if (p.unfunded) {
      rankLine.appendChild(el("strong", "rl-rk-muted", "Unranked"));
      rankLine.appendChild(el("span", "dimtxt", "0 XSL unspent"));
    } else if (p.rank_known && p.rank !== null) {
      rankLine.appendChild(el("strong", "rl-rk", "#" + int(p.rank)));
      rankLine.appendChild(el("span", "dimtxt", "of " + int(p.funded_total) + " holders"));
      if (p.percentile_top_pct !== null) rankLine.appendChild(el("span", "pill ok", "Top " + p.percentile_top_pct + "%"));
    } else if (p.rank_bound) {
      rankLine.appendChild(el("strong", "rl-rk-mid", "> " + int(Number(String(p.rank_bound).replace(">", "")))));
      rankLine.appendChild(el("span", "dimtxt", "of " + int(p.funded_total) + " funded"));
    } else {
      rankLine.appendChild(el("strong", "rl-rk-muted", DASH));
      rankLine.appendChild(el("span", "dimtxt", p.balance_grains === null ? "balance not in top snapshot" : "rank unavailable"));
    }
    card.appendChild(rankLine);

    const balRow = el("div", "rl-wbal");
    balRow.appendChild(el("strong", null, xslStr(p.balance_grains, 8) + " XSL"));
    if (p.balance_grains !== null) balRow.appendChild(el("span", "dimtxt", pctStr(p.balance_grains, payload && payload.snapshot ? payload.snapshot.supply : null) + " of supply"));
    card.appendChild(balRow);

    const srcLine = el("div", "rl-wsrc dimtxt",
      p.balance_source === "node_live" ? ("live on-chain balance from our node" + (p.utxos !== null ? (" · " + int(p.utxos) + " UTXOs") : "")) : (p.balance_source === "snapshot" ? "balance from snapshot" : ""));
    if (srcLine.textContent) card.appendChild(srcLine);

    // progress toward next tier
    const tiers = [
      ["Top 1,000", p.to_top1000_grains],
      ["Top 100", p.to_top100_grains],
      ["Top 10", p.to_top10_grains],
    ];
    if (p.balance_grains !== null) {
      const nextTier = tiers.find(t => t[1] !== null && t[1] > 0);
      const sub = el("div", "rl-tier");
      if (!nextTier) sub.textContent = "Inside Top 10 — no higher tier";
      else sub.textContent = xslStr(nextTier[1], nextTier[1] < 1e8 ? 6 : 2) + " XSL to reach " + nextTier[0];
      card.appendChild(sub);
    }

    const kv = el("dl", "kv rl-wkv");
    const addKv = (k, v, title) => {
      kv.appendChild(el("dt", null, k));
      const dd = el("dd", null, v);
      if (title) dd.title = title;
      kv.appendChild(dd);
    };
    if (p.ins !== null || p.outs !== null) {
      addKv("ins / outs", (p.ins !== null && p.ins !== undefined ? int(p.ins) : DASH) + " / " + (p.outs !== null && p.outs !== undefined ? int(p.outs) : "0"));
      addKv("first in", dateShort(p.first_in), p.first_in && p.first_in.time ? stampUtc(p.first_in.time) : "");
      addKv("last in", dateShort(p.last_in), p.last_in && p.last_in.time ? stampUtc(p.last_in.time) : "");
      if (p.first_out || p.last_out) {
        addKv("first out", dateShort(p.first_out), p.first_out && p.first_out.time ? stampUtc(p.first_out.time) : "");
        addKv("last out", dateShort(p.last_out), p.last_out && p.last_out.time ? stampUtc(p.last_out.time) : "");
      }
    } else {
      addKv("activity dates", "not in top snapshot");
    }
    card.appendChild(kv);

    const code = el("code", "rl-addr", p.address || DASH);
    code.title = "Click to copy full address";
    code.addEventListener("click", () => copyText(p.address || ""));
    card.appendChild(code);
    return card;
  }

  function renderPositions() {
    if (!posPayload || !posPayload.ok) return;
    const cards = $("rlWalletCards");
    if (cards) {
      clearEl(cards);
      const list = (posPayload.watch_positions || []).slice().sort((a, b) => {
        const ra = a.rank_known && a.rank ? a.rank : 1e9;
        const rb = b.rank_known && b.rank ? b.rank : 1e9;
        return ra !== rb ? ra - rb : Number(b.balance_grains || 0) - Number(a.balance_grains || 0);
      });
      if (!list.length) cards.appendChild(el("p", "dimtxt", "No wallet addresses configured for position tracking."));
      list.forEach(p => cards.appendChild(positionCard(p, false)));
    }
    const sum = $("rlPosSummary");
    if (sum) {
      clearEl(sum);
      if (posPayload.best_rank) sum.appendChild(el("span", "pill ok", "Best rank #" + int(posPayload.best_rank) + " of " + int(posPayload.funded_total)));
      sum.appendChild(el("span", "dimtxt", "Combined tracked on-chain balance: " + xslStr(posPayload.combined_balance_grains, 8) + " XSL"));
      sum.appendChild(el("span", "dimtxt", " · snapshot block " + int(posPayload.snapshot_height)));
    }
    const th = posPayload.thresholds || {};
    const thEl = $("rlThresholds");
    if (thEl) {
      thEl.textContent = "Tier cutoffs right now: Top 10 ≈ " + xsl2Str(th.top10_grains) + " XSL · Top 100 ≈ " + xsl2Str(th.top100_grains) + " XSL · Top 1,000 = " + xslStr(th.top1000_grains, 6) + " XSL. Ranks above #1,000 are exact; smaller balances show honest bounds unless inside the top file.";
    }
  }

  async function runLookup() {
    const inp = $("rlLookupInput");
    const out = $("rlLookupResult");
    if (!inp || !out) return;
    const val = (inp.value || "").trim();
    clearEl(out);
    if (!val) return;
    const btn = $("rlLookupBtn");
    if (btn) btn.disabled = true;
    try {
      const r = await fetch("api/v1/richlist/position?addr=" + encodeURIComponent(val), { credentials: "same-origin", cache: "no-store" });
      const j = await r.json();
      clearEl(out);
      if (!r.ok || !j.ok) {
        out.appendChild(el("p", "rl-err", (j && j.error) ? j.error : "Lookup failed."));
        return;
      }
      if (j.invalid_lookups && j.invalid_lookups.length) {
        out.appendChild(el("p", "rl-err", "Invalid Scruple address or checksum — check and paste the full address."));
        return;
      }
      if (j.lookup && j.lookup.length) {
        out.appendChild(positionCard(j.lookup[0], true));
      }
    } catch (_) {
      clearEl(out);
      out.appendChild(el("p", "rl-err", "Lookup request failed — check connection."));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // ---------- charts ----------
  let chartHoverT = null;
  function clearChartLayers(ids) { ids.forEach(id => { const n = $(id); if (n) clearEl(n); }); }

  function drawConcentration() {
    const s = payload && payload.snapshot;
    if (!s || !s.trends) return;
    const pts = (s.trends.points || []).filter(p => p && p.time && p.supply);
    const box = $("rlConcPlot");
    if (!box) return;
    clearEl(box);
    clearEl($("rlConcYAxis"));
    const legend = $("rlConcLegend");
    if (legend) clearEl(legend);

    const last = pts[pts.length - 1];
    if (!last || pts.length < 2) { box.appendChild(el("div", "rl-empty", "Not enough trend history yet.")); return; }
    const from = last.time - concDays * 86400;
    const data = pts.filter(p => p.time >= from);
    const v10 = p => (p.top10 / p.supply) * 100;
    const v100 = p => (p.top100 / p.supply) * 100;

    if (legend) {
      const lastD = data[data.length - 1];
      [[ "Top 10", v10(lastD), "rl-swatch c1" ], [ "Top 100", v100(lastD), "rl-swatch c2" ]].forEach(([name, val, sw]) => {
        const row = el("span", "rl-legitem");
        row.appendChild(el("i", sw));
        row.appendChild(document.createTextNode(name + " "));
        row.appendChild(el("b", null, pct1(val)));
        legend.appendChild(row);
      });
    }

    const W = 1000, H = 260, PAD_L = 6, PAD_R = 8, PAD_T = 8, PAD_B = 6;
    const t0 = data[0].time, t1 = last.time, span = Math.max(1, t1 - t0);
    const px = t => ((t - t0) / span) * W;
    const py = v => H - (Math.max(0, Math.min(100, v)) / 100) * H;
    const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none" }, "cb-svg");
    [100, 75, 50, 25, 0].forEach(v => {
      const y = py(v).toFixed(1);
      svg.appendChild(svgEl("line", { x1: 0, x2: W, y1: y, y2: y }, v === 0 ? "cb-base" : "cb-gridline"));
      $("rlConcYAxis").appendChild(el("span", null, v + "%"));
    });
    // gridline class helper injected via attribute? use cb-base/cb-ref style classes from brand.css
    const mkLine = (keyFn, cls) => {
      const d = data.map((p, i) => (i ? "L" : "M") + px(p.time).toFixed(1) + "," + py(keyFn(p)).toFixed(1)).join(" ");
      svg.appendChild(svgEl("path", { d }, cls));
    };
    // add custom stroke classes via brand.css .rl-l1 / .rl-l2
    mkLine(v100, "rl-l2");
    mkLine(v10, "rl-l1");
    box.appendChild(svg);

    // x labels
    const xa = $("rlConcXAxis");
    if (xa) {
      clearEl(xa);
      [0, 0.5, 1].forEach(f => {
        const t = t0 + span * f;
        const sp = el("span", null, dayUtc(t));
        sp.style.left = (f * 100) + "%";
        xa.appendChild(sp);
      });
    }

    // hover crosshair + dots + tooltip
    const cross = svgEl("line", { x1: 0, x2: 0, y1: 0, y2: H, visibility: "hidden" }, "cb-cross");
    const dot10 = svgEl("circle", { cx: 0, cy: 0, r: 5, visibility: "hidden" }, "rl-dot1");
    const dot100 = svgEl("circle", { cx: 0, cy: 0, r: 5, visibility: "hidden" }, "rl-dot2");
    svg.appendChild(cross); svg.appendChild(dot10); svg.appendChild(dot100);

    box.onpointermove = e => {
      const rect = box.getBoundingClientRect();
      if (!rect.width) return;
      const t = t0 + Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width)) * span;
      let best = data[0], bd = Infinity;
      for (const p of data) { const dd = Math.abs(p.time - t); if (dd < bd) { bd = dd; best = p; } }
      const x = px(best.time), y10 = py(v10(best)), y100 = py(v100(best));
      cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      dot10.setAttribute("cx", x); dot10.setAttribute("cy", y10); dot10.setAttribute("visibility", "visible");
      dot100.setAttribute("cx", x); dot100.setAttribute("cy", y100); dot100.setAttribute("visibility", "visible");
      showRlTip(pct1(v10(best)) + " Top 10 · " + pct1(v100(best)) + " Top 100", dayUtc(best.time) + " · block " + int(best.height), e.clientX, e.clientY);
    };
    box.onpointerleave = () => {
      cross.setAttribute("visibility", "hidden");
      dot10.setAttribute("visibility", "hidden");
      dot100.setAttribute("visibility", "hidden");
      hideRlTip();
    };
  }

  let rlTip = null;
  function ensureRlTip() {
    if (!rlTip || !document.body.contains(rlTip)) {
      rlTip = el("div", "hidden");
      rlTip.id = "rlTip";
      document.body.appendChild(rlTip);
    }
  }
  function showRlTip(l1, l2, cx, cy) {
    ensureRlTip();
    clearEl(rlTip);
    rlTip.appendChild(el("div", "cb-tip-main", l1));
    if (l2) rlTip.appendChild(el("div", "cb-tip-sub", l2));
    rlTip.classList.remove("hidden");
    const w = rlTip.offsetWidth || 170, h = rlTip.offsetHeight || 42;
    rlTip.style.left = Math.max(6, Math.min(window.innerWidth - w - 6, cx - w / 2)) + "px";
    rlTip.style.top = Math.max(6, cy - h - 12) + "px";
  }
  function hideRlTip() { if (rlTip) rlTip.classList.add("hidden"); }

  function drawUnmoved() {
    const s = payload && payload.snapshot;
    if (!s || !s.trends) return;
    const pts = (s.trends.points || []).filter(p => p && p.time && p.supply);
    const box = $("rlStillPlot");
    if (!box) return;
    clearEl(box);
    clearEl($("rlStillYAxis"));
    const legend = $("rlStillLegend");
    if (legend) clearEl(legend);
    const label = SPANS[ageIdx].label;
    const legName = "Unmoved " + label + "+";
    const valAt = p => (p.still && p.still[ageIdx] !== null && p.still[ageIdx] !== undefined && p.supply) ? (p.still[ageIdx] / p.supply) * 100 : null;
    const data = pts.filter(p => valAt(p) !== null);

    if (legend) {
      const lastD = data[data.length - 1];
      const row = el("span", "rl-legitem");
      row.appendChild(el("i", "rl-swatch c1"));
      row.appendChild(document.createTextNode(legName + " "));
      row.appendChild(el("b", null, lastD ? pct1(valAt(lastD)) : DASH));
      legend.appendChild(row);
    }

    if (data.length < 2) {
      const tr = s.trends;
      const startSec = Number(tr.chain_start || (pts[0] ? pts[0].time : 0)) + SPANS[ageIdx].days * 86400;
      const d = new Date(startSec * 1000);
      const when = d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });
      box.appendChild(el("div", "rl-empty", "Not enough age history yet — starts " + when + ", when the chain is " + label + " old."));
      return;
    }

    const W = 1000, H = 260;
    const t0 = data[0].time, t1 = data[data.length - 1].time, span = Math.max(1, t1 - t0);
    const px = t => ((t - t0) / span) * W;
    const py = v => H - (Math.max(0, Math.min(100, v)) / 100) * H;
    const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none" }, "cb-svg");
    [100, 75, 50, 25, 0].forEach(v => {
      const y = py(v).toFixed(1);
      svg.appendChild(svgEl("line", { x1: 0, x2: W, y1: y, y2: y }, v === 0 ? "cb-base" : "cb-gridline"));
      $("rlStillYAxis").appendChild(el("span", null, v + "%"));
    });
    const line = data.map((p, i) => (i ? "L" : "M") + px(p.time).toFixed(1) + "," + py(valAt(p)).toFixed(1)).join(" ");
    svg.appendChild(svgEl("path", { d: line + "L" + W + "," + H + "L0," + H + "Z" }, "cb-area"));
    svg.appendChild(svgEl("path", { d: line }, "rl-l1"));
    box.appendChild(svg);

    const xa = $("rlStillXAxis");
    if (xa) {
      clearEl(xa);
      [0, 0.5, 1].forEach(f => {
        const sp = el("span", null, dayUtc(t0 + span * f));
        sp.style.left = (f * 100) + "%";
        xa.appendChild(sp);
      });
    }
    const cross = svgEl("line", { x1: 0, x2: 0, y1: 0, y2: H, visibility: "hidden" }, "cb-cross");
    const dot = svgEl("circle", { cx: 0, cy: 0, r: 5, visibility: "hidden" }, "rl-dot1");
    svg.appendChild(cross); svg.appendChild(dot);
    box.onpointermove = e => {
      const rect = box.getBoundingClientRect();
      if (!rect.width) return;
      const t = t0 + Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width)) * span;
      let best = data[0], bd = Infinity;
      for (const p of data) { const dd = Math.abs(p.time - t); if (dd < bd) { bd = dd; best = p; } }
      const x = px(best.time), y = py(valAt(best));
      cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      dot.setAttribute("cx", x); dot.setAttribute("cy", y); dot.setAttribute("visibility", "visible");
      showRlTip(pct1(valAt(best)) + " " + legName, stampUtc(best.time) + " · block " + int(best.height), e.clientX, e.clientY);
    };
    box.onpointerleave = () => {
      cross.setAttribute("visibility", "hidden");
      dot.setAttribute("visibility", "hidden");
      hideRlTip();
    };
  }

  function drawMiningPie() {
    const s = payload && payload.snapshot;
    if (!s || !s.mining) return;
    const box = $("rlMinePlot");
    if (!box) return;
    clearEl(box);
    clearEl($("rlMineLegend"));
    const span = (s.mining.spans || []).find(sp => Number(sp.days) === Number(mineDays)) || (s.mining.spans || [])[0];
    const sub = $("rlMineSub");
    if (sub) sub.textContent = span ? (int(span.blocks) + " blocks, 1 XSL each") : "";
    if (!span || !span.blocks) { box.appendChild(el("div", "rl-empty", "No mining distribution data yet.")); return; }

    const defs = [
      { key: "pools", name: "Pools", col: "#8b5cf6", note: "Reward shared among 3 or more" },
      { key: "individuals", name: "Individuals", col: "#60a5fa", note: "Never shared a reward that way" },
      { key: "pending", name: "Too new", col: "#5c6672", note: "May still pay out like a pool" },
    ].filter(d => Number(span[d.key] || 0) > 0);

    const size = 210, cx = 105, cy = 105, r = 82;
    const svg = svgEl("svg", { viewBox: "0 0 " + size + " " + size, width: size, height: size }, "rl-pie-svg");
    let from = 0;
    const slices = defs.map(d => {
      const part = Number(span[d.key]) / Number(span.blocks);
      const item = { ...d, part, blocks: Number(span[d.key]) };
      const fromA = from;
      from += part;
      let node;
      const at = (turn, rad) => [cx + rad * Math.sin(2 * Math.PI * turn), cy - rad * Math.cos(2 * Math.PI * turn)];
      if (part >= 0.999) node = svgEl("circle", { cx, cy, r, fill: d.col }, "rl-slice");
      else {
        const [x1, y1] = at(fromA, r), [x2, y2] = at(from, r);
        node = svgEl("path", { d: "M" + cx + " " + cy + "L" + x1.toFixed(2) + " " + y1.toFixed(2) + "A" + r + " " + r + " 0 " + (part > 0.5 ? 1 : 0) + " 1 " + x2.toFixed(2) + " " + y2.toFixed(2) + "Z", fill: d.col }, "rl-slice");
      }
      svg.appendChild(node);
      return { ...item, node };
    });

    // inner ring cutout for modern donut look + center label
    svg.appendChild(svgEl("circle", { cx, cy, r: r * 0.58, fill: "#13161b" }, "rl-hole"));
    const centerTxt = svgEl("text", { x: cx, y: cy - 2, "text-anchor": "middle", class: "rl-pie-center" }, "");
    const centerSub = svgEl("text", { x: cx, y: cy + 18, "text-anchor": "middle", class: "rl-pie-sub" }, "of blocks");
    svg.appendChild(centerTxt); svg.appendChild(centerSub);

    const setCenter = (big, smallTxt) => {
      centerTxt.textContent = big;
      centerSub.textContent = smallTxt || "of blocks";
    };
    if (slices.length) setCenter(pct1(slices[0].part * 100), slices[0].name);

    const leg = $("rlMineLegend");
    slices.forEach((sl, idx) => {
      sl.node.addEventListener("pointerenter", () => {
        slices.forEach(o => o.node.classList.toggle("dim", o !== sl));
        setCenter(pct1(sl.part * 100), sl.name);
      });
      sl.node.addEventListener("pointerleave", () => {
        slices.forEach(o => o.node.classList.remove("dim"));
        setCenter(slices.length ? pct1(slices[0].part * 100) : DASH, slices[0] ? slices[0].name : "");
      });
      const row = el("div", "rl-mleg-row");
      const top = el("div", "rl-mleg-top");
      const dot = el("i", "rl-swatch");
      dot.style.backgroundColor = sl.col;
      top.appendChild(dot);
      top.appendChild(el("strong", null, pct1(sl.part * 100)));
      top.appendChild(el("span", "dimtxt", " " + sl.name));
      row.appendChild(top);
      row.appendChild(el("div", "rl-mleg-note dimtxt", sl.note + " · " + int(sl.blocks) + " blocks"));
      if (leg) leg.appendChild(row);
      void idx;
    });
    box.appendChild(svg);
  }

  function drawAllCharts() {
    drawConcentration();
    drawUnmoved();
    drawMiningPie();
  }

  // ---------- distribution ----------
  function distributionRows(s) {
    const fine = s.distribution || [];
    const decades = [];
    for (const r of fine) {
      const key = r.min === 0 ? 0 : Math.floor(Math.log10(r.min) + 1e-9);
      const last = decades[decades.length - 1];
      if (last && last.key === key) last.parts.push(r);
      else decades.push({ key, parts: [r] });
    }
    const merge = parts => ({
      min: parts[0].min, max: parts[parts.length - 1].max,
      addresses: parts.reduce((n, p) => n + Number(p.addresses || 0), 0),
      coins: parts.reduce((n, p) => n + Number(p.coins || 0), 0),
    });
    while (decades.length && merge(decades[decades.length - 1].parts).addresses === 0) decades.pop();
    const rows = [];
    let dust = [], dustCoins = 0, i = 0;
    for (; i < decades.length - 1; i++) {
      const c = merge(decades[i].parts).coins;
      if ((dustCoins + c) / Math.max(1, Number(s.supply || 1)) >= 0.0001) break;
      dustCoins += c;
      dust = dust.concat(decades[i].parts);
    }
    if (dust.length) rows.push(merge(dust));
    for (; i < decades.length; i++) {
      const whole = merge(decades[i].parts);
      if (s.supply && whole.coins / s.supply >= 0.1) rows.push(...decades[i].parts);
      else rows.push(whole);
    }
    while (rows.length && rows[rows.length - 1].addresses === 0) rows.pop();
    return rows;
  }

  function renderDistribution() {
    const s = payload && payload.snapshot;
    const tb = $("rlDistBody");
    if (!s || !tb) return;
    clearEl(tb);
    distributionRows(s).forEach(r => {
      const tr = document.createElement("tr");
      const label = r.max === null || r.max === undefined ? (edgeStr(r.min) + "+") : (edgeStr(r.min) + " – " + edgeStr(r.max));
      tr.appendChild(el("td", "rl-l", label));
      tr.appendChild(el("td", null, int(r.addresses)));
      tr.appendChild(el("td", null, pctStr(r.addresses, s.addresses)));
      tr.appendChild(el("td", null, xsl2Str(r.coins)));
      tr.appendChild(el("td", null, pctStr(r.coins, s.supply)));
      const tdBar = el("td", "rl-barcol");
      const bar = el("div", "rl-minibar");
      const fill = el("i");
      const share = s.supply ? (r.coins / s.supply) * 100 : 0;
      fill.style.width = Math.max(0.5, Math.min(100, share)).toFixed(2) + "%";
      bar.appendChild(fill); tdBar.appendChild(bar); tr.appendChild(tdBar);
      tb.appendChild(tr);
    });
  }

  // ---------- rich list table ----------
  function ownerHashSet() {
    const set = new Set();
    if (posPayload && Array.isArray(posPayload.watch_positions)) {
      posPayload.watch_positions.forEach(p => { if (p.hash) set.add(p.hash); });
    }
    return set;
  }
  const hashMemo = new Map();
  function hashOfAddr(a) {
    if (!a) return null;
    if (hashMemo.has(a)) return hashMemo.get(a);
    const out = _hashOfAddrUncached(a);
    if (hashMemo.size > 2500) hashMemo.clear();
    hashMemo.set(a, out);
    return out;
  }
  function _hashOfAddrUncached(a) {
    try {
      if (a && a.startsWith("xsl1:")) return a.slice(4).toLowerCase();
    } catch (_) {}
    // decode bech32m via simple bech32 decode (charset) to get 32-byte hash
    try {
      const s = a.trim(), pos = s.lastIndexOf("1");
      const data = s.slice(pos + 1, -6);
      const cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
      const vals = [];
      for (const ch of data) { const idx = cs.indexOf(ch); if (idx >= 0) vals.push(idx); }
      vals.shift(); // version byte in 5-bit groups
      let acc = 0, bits = 0; const out = [];
      for (const v of vals) {
        acc = (acc << 5) | v; bits += 5;
        if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); }
      }
      if (out.length !== 32) return null;
      return out.map(b => b.toString(16).padStart(2, "0")).join("");
    } catch (_) { return null; }
  }

  function renderTable() {
    const s = payload && payload.snapshot;
    const tb = $("rlTopBody");
    if (!s || !tb) return;
    clearEl(tb);
    const top = s.top || [];
    const myHashes = ownerHashSet();
    let rows = [];
    if (tableMode === "mine") {
      // build rows from position cards + enrich with top data when present
      const topByHash = new Map();
      top.forEach(r => { const h = hashOfAddr(r.address); if (h) topByHash.set(h, r); });
      (posPayload && posPayload.watch_positions ? posPayload.watch_positions : []).forEach(p => {
        const tr = topByHash.get(p.hash);
        rows.push(tr || {
          rank: p.rank || 0, rank_bound: p.rank_bound, unfunded: p.unfunded,
          address: p.address, balance: p.balance_grains || 0,
          ins: p.ins, outs: p.outs, first_in: p.first_in, last_in: p.last_in, first_out: p.first_out, last_out: p.last_out,
          multisig: p.multisig,
        });
      });
    } else {
      rows = tableMode === "top100" ? top.slice(0, 100) : top.slice(0, shownCount);
    }
    if (tableQuery) {
      const q = tableQuery.toLowerCase();
      const pool = tableMode === "mine" ? rows : top;
      rows = pool.filter(r => String(r.address || "").toLowerCase().includes(q) || String(r.rank || "").includes(q));
    }

    const title = $("rlTopTitle");
    if (title) {
      if (tableQuery) title.textContent = "Matches (" + rows.length + ")";
      else if (tableMode === "mine") title.textContent = "Your wallets (" + rows.length + ")";
      else if (tableMode === "top100") title.textContent = "Top " + Math.min(100, top.length);
      else title.textContent = "Top " + Math.min(shownCount, top.length);
    }

    if (!rows.length) {
      const tr = document.createElement("tr");
      const td = el("td", "dimtxt", tableMode === "mine" ? "No watch positions loaded yet." : "No matching addresses.");
      td.colSpan = 10; tr.appendChild(td); tb.appendChild(tr);
    } else {
      rows.forEach(r => {
        const h = hashOfAddr(r.address);
        const mine = h && myHashes.has(h);
        const tr = document.createElement("tr");
        if (mine) tr.className = "rl-mine";
        const rankTxt = (r.rank_known === false && r.rank_bound) ? ("> " + int(Number(String(r.rank_bound).replace(">", "")))) : (r.unfunded ? "—" : (r.rank ? String(r.rank) : "—"));
        tr.appendChild(el("td", "rl-l rl-rankc", rankTxt));
        const tdA = el("td", "rl-addr-td");
        const code = el("code", "rl-addr-cell", r.address || DASH);
        code.title = "Click to copy full address";
        code.addEventListener("click", () => copyText(r.address || ""));
        tdA.appendChild(code);
        if (mine) tdA.appendChild(el("span", "pill ok rl-youtag", "You"));
        if (r.multisig) tdA.appendChild(el("span", "pill rl-ms-tag", "multisig"));
        tr.appendChild(tdA);
        tr.appendChild(el("td", "rl-num", xslStr(r.balance, 8)));
        tr.appendChild(el("td", null, pctStr(r.balance, s.supply)));
        tr.appendChild(el("td", "rl-date", dateShort(r.first_in)));
        tr.appendChild(el("td", "rl-date", dateShort(r.last_in)));
        tr.appendChild(el("td", "rl-num", r.ins !== null && r.ins !== undefined ? int(r.ins) : DASH));
        tr.appendChild(el("td", "rl-date", dateShort(r.first_out)));
        tr.appendChild(el("td", "rl-date", dateShort(r.last_out)));
        tr.appendChild(el("td", "rl-num", r.outs ? int(r.outs) : "–"));
        tb.appendChild(tr);
      });
    }

    const more = $("rlMoreBtn");
    if (more) {
      const showMore = !tableQuery && tableMode === "top1000" && shownCount < top.length;
      more.classList.toggle("hidden", !showMore);
      more.textContent = "Show " + int(Math.min(100, top.length - shownCount)) + " more";
    }
  }

  // ---------- sync underline group helper ----------
  function bindTabs(containerId, onPick, getCurrent) {
    const box = $(containerId);
    if (!box) return;
    box.querySelectorAll("button").forEach(b => {
      b.addEventListener("click", () => {
        onPick(b);
        box.querySelectorAll("button").forEach(x => x.classList.toggle("on", x === b));
      });
    });
    void getCurrent;
  }

  function initStaticHandlers() {
    bindTabs("rlConcTabs", b => { concDays = Number(b.dataset.days) || 7; drawConcentration(); });
    bindTabs("rlMineTabs", b => { mineDays = Number(b.dataset.days) || 7; drawMiningPie(); });
    bindTabs("rlStillTabs", b => { ageIdx = Number(b.dataset.age) || 0; drawUnmoved(); });

    const f100 = $("rlF100"), fAll = $("rlFAll"), fMine = $("rlFMine");
    const syncModeBtns = () => {
      [f100, fAll, fMine].forEach(b => { if (b) b.classList.remove("on"); });
      const cur = tableMode === "top100" ? f100 : (tableMode === "top1000" ? fAll : fMine);
      if (cur) cur.classList.add("on");
    };
    if (f100) f100.addEventListener("click", () => { tableMode = "top100"; tableQuery = ""; if ($("rlTableSearch")) $("rlTableSearch").value = ""; syncModeBtns(); renderTable(); });
    if (fAll) fAll.addEventListener("click", () => { tableMode = "top1000"; tableQuery = ""; if ($("rlTableSearch")) $("rlTableSearch").value = ""; syncModeBtns(); renderTable(); });
    if (fMine) fMine.addEventListener("click", () => { tableMode = "mine"; tableQuery = ""; if ($("rlTableSearch")) $("rlTableSearch").value = ""; syncModeBtns(); renderTable(); });

    const more = $("rlMoreBtn");
    if (more) more.addEventListener("click", () => { shownCount = Math.min(1000, shownCount + 100); renderTable(); });
    const search = $("rlTableSearch");
    if (search) search.addEventListener("input", () => { tableQuery = (search.value || "").trim(); renderTable(); });

    const jump = $("rlJumpMine");
    if (jump) jump.addEventListener("click", () => {
      if (fMine) fMine.click();
      const panel = $("rlTopPanel");
      if (panel) panel.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    const lk = $("rlLookupBtn");
    if (lk) lk.addEventListener("click", runLookup);
    const li = $("rlLookupInput");
    if (li) li.addEventListener("keydown", e => { if (e.key === "Enter") runLookup(); });
    const pr = $("rlPosRefresh");
    if (pr) pr.addEventListener("click", () => { fetchPosition(); pr.blur(); });
  }

  // ---------- data fetching + polling ----------
  let lastDigest = null;
  async function fetchRich() {
    if (inFlight) return;
    inFlight = true;
    try {
      const r = await fetch("api/v1/richlist", { credentials: "same-origin", cache: "no-store" });
      if (!r.ok) return;
      const j = await r.json();
      if (!j || !j.ok) return;
      const dg = j.snapshot ? (j.snapshot.digest || j.snapshot.tip_hash || j.snapshot.height) : null;
      const changed = dg !== lastDigest;
      payload = j;
      if (changed) {
        lastDigest = dg;
        renderStatusAndTiles();
        renderDistribution();
        renderTable();
        drawAllCharts();
      } else {
        renderStatusAndTiles();
        if (tableQuery) renderTable();
      }
      renderPositions();
    } catch (_) {} finally {
      inFlight = false;
    }
  }

  async function fetchPosition() {
    if (inFlightPos) return;
    inFlightPos = true;
    try {
      const r = await fetch("api/v1/richlist/position", { credentials: "same-origin", cache: "no-store" });
      if (!r.ok) return;
      const j = await r.json();
      if (j && j.ok) {
        const key = JSON.stringify((j.watch_positions || []).map(p => [p.hash, p.rank, p.balance_grains, p.balance_source, p.ins, p.outs]));
        const changedP = key !== window._rlLastPosKey;
        posPayload = j;
        if (changedP || tableMode === "mine") {
          window._rlLastPosKey = key;
          renderPositions();
        }
        if (changedP && (tableMode === "mine" || tableQuery)) renderTable();
      }
    } catch (_) {} finally {
      inFlightPos = false;
    }
  }

  function tickAgeOnly() {
    if (!active || !payload || !payload.snapshot) return;
    const s = payload.snapshot;
    const age = $("rlTipAge"); if (age) age.textContent = agoStr(s.tip_time);
  }

  let bound = false;
  function setActive(v) {
    if (active === v) return;
    active = v;
    if (v) {
      if (!bound) { bound = true; initStaticHandlers(); }
      // DOM already holds last rendered view: only fetch (re-renders happen on digest/position change)
      if (!payload) {
        // first load: fetch will render once snapshot arrives
      } else {
        renderStatusAndTiles();
        renderPositions();
      }
      fetchRich();
      fetchPosition();
      if (!pollTimer) pollTimer = setInterval(() => {
        if (document.hidden) return;
        fetchRich();
        fetchPosition();
      }, 30000);
      if (!tickTimer) tickTimer = setInterval(tickAgeOnly, 1000);
    } else {
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
      hideRlTip();
    }
  }

  window.addEventListener("scruple-page", e => {
    const p = e.detail && e.detail.page;
    setActive(p === "richlist");
  });
  let lastRlW = window.innerWidth;
  window.addEventListener("resize", () => { if (active && window.innerWidth !== lastRlW) { lastRlW = window.innerWidth; drawAllCharts(); } lastRlW = window.innerWidth; });

  window.addEventListener("scruple-rich-jump", e => {
    const q = (e.detail && e.detail.query) ? String(e.detail.query) : "";
    const s = $("rlTableSearch");
    if (s) s.value = q;
    tableQuery = q;
    tableMode = "top1000";
    ["rlF100", "rlFAll", "rlFMine"].forEach(id => { const b = $(id); if (b) b.classList.remove("on"); });
    const fa = $("rlFAll"); if (fa) fa.classList.add("on");
    if (!active) setActive(true);
    renderTable();
    setTimeout(() => {
      const panel = $("rlTopPanel");
      if (panel) panel.scrollIntoView({ block: "start", behavior: "smooth" });
    }, 60);
  });

  if (location.hash.replace(/^#\/?/, "") === "richlist") setActive(true);
})();
