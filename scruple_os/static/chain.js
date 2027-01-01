"use strict";

/* ScrupleOS Chain Overview board (Page 3) — self-contained module loaded after app.js.
   Strict CSP: DOM nodes via createElement/textContent only; SVG namespace built by concat. */
(() => {
  const $ = id => document.getElementById(id);
  const SVG_NS = "http:" + "//www.w3.org/2000/svg";
  const DASH = "—";
  const LIVE_SECS = 420;
  const DOWN_SECS = 3600;

  const int = n => (n === null || n === undefined || !isFinite(Number(n)) ? DASH : Math.round(Number(n)).toLocaleString("en-US"));
  function sig(n, digits = 3) {
    if (!isFinite(n)) return DASH;
    if (n === 0) return "0";
    const d = Math.min(8, Math.max(0, digits - 1 - Math.floor(Math.log10(Math.abs(n)))));
    return n.toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
  }
  function scaled(n, units, base) {
    if (n === null || n === undefined || !isFinite(n)) return { v: DASH, sub: "" };
    let i = 0, v = n;
    while (v >= base && i < units.length - 1) { v /= base; i++; }
    return { v: i === 0 ? int(v) : sig(v), sub: units[i] || "" };
  }
  const hashrateP = h => scaled(h, ["H/s", "kH/s", "MH/s", "GH/s", "TH/s"], 1000);
  const bytesP = b => scaled(b, ["B", "kB", "MB", "GB"], 1000);
  const hashesP = h => scaled(h, ["", "k", "M", "G", "T", "P"], 1000);
  const pct = (f, d = 1) => (isFinite(f) ? (f * 100).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d }) + "%" : DASH);
  const signed = (f, d = 1) => (isFinite(f) ? (f >= 0 ? "+" : "−") + pct(Math.abs(f), d) : DASH);
  const plain = r => Number(r).toLocaleString("en-US", { maximumFractionDigits: r < 10 ? 2 : 1 });
  const gr = g => (g === null || g === undefined ? { v: DASH, sub: "" } : { v: int(g), sub: "gr" });
  const grB = r => (r === null || r === undefined ? { v: DASH, sub: "" } : { v: plain(r), sub: "gr/B" });
  const xsl = n => ({ v: typeof n === "number" ? int(n) : String(n), sub: "", icon: true });
  const T = (v, sub) => ({ v: String(v), sub: sub || "" });

  function dur(secs) {
    if (!isFinite(secs)) return DASH;
    const s = Math.max(0, Math.floor(secs));
    const units = [["y", 31536000], ["d", 86400], ["h", 3600], ["m", 60], ["s", 1]];
    for (let i = 0; i < units.length; i++) {
      const [name, size] = units[i];
      if (s >= size || i === units.length - 1) {
        const a = Math.floor(s / size);
        const next = units[i + 1];
        if (!next) return a + name;
        const b = Math.floor((s - a * size) / next[1]);
        return a + name + " " + String(b).padStart(next[0] === "d" ? 1 : 2, "0") + next[0];
      }
    }
    return DASH;
  }
  function clock(secs) {
    if (!isFinite(secs)) return DASH;
    const s = Math.max(0, Math.round(secs));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
    return h ? h + ":" + String(m).padStart(2, "0") + ":" + String(r).padStart(2, "0") : m + ":" + String(r).padStart(2, "0");
  }
  const dateTime = ts => new Date(ts * 1000).toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  const shortHash = h => (h && h.length > 16 ? h.slice(0, 8) + "…" + h.slice(-6) : (h || DASH));
  const workFromBits = hex => {
    const v = parseInt(String(hex || "0x0").slice(0, 10), 16) >>> 0;
    const exp = (v >>> 24) & 0xff, mant = v & 0xffffff;
    return mant > 0 ? Math.pow(2, 256 - 8 * (exp - 3)) / mant : 0;
  };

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
  function unitSvg(big) {
    const s = svgEl("svg", { "aria-hidden": "true" }, "xsl-ic" + (big ? " xsl-ic-big" : ""));
    const use = svgEl("use", { href: "#xsl-glyph" });
    s.appendChild(use);
    return s;
  }

  function derive(s, now) {
    const c = s.chain, p = s.params, B = s.blocks || [];
    const H = c.height, Tg = p.target_spacing, R = p.block_reward / p.grains;
    const n = B.length, tip = B[n - 1];
    if (!tip || !n) return null;
    const avgInterval = k => {
      const a = B[Math.max(0, n - 1 - k)];
      return tip[0] > a[0] ? (tip[1] - a[1]) / (tip[0] - a[0]) : NaN;
    };
    const hashrateOver = k => {
      const k2 = Math.min(k, n - 1);
      let w = 0;
      for (let i = n - k2; i < n; i++) w += B[i][2];
      const dt = tip[1] - B[n - 1 - k2][1];
      return dt > 0 ? w / dt : NaN;
    };
    const dayStart = now - 86400;
    let first = n;
    while (first > 0 && B[first - 1][1] >= dayStart) first--;
    const day = B.slice(first);
    const dayIntervals = [];
    for (let i = Math.max(1, first); i < n; i++) dayIntervals.push(Math.max(0, B[i][1] - B[i - 1][1]));
    const sum = (rows, col) => rows.reduce((a, r) => a + r[col], 0);
    const dayWork = sum(day, 2);
    const daySpan = day.length > 1 ? tip[1] - day[0][1] : NaN;
    const nextWork = workFromBits(c.next_target_bits);
    const pace = avgInterval(288) || Tg;
    const eta = height => tip[1] + (height - H) * pace - now;
    const L = p.epoch_length, G = p.epoch_lag;
    const epoch = H < L + G ? 0 : Math.floor((H - G) / L);
    const epochStart = epoch === 0 ? 0 : epoch * L + G;
    const nextRotation = (epoch + 1) * L + G;
    const supply = H * R;
    const perYear = (365 * 86400 / Tg) * R;
    const chainAge = now - c.genesis_time;
    const scheduled = Math.floor(chainAge / Tg);
    const nextRound = (Math.floor(H / 1000) + 1) * 1000;
    const nextBigRaw = Math.pow(10, Math.floor(Math.log10(Math.max(H, 1))) + 1);
    const nextBig = nextBigRaw === nextRound ? nextBigRaw * 10 : nextBigRaw;
    return {
      s, now, H, T: Tg, R, tip, supply, perYear, chainAge, nextWork, pace, eta, epoch, epochStart, nextRotation,
      tipAge: now - tip[1],
      ahead: H - scheduled,
      day, dayIntervals,
      dayTx: sum(day, 3) - day.length,
      dayBytes: sum(day, 4),
      dayFees: sum(day, 5),
      interval6: avgInterval(6), interval60: avgInterval(60),
      intervalDay: dayIntervals.length ? dayIntervals.reduce((a, b) => a + b, 0) / dayIntervals.length : NaN,
      rate60: hashrateOver(p.lwma_window || 60),
      rateDay: daySpan > 0 ? (dayWork - day[0][2]) / daySpan : NaN,
      diffChange: day.length ? nextWork / day[0][2] - 1 : NaN,
      nextRound, nextBig,
      year21m: new Date((tip[1] + (21e6 / R - H) * Tg) * 1000).getUTCFullYear(),
    };
  }

  // Row spec: [labelOrFn, valueFn] -> valueFn returns {v, sub, icon} or string
  const PANEL_SPECS = {
    price: {
      title: "Price",
      hero: true,
      rows: [
        ["Price", () => T("None")],
        ["24h change", () => T("None")],
        ["Market cap", () => T("0")],
      ],
    },
    supply: {
      title: "Supply",
      rows: [
        ["Circulating", m => xsl(m.supply)],
        ["Block reward", m => xsl(m.R)],
        ["Issued, last 24h", m => ({ v: int(m.day.length * m.R), sub: "target " + int(86400 / m.T * m.R), icon: true })],
        ["Issued per year", m => xsl(m.perYear)],
        ["Inflation, annualized", m => T(pct(m.perYear / m.supply, 0))],
        ["Inflation after 10 years", () => T("10.0%")],
        ["Maximum supply", () => T("No limit")],
        ["Halvings", () => T("Never")],
        ["Premine", () => T("None")],
        ["Smallest unit", () => ({ v: "0.00000001", sub: "1 grain", icon: true })],
      ],
    },
    protocol: {
      title: "Protocol",
      rows: [
        ["Signatures", () => T("SQIsign L1", "post-quantum")],
        ["Signature + key", () => T("176 B + 83 B")],
        ["Proof of work", () => T("RandomX", "CPU")],
        ["Hashing", () => T("BLAKE3")],
        ["Block target", m => T(clock(m.T))],
        ["Block size limit", () => T("1 MB")],
        ["Coinbase maturity", m => T(int(m.s.params.coinbase_maturity) + " blocks")],
        ["Minimum relay fee", () => T("1", "gr/B")],
        ["Dust floor", m => gr(m.s.params.dust_floor)],
      ],
    },
    milestones: {
      title: "Milestones",
      rows: [
        [m => "Block " + int(m.nextRound), m => { const e = m.eta(m.nextRound); return T(e < 0 ? "due now" : "in " + dur(e)); }],
        [m => "Block " + int(m.nextBig), m => { const e = m.eta(m.nextBig); return T(e < 0 ? "due now" : "in " + dur(e)); }],
        ["First birthday", m => T("in " + dur(m.s.chain.genesis_time + 365 * 86400 - m.now))],
        ["Passes 21,000,000", m => T("Year " + m.year21m)],
        ["Halving", () => T("Not happening")],
      ],
    },
    chain: {
      title: "Blockchain",
      rows: [
        ["Block height", m => ({ v: int(m.H), cls: "cb-big" })],
        ["Last block", m => T(dur(m.tipAge) + " ago")],
        ["Tip hash", m => ({ v: shortHash(m.s.chain.tip_hash), title: m.s.chain.tip_hash, copy: m.s.chain.tip_hash })],
        ["Chain age", m => T(dur(m.chainAge))],
        ["Against schedule", m => ({ v: (m.ahead >= 0 ? "+" : "−") + int(Math.abs(m.ahead)) + " blocks", sub: dur(Math.abs(m.ahead) * m.T) + " " + (m.ahead >= 0 ? "ahead" : "behind") })],
        ["Blocks, last 24h", m => ({ v: int(m.day.length), sub: "target " + int(86400 / m.T) })],
        ["Chain size", m => bytesP(m.s.chain.size_bytes)],
        ["UTXO set", m => T(int(m.s.chain.utxo_count))],
        ["Average block, 24h", m => { const p = bytesP(m.day.length ? m.dayBytes / m.day.length : NaN); return { v: p.v, sub: (p.sub || "") + " " + pct(m.dayBytes / Math.max(1, m.day.length) / 1e6, 2) + " full" }; }],
        ["Largest block", m => { const lb = m.s.chain.largest_block || [0, 0]; const p = bytesP(lb[1]); return { v: p.v, sub: (p.sub ? p.sub + " · " : "") + "#" + int(lb[0]) }; }],
      ],
    },
    blocktime: {
      title: "Block time",
      rows: [
        ["Target", m => T(clock(m.T))],
        ["Last 6 blocks", m => T(clock(m.interval6))],
        ["Last 60 blocks", m => T(clock(m.interval60))],
        ["Last 24h", m => T(clock(m.intervalDay))],
        ["Fastest / slowest, 24h", m => T(m.dayIntervals.length ? clock(Math.min(...m.dayIntervals)) + " / " + clock(Math.max(...m.dayIntervals)) : DASH)],
      ],
    },
    mining: {
      title: "Mining",
      rows: [
        ["Network hashrate", m => { const p = hashrateP(m.rate60); return { v: p.v, sub: (p.sub ? p.sub + " · " : "") + "60 blocks" }; }],
        ["Hashrate, 24h", m => hashrateP(m.rateDay)],
        ["Difficulty", m => { const p = hashesP(m.nextWork); return { v: p.v, sub: (p.sub ? p.sub + " " : "") + "hashes / block" }; }],
        ["Against genesis", m => T(sig(m.nextWork / (m.s.params.genesis_work || 1)) + "×")],
        ["Change, 24h", m => T(signed(m.diffChange))],
        ["Target bits", m => T(m.s.chain.next_target_bits)],
        ["Retarget", m => T("Every block", "LWMA-" + (m.s.params.lwma_window || 60))],
        ["Solo at 1 kH/s", m => T("1 block / " + dur(m.nextWork / 1000))],
        ["Chain work", m => { const p = hashesP(m.s.chain.total_work); return { v: p.v, sub: (p.sub ? p.sub + " " : "") + "hashes" }; }],
      ],
    },
    epoch: {
      title: "RandomX epoch",
      rows: [
        ["Epoch", m => T(int(m.epoch))],
        ["Next seed rotation", m => T("Block " + int(m.nextRotation))],
        ["Blocks to go", m => T(int(m.nextRotation - m.H))],
        ["Expected", m => ({ v: dateTime(m.now + m.eta(m.nextRotation)), sub: "in " + dur(m.eta(m.nextRotation)) })],
      ],
    },
    mempool: {
      title: "Mempool",
      rows: [
        ["Transactions", m => T(int(m.s.mempool.count))],
        ["Size", m => bytesP(m.s.mempool.bytes)],
        ["Pending fees", m => gr(m.s.mempool.fees)],
        ["Fee rate, low / mid / high", m => { const q = m.s.mempool; return q.count ? { v: plain(q.rate_min) + " / " + plain(q.rate_median) + " / " + plain(q.rate_max), sub: "gr/B" } : T(DASH); }],
        ["Next block", m => { const q = m.s.mempool; return q.count ? { v: pct(Math.min(1, q.bytes / 1e6), 2), sub: "full" } : T("Coinbase only"); }],
      ],
    },
    tx: {
      title: "Transactions",
      rows: [
        ["All time", m => T(int(m.s.chain.total_txs))],
        ["Excluding coinbase", m => T(int(m.s.chain.total_txs - m.H - 1))],
        ["Last 24h", m => ({ v: int(m.dayTx), sub: "excl. coinbase" })],
        ["Per block, 24h", m => T(m.day.length ? sig(m.dayTx / m.day.length, 2) : DASH)],
        ["Fees paid, 24h", m => gr(m.dayFees)],
        ["Median fee, 24h", m => gr(m.s.fees_24h ? m.s.fees_24h.median_fee : null)],
        ["Median fee rate, 24h", m => grB(m.s.fees_24h ? m.s.fees_24h.rate_median : null)],
        ["Average size, 24h", m => (m.s.fees_24h && m.s.fees_24h.avg_tx_bytes ? bytesP(m.s.fees_24h.avg_tx_bytes) : T(DASH))],
        ["Fees paid, all time", m => gr(m.s.chain.total_fees)],
      ],
    },
    node: {
      title: "Node",
      rows: [
        ["Peers connected", m => ({ v: int(m.s.node.connected_peers), sub: int(m.s.node.outbound) + " out · " + int(m.s.node.inbound) + " in" })],
        ["Peers known", m => ({ v: m.s.node.known_peers !== null && m.s.node.known_peers !== undefined ? int(m.s.node.known_peers) : DASH, title: "Known peer addresses in node address manager" })],
        ["Peers at tip", m => T(int(m.s.node.peers_at_tip) + " of " + int(m.s.node.connected_peers))],
        ["Median ping", m => (m.s.node.median_rtt_ms !== null && m.s.node.median_rtt_ms !== undefined ? T(int(m.s.node.median_rtt_ms), "ms") : T(DASH))],
        ["Sync", m => { const bh = Math.max(Number(m.s.chain.header_height || 0), Number(m.s.node.best_peer_height || 0)) - m.H; return T(bh > 0 ? int(bh) + " behind" : "In sync"); }],
        ["Banned peers", m => T(int(m.s.node.banned))],
        ["Double-spend proofs", m => T(int(m.s.node.dsproofs))],
        ["Clock warnings", m => T(int(m.s.node.clock_skew_warnings))],
      ],
    },
  };

  const PANEL_IDS = {
    price: "cbDlPrice", supply: "cbDlSupply", protocol: "cbDlProtocol", milestones: "cbDlMilestones",
    chain: "cbDlChain", blocktime: "cbDlBlockTime", mining: "cbDlMining", epoch: "cbDlEpoch",
    mempool: "cbDlMempool", tx: "cbDlTx", node: "cbDlNode",
  };

  const rowRefs = [];
  const valCache = new WeakMap();
  let boardBuilt = false;
  let latestBodyRows = [];

  function buildBoardDom() {
    if (boardBuilt) return;
    boardBuilt = true;
    Object.keys(PANEL_SPECS).forEach(key => {
      const dl = $(PANEL_IDS[key]);
      if (!dl) return;
      clearEl(dl);
      PANEL_SPECS[key].rows.forEach(([lbl, fn]) => {
        const wrap = el("div", "cbkv-row");
        const dt = el("dt", "cb-k");
        const dd = el("dd", "cb-v");
        wrap.appendChild(dt); wrap.appendChild(dd);
        dl.appendChild(wrap);
        rowRefs.push({ dt, dd, label: lbl, get: fn });
      });
    });

    const hero = $("cbPriceHero");
    if (hero) {
      clearEl(hero);
      hero.appendChild(el("span", null, "1"));
      hero.appendChild(unitSvg(true));
      hero.appendChild(el("span", "cb-eq", "="));
      hero.appendChild(el("span", null, "1"));
      hero.appendChild(unitSvg(true));
    }

    const tb = $("cbLatestBody");
    if (tb) {
      clearEl(tb);
      latestBodyRows = [];
      for (let i = 0; i < 6; i++) {
        const tr = document.createElement("tr");
        const cells = [];
        for (let j = 0; j < 5; j++) {
          const td = el("td", j === 0 ? "cb-num-strong" : "", DASH);
          tr.appendChild(td); cells.push(td);
        }
        tb.appendChild(tr);
        latestBodyRows.push(cells);
      }
    }

    const tip = el("div", "hidden");
    tip.id = "cbTip";
    tip.setAttribute("role", "status");
    document.body.appendChild(tip);
  }

  function setVal(dd, val) {
    const norm = (typeof val === "object" && val !== null) ? val : { v: String(val), sub: "" };
    const key = String(norm.v) + "\u0001" + String(norm.sub || "") + (norm.icon ? "1" : "0") + "|" + String(norm.cls || "") + "|" + String(norm.title || "");
    if (valCache.get(dd) === key) return;
    valCache.set(dd, key);
    clearEl(dd);
    if (norm.cls) dd.className = "cb-v " + norm.cls; else dd.className = "cb-v";
    if (norm.title) dd.title = norm.title; else dd.removeAttribute("title");
    if (norm.copy) {
      dd.classList.add("cb-copyable");
      dd.onclick = () => copyText(norm.copy);
    } else {
      dd.onclick = null;
      dd.classList.remove("cb-copyable");
    }
    dd.appendChild(document.createTextNode(norm.v));
    if (norm.icon) dd.appendChild(unitSvg(false));
    if (norm.sub) dd.appendChild(el("small", "cb-sub", norm.sub));
  }

  function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text);
    } catch (_) {}
  }

  let boardPayload = null;
  let lastSnap = null;
  let clockOffset = 0;

  function showTip(l1, l2, cx, cy) {
    const tip = $("cbTip");
    if (!tip) return;
    clearEl(tip);
    tip.appendChild(el("div", "cb-tip-main", l1));
    if (l2) tip.appendChild(el("div", "cb-tip-sub", l2));
    tip.classList.remove("hidden");
    const w = tip.offsetWidth || 140, h = tip.offsetHeight || 44;
    const left = Math.max(6, Math.min(window.innerWidth - w - 6, cx - w / 2));
    const top = Math.max(6, cy - h - 12);
    tip.style.left = left + "px";
    tip.style.top = top + "px";
  }
  function hideTip() {
    const tip = $("cbTip");
    if (tip) tip.classList.add("hidden");
  }

  function drawBars(box, bars, opts) {
    if (!box) return;
    const W = Math.max(80, Math.round(box.clientWidth || 280));
    const H = Math.max(60, Math.round(box.clientHeight || 110));
    clearEl(box);
    const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", "aria-label": opts.label || "" }, "cb-svg");
    const top = 6, base = H - 4, n = Math.max(1, bars.length);
    const gap = W / n >= 5 ? 2 : 1;
    const bw = (W - gap * (n - 1)) / n;
    const ymax = Math.max(opts.floor || 1, ...bars.map(b => b.v));
    const Y = v => top + (1 - Math.min(1, Math.max(0, v / ymax))) * (base - top);
    const pathParts = [];
    bars.forEach((b, i) => {
      if (b.v <= 0) return;
      const x = i * (bw + gap), y = Y(b.v);
      const hh = Math.max(1, base - y);
      pathParts.push("M" + x.toFixed(1) + "," + (y + Math.min(2, hh / 2)).toFixed(1) + "h" + Math.max(1, bw - 1).toFixed(1) + "v" + hh.toFixed(1) + "h" + (-Math.max(1, bw - 1)).toFixed(1) + "Z");
    });
    svg.appendChild(svgEl("path", { d: pathParts.join(" ") }, "cb-bars"));
    if (opts.ref) svg.appendChild(svgEl("line", { x1: 0, x2: W, y1: Y(opts.ref), y2: Y(opts.ref) }, "cb-ref"));
    svg.appendChild(svgEl("line", { x1: 0, x2: W, y1: base, y2: base }, "cb-base"));
    box.appendChild(svg);

    if (!box._cbBound) {
      box._cbBound = true;
      box.addEventListener("pointermove", e => {
        if (!box._bars || !box._bars.length) return;
        const rect = box.getBoundingClientRect();
        if (!rect.width) return;
        const nn = box._bars.length;
        const idx = Math.max(0, Math.min(nn - 1, Math.floor(((e.clientX - rect.left) / rect.width) * nn)));
        const bb = box._bars[idx];
        const highlight = box._highlight;
        if (highlight) {
          const xSvg = idx * (bw + gap), ySvg = Y(bb.v);
          highlight.setAttribute("x", xSvg.toFixed(1));
          highlight.setAttribute("y", ySvg.toFixed(1));
          highlight.setAttribute("width", Math.max(1, bw).toFixed(1));
          highlight.setAttribute("height", Math.max(1, base - ySvg).toFixed(1));
          highlight.setAttribute("visibility", "visible");
        }
        showTip(box._opts.tipL1(bb, idx), box._opts.tipL2(bb, idx), e.clientX, e.clientY);
      });
      box.addEventListener("pointerleave", () => {
        if (box._highlight) box._highlight.setAttribute("visibility", "hidden");
        hideTip();
      });
    }
    // highlight rect on top
    const hi = svgEl("rect", { x: 0, y: 0, width: 0, height: 0, visibility: "hidden" }, "cb-hi");
    svg.appendChild(hi);
    box._highlight = hi;
    box._bars = bars;
    box._opts = opts.tipOpts;
  }

  function drawIntervals() {
    const s = lastSnap;
    if (!s || !s.blocks || s.blocks.length < 2) return;
    const B = s.blocks, Tg = s.params.target_spacing || 300;
    const bars = [];
    for (let i = Math.max(1, B.length - 60); i < B.length; i++) {
      bars.push({ v: Math.max(0, B[i][1] - B[i - 1][1]), h: B[i][0] });
    }
    drawBars($("cbChartIntervals"), bars, {
      label: "Last 60 block intervals",
      ref: Tg, floor: Tg * 2,
      tipOpts: {
        tipL1: b => clock(b.v) + " interval",
        tipL2: b => "block " + int(b.h) + " · target " + clock(Tg),
      },
    });
    const l = $("cbCapIntervalsL"), r = $("cbCapIntervalsR");
    if (l) l.textContent = "Last " + bars.length + " block intervals";
    if (r) r.textContent = "dashed: " + clock(Tg) + " target";
  }

  function drawHashrate() {
    const s = lastSnap;
    const box = $("cbChartHashrate");
    if (!s || !box || !s.series || !s.params) return;
    const Tg = s.params.target_spacing || 300;
    const pts = s.series.filter(r => r && r[0] > 0).map(r => ({ h: r[0], t: r[1], y: r[2] / Tg }));
    const W = Math.max(80, Math.round(box.clientWidth || 280));
    const H = Math.max(60, Math.round(box.clientHeight || 110));
    clearEl(box);
    if (pts.length < 2) return;
    const top = 8, base = H - 4;
    const t0 = pts[0].t, t1 = pts[pts.length - 1].t;
    const ymax = Math.max(...pts.map(p => p.y), 1) * 1.06;
    const X = t => ((t - t0) / Math.max(1, t1 - t0)) * W;
    const Y = y => top + (1 - y / ymax) * (base - top);
    const line = pts.map((p, i) => (i ? "L" : "M") + X(p.t).toFixed(1) + "," + Y(p.y).toFixed(1)).join(" ");
    const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", "aria-label": "Network hashrate implied by difficulty since genesis" }, "cb-svg");
    svg.appendChild(svgEl("path", { d: line + "L" + W + "," + base + "L0," + base + "Z" }, "cb-area"));
    svg.appendChild(svgEl("path", { d: line }, "cb-line"));
    svg.appendChild(svgEl("line", { x1: 0, x2: W, y1: base, y2: base }, "cb-base"));
    const cross = svgEl("line", { x1: 0, x2: 0, y1: top, y2: base, visibility: "hidden" }, "cb-cross");
    const dot = svgEl("circle", { cx: 0, cy: 0, r: 4, visibility: "hidden" }, "cb-dot");
    svg.appendChild(cross); svg.appendChild(dot);
    box.appendChild(svg);
    if (!box._cbBound) {
      box._cbBound = true;
      box.addEventListener("pointermove", e => {
        const m = box._pts;
        if (!m || m.pts.length < 2) return;
        const r = box.getBoundingClientRect();
        if (!r.width) return;
        const t = m.t0 + Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * (m.t1 - m.t0);
        let best = m.pts[0];
        for (const p of m.pts) if (Math.abs(p.t - t) < Math.abs(best.t - t)) best = p;
        const x = m.X(best.t), y = m.Y(best.y);
        if (m.cross) { m.cross.setAttribute("x1", x); m.cross.setAttribute("x2", x); m.cross.setAttribute("visibility", "visible"); }
        if (m.dot) { m.dot.setAttribute("cx", x); m.dot.setAttribute("cy", y); m.dot.setAttribute("visibility", "visible"); }
        const hp = hashrateP(best.y);
        showTip(hp.v + (hp.sub ? " " + hp.sub : ""), "block " + int(best.h) + " · " + dateTime(best.t), r.left + x, r.top + y);
      });
      box.addEventListener("pointerleave", () => {
        if (box._m && box._m.cross) box._m.cross.setAttribute("visibility", "hidden");
        if (box._m && box._m.dot) box._m.dot.setAttribute("visibility", "hidden");
        hideTip();
      });
    }
    box._m = { pts, t0, t1, X, Y, cross, dot };
    const pk = hashrateP(ymax / 1.06);
    const l = $("cbCapHashL"), r = $("cbCapHashR");
    if (l) l.textContent = "Hashrate since genesis";
    if (r) r.textContent = "peak " + pk.v + (pk.sub ? " " + pk.sub : "");
  }

  function drawTxHours() {
    const s = lastSnap;
    if (!s || !s.blocks || !s.blocks.length) return;
    const HOURS = 48, B = s.blocks;
    const end = Math.floor(B[B.length - 1][1] / 3600);
    const counts = new Array(HOURS).fill(0);
    for (const r of B) {
      const i = HOURS - 1 - (end - Math.floor(r[1] / 3600));
      if (i >= 0 && i < HOURS) counts[i] += Math.max(0, (r[3] || 1) - 1);
    }
    const bars = counts.map((v, i) => {
      const d = new Date((end - (HOURS - 1 - i)) * 3600000);
      const lbl = d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
      return { v, label: lbl };
    });
    drawBars($("cbChartTx"), bars, {
      label: "Transactions per hour, coinbase excluded",
      floor: 4,
      tipOpts: {
        tipL1: b => int(b.v) + " tx",
        tipL2: b => "hour from " + b.label,
      },
    });
    const l = $("cbCapTxL"), r = $("cbCapTxR");
    if (l) l.textContent = "Transactions per hour, last 48h";
    if (r) r.textContent = "peak " + int(Math.max(...counts));
  }

  function drawAllCharts() {
    drawIntervals();
    drawHashrate();
    drawTxHours();
  }

  function render(now) {
    const s = boardPayload && boardPayload.snapshot;
    if (!s) return;
    const m = derive(s, now);
    if (!m) return;
    rowRefs.forEach(r => {
      const lbl = typeof r.label === "function" ? r.label(m) : r.label;
      if (r.dt.textContent !== lbl) r.dt.textContent = lbl;
      setVal(r.dd, r.get(m));
    });

    const B = s.blocks || [];
    const tb = $("cbLatestBody");
    if (tb) {
      const rows = [];
      for (let i = B.length - 1; i >= Math.max(1, B.length - 6); i--) rows.push(i);
      rows.forEach((bi, rowIdx) => {
        const cells = latestBodyRows[rowIdx];
        if (!cells) return;
        const r = B[bi], prev = B[bi - 1] || B[bi];
        const vals = [int(r[0]), dur(now - r[1]), clock(Math.max(0, r[1] - prev[1])), int(r[3]), bytesP(r[4]).v + (bytesP(r[4]).sub ? " " + bytesP(r[4]).sub : "")];
        vals.forEach((txt, ci) => { if (cells[ci].textContent !== txt) cells[ci].textContent = txt; });
      });
    }

    const meter = $("cbEpochMeter");
    if (meter) {
      const frac = Math.max(0, Math.min(1, (m.H - m.epochStart) / Math.max(1, m.nextRotation - m.epochStart)));
      meter.firstChild.style.width = (frac * 100).toFixed(2) + "%";
    }

    const foot = $("cbFullTipHash");
    if (foot && foot.textContent !== s.chain.tip_hash) foot.textContent = s.chain.tip_hash;

    // Live status from generated_at + clockOffset (reference formula)
    const age = now - Number(s.generated_at || boardPayload.fetched_at || now);
    const st = $("cbStatus"), stTxt = $("cbStatusText");
    if (st && stTxt) {
      let state = "ok", txt = "";
      if (age < LIVE_SECS) { state = "ok"; txt = "Live · node checked in " + dur(age) + " ago"; }
      else if (age < DOWN_SECS) { state = "warn"; txt = "Stale · node last checked in " + dur(age) + " ago"; }
      else { state = "bad"; txt = "Node offline · last seen " + dur(age) + " ago"; }
      st.className = "chip " + state;
      stTxt.textContent = txt;
    }
  }

  function renderMeta() {
    if (!boardPayload) return;
    const s = boardPayload.snapshot;
    if (s) {
      const net = $("cbNet");
      if (net) net.textContent = s.network || "mainnet";
    }
    const src = $("cbSource");
    if (src) {
      if (boardPayload.stale_cache) { src.textContent = "upstream unreachable · cached"; src.className = "pill warn"; }
      else if (boardPayload.error && !boardPayload.has_snapshot) { src.textContent = "fetch failed · retrying"; src.className = "pill bad"; }
      else { src.textContent = "server-cached snapshot"; src.className = "pill"; }
    }
    const cc = $("cbCrossChip"), data = boardPayload.node_crosscheck;
    if (cc) {
      if (!data) { cc.classList.add("hidden"); }
      else {
        cc.classList.remove("hidden");
        if (data.tip_hash_match === false) {
          cc.className = "pill warn";
          cc.textContent = "our node tip differs";
          cc.title = "Upstream tip hash differs from our node at equal height";
        } else if (data.height_diff !== null && data.height_diff !== undefined && Math.abs(data.height_diff) >= 2) {
          cc.className = "pill warn";
          cc.textContent = "our node " + (data.height_diff > 0 ? (data.height_diff + " blk behind") : (Math.abs(data.height_diff) + " blk ahead"));
          cc.title = "Height comparison against our node RPC";
        } else {
          cc.className = "pill ok";
          cc.textContent = "cross-checked · our node ✓";
          cc.title = "Height/hash cross-checked against our node RPC";
        }
      }
    }
  }

  let fetchSeq = 0, fetchAbort = null, inFlight = false;
  async function fetchBoard() {
    if (inFlight) return;
    inFlight = true;
    const seq = ++fetchSeq;
    if (fetchAbort) fetchAbort.abort();
    fetchAbort = new AbortController();
    try {
      const r = await fetch("api/v1/chain-board", { credentials: "same-origin", signal: fetchAbort.signal, cache: "no-store" });
      if (!r.ok || seq !== fetchSeq) return;
      const dtMs = Date.parse(r.headers.get("date") || "");
      if (isFinite(dtMs) && Math.abs(dtMs - Date.now()) > 30000) clockOffset = dtMs - Date.now();
      const j = await r.json();
      if (seq !== fetchSeq || !j || !j.ok) return;
      const fresh = !lastSnap || (j.snapshot && j.snapshot.chain.tip_hash !== lastSnap.tip_hash);
      boardPayload = j;
      lastSnap = j.snapshot || null;
      if (fresh && lastSnap) { drawAllCharts(); chartsDrawnTip = lastSnap.chain.tip_hash; }
      renderMeta();
      render((Date.now() + clockOffset) / 1000);
    } catch (e) {
      if (e && e.name !== "AbortError") {
        const src = $("cbSource");
        if (src && !lastSnap) { src.textContent = "waiting for data"; src.className = "pill warn"; }
      }
    } finally {
      inFlight = false;
    }
  }

  let active = false, tickTimer = null, pollTimer = null;

  function tickLoop() {
    if (!active || !boardPayload || !boardPayload.snapshot) return;
    render((Date.now() + clockOffset) / 1000);
  }

  let chartsDrawnTip = null;
  function ensureCharts() {
    const tipNow = lastSnap && lastSnap.chain ? lastSnap.chain.tip_hash : null;
    if (tipNow !== chartsDrawnTip || !chartsDrawnTip) {
      drawAllCharts();
      chartsDrawnTip = tipNow;
    }
  }

  function setActive(v) {
    if (active === v) return;
    active = v;
    if (v) {
      buildBoardDom();
      lastSnap = boardPayload && boardPayload.snapshot ? boardPayload.snapshot : lastSnap;
      renderMeta();
      tickLoop();
      ensureCharts();
      if (!tickTimer) tickTimer = setInterval(tickLoop, 1000);
      if (!pollTimer) pollTimer = setInterval(() => { if (!document.hidden) fetchBoard(); }, 25000);
      fetchBoard();
    } else {
      if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      hideTip();
    }
  }

  window.addEventListener("scruple-page", e => {
    const p = e.detail && e.detail.page;
    setActive(p === "chain");
  });

  let lastResizeW = window.innerWidth;
  window.addEventListener("resize", () => {
    if (active && window.innerWidth !== lastResizeW) { lastResizeW = window.innerWidth; drawAllCharts(); chartsDrawnTip = lastSnap && lastSnap.chain ? lastSnap.chain.tip_hash : chartsDrawnTip; }
    lastResizeW = window.innerWidth;
  });
  let lastRoWidth = 0;
  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(entries => {
      if (!active || !entries || !entries.length) return;
      const w = Math.round(entries[0].contentRect.width);
      if (w > 0 && w !== lastRoWidth) {
        lastRoWidth = w;
        drawAllCharts();
        chartsDrawnTip = lastSnap && lastSnap.chain ? lastSnap.chain.tip_hash : chartsDrawnTip;
      }
    });
    ["cbChartIntervals", "cbChartHashrate", "cbChartTx"].forEach(id => {
      const n = $(id);
      if (n) ro.observe(n);
    });
  }

  // self-start if opened directly on #/chain
  if (location.hash.replace(/^#\/?/, "") === "chain") setActive(true);
})();
