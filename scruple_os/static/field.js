"use strict";

/* ScrupleOS Field board — DiDo-inspired bubble field on real Scruple chain & fleet data.
   Entities: top holders (share of supply vs net in/outflow balance), most active rich-list
   addresses, or fleet miners. Bubble size encodes balance/H/s/tx-count; outer ring segments
   encode real ratios (ins vs outs, or accepted vs rejected); orbit rings mark leaders.
   Pure original canvas physics & renderer, strict CSP safe, zero fake prices. */
(() => {
  const $ = id => document.getElementById(id);

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  function clearEl(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }

  const int = n => (n === null || n === undefined || !isFinite(Number(n)) ? "—" : Math.round(Number(n)).toLocaleString("en-US"));
  function xslStr(grains, places = 4) {
    if (grains === null || grains === undefined) return "—";
    const g = Math.round(Number(grains));
    const whole = Math.floor(g / 1e8);
    const frac = String(Math.abs(g % 1e8)).padStart(8, "0").slice(0, places);
    return whole.toLocaleString("en-US") + "." + frac;
  }
  function hpsStr(v) {
    const n = Number(v || 0);
    if (n >= 1e6) return (n / 1e6).toFixed(2) + " MH/s";
    if (n >= 1000) return (n / 1000).toFixed(2) + " kH/s";
    return Math.round(n) + " H/s";
  }
  function dateUtc(at) {
    if (!at || !at.time) return "—";
    return new Date(Number(at.time) * 1000).toISOString().slice(0, 10);
  }

  // Deterministic 0..1 hash jitter from string so bubbles spread without flicker
  function jitter(str, salt) {
    let h = 2166136261 ^ (salt || 0);
    const s = String(str);
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
    return ((h >>> 0) % 10000) / 10000;
  }

  const WATCH_KEY = "scrupleos.fieldWatch.v1";
  let watchList = [];
  try {
    const saved = JSON.parse(localStorage.getItem(WATCH_KEY) || "[]");
    if (Array.isArray(saved)) watchList = saved.filter(x => typeof x === "string").slice(0, 50);
  } catch (_) {}
  function saveWatch() {
    try { localStorage.setItem(WATCH_KEY, JSON.stringify(watchList.slice(0, 50))); } catch (_) {}
  }

  let active = false, rafId = null, lastT = 0, pollTimer = null, cdTimer = null;
  let rich = null, fleet = null, loadedAt = 0;
  let mode = "holders"; // holders | active | workers
  let viewMode = "field"; // field | cards
  let searchQuery = "";
  let selectedKey = null, hoverKey = null;
  let recentKeys = [];
  let entities = [], byKey = new Map();
  let lastListSig = "", tickerSig = "";
  let filters = { minBal: 0, hideMs: false, flow: "all", activeOnly: false };
  let dynLeft = "", dynRight = "";
  const MON = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
  function monDay(ts) { const d = new Date(Number(ts) * 1000); return MON[d.getUTCMonth()] + " " + d.getUTCDate(); }

  // ---------- entity normalizers ----------
  function baseEntities() {
    const out = [];
    if (mode === "workers") {
      const ws = (fleet && Array.isArray(fleet.workers)) ? fleet.workers : [];
      const maxH = Math.max(100, ...ws.map(w => Number(w.hashrate_hps || 0)));
      ws.forEach(w => {
        if (!w || !w.worker_id) return;
        const acc = Number(w.accepted || 0), rej = Number(w.rejected || 0);
        const inF = (acc + rej) > 0 ? acc / (acc + rej) : 0.5;
        const hps = Number(w.hashrate_hps || 0);
        out.push({
          key: "worker:" + w.worker_id, isAddr: false, rankNum: null,
          badge: String(w.worker_id).slice(0, 18), pillVal: hpsStr(hps),
          full: String(w.worker_id), sub: String(w.rig_id || "pool").replace("pool/", ""),
          balanceText: hpsStr(hps), pctText: w.active ? "active" : (w.status || "offline"),
          xFrac: Math.max(0.06, Math.min(0.94, ((Number(w.hours_today) || 0) / 24) + (jitter(w.worker_id, 3) - 0.5) * 0.04)),
          sizeVal: Math.max(30, hps), inFrac: inF, yFrac: Math.max(0.08, Math.min(0.96, hps / maxH)), rPx: Math.max(10, Math.min(30, Math.sqrt(Math.max(30, hps)) * 1.1)),
          detail: [
            ["Worker", String(w.worker_id)],
            ["Pool / mode", String(w.rig_id || w.mode || "—")],
            ["Hashrate", hpsStr(hps)],
            ["Status", w.status || (w.active ? "active" : "offline")],
            ["Accepted / rejected", int(acc) + " / " + int(rej)],
            ["Uptime", w.uptime_secs ? (Math.round(w.uptime_secs / 3600 * 10) / 10) + " h" : "—"],
            ["Hours today", w.hours_today !== null && w.hours_today !== undefined ? Number(w.hours_today).toFixed(2) + " h" : "—"],
          ],
          yAxisVal: hps, xLabelText: (Number(w.hours_today) || 0).toFixed(1) + "h today",
          detailTitle: String(w.worker_id),
        });
      });
      return out;
    }

    const rows = (rich && rich.snapshot && Array.isArray(rich.snapshot.top)) ? rich.snapshot.top : [];
    const supply = (rich && rich.snapshot && rich.snapshot.supply) || 1;
    let pool = [];
    if (mode === "holders") {
      pool = rows.slice(0, 250).filter(r => {
        const xsl = Number(r.balance || 0) / 1e8;
        if (xsl < filters.minBal) return false;
        if (filters.hideMs && r.multisig) return false;
        const f = (Number(r.ins || 0) - Number(r.outs || 0)) / Math.max(1, Number(r.ins || 0) + Number(r.outs || 0));
        if (filters.flow === "inflow" && f <= 0) return false;
        if (filters.flow === "outflow" && f >= 0) return false;
        return true;
      });
    } else {
      pool = rows.slice(0, 1000).filter(r => {
        if (filters.hideMs && r.multisig) return false;
        return true;
      }).sort((a, b) => (Number(b.ins || 0) + Number(b.outs || 0)) - (Number(a.ins || 0) + Number(a.outs || 0))).slice(0, 90);
    }

    const lastTs = pool.map(r => (r.last_in && r.last_in.time) ? Number(r.last_in.time) : ((r.first_in && r.first_in.time) ? Number(r.first_in.time) : 0));
    const minLX = lastTs.length ? Math.min(...lastTs) : 0, maxLX = lastTs.length ? Math.max(...lastTs) : 1;
    const outLogs = pool.map(r => Math.log10(1 + Number(r.outs || 0)));
    const maxOutLog = Math.max(0.1, ...outLogs);
    dynLeft = mode === "holders" ? monDay(minLX) : "0 outs";
    dynRight = mode === "holders" ? monDay(maxLX) : (int(Math.max(0, ...pool.map(r => Number(r.outs || 0)))) + " outs");
    const minYv = 0;
    const rawY = pool.map(r => mode === "holders" ? (Number(r.balance || 0) / supply) : (Number(r.ins || 0) + Number(r.outs || 0)));
    const maxY = Math.max(1e-9, ...rawY);
    pool.forEach((r, i) => {
      const yv = rawY[i];
      const inCnt = Number(r.ins || 0), outCnt = Number(r.outs || 0);
      const bal = Number(r.balance || 0);
      const share = bal / supply;
      const yFrac = mode === "holders"
        ? (0.08 + 0.84 * Math.pow(yv / maxY, 0.62))
        : (0.08 + 0.84 * Math.pow((yv - minYv) / maxY, 0.7));
      const xFrac = mode === "holders"
        ? Math.max(0.03, Math.min(0.97, (lastTs[i] - minLX) / Math.max(1, maxLX - minLX) + (jitter(r.address, 5) - 0.5) * 0.075))
        : Math.max(0.03, Math.min(0.97, outLogs[i] / maxOutLog + (jitter(r.address, 7) - 0.5) * 0.03));
      const sizeVal = mode === "holders" ? (bal / 1e8) : Math.max(1, inCnt + outCnt);
      const rPx = mode === "holders"
        ? Math.max(4.5, Math.min(26, Math.sqrt(Math.max(0.05, sizeVal)) * 1.15))
        : Math.max(5, Math.min(24, Math.sqrt(sizeVal) * 1.4));
      out.push({
        key: "addr:" + r.address, isAddr: true, address: r.address, rankNum: r.rank,
        badge: "#" + int(r.rank),
        pillVal: mode === "holders" ? (share * 100).toFixed(2) + "%" : int(inCnt + outCnt) + " tx",
        full: r.address, sub: "rank #" + r.rank + (r.multisig ? " · multisig" : ""),
        balanceText: xslStr(bal, 4) + " XSL", pctText: (share * 100).toFixed(2) + "% supply",
        xFrac, yFrac, sizeVal, inFrac: inCnt + outCnt > 0 ? inCnt / (inCnt + outCnt) : 0.5, rPx,
        detail: [
          ["Balance", xslStr(bal, 8) + " XSL"],
          ["% of supply", (share * 100).toFixed(4) + "%"],
          ["Rich-list rank", "#" + int(r.rank)],
          ["Incoming txs (ins)", int(inCnt)],
          ["Outgoing txs (outs)", int(outCnt)],
          ["First in (UTC)", dateUtc(r.first_in)],
          ["Last in (UTC)", dateUtc(r.last_in)],
          ["Type", r.multisig ? "Multisig" : "Single-sig"],
        ],
        xLabelText: mode === "holders" ? ("last in " + monDay(lastTs[i])) : (int(Number(r.outs || 0)) + " outs"),
        detailTitle: "Wallet #" + int(r.rank),
      });
    });
    void minYv;
    return out;
  }

  function currentAxis() {
    if (mode === "workers") return { xLeft: "0h mined today", xRight: "24h mined today →", yTitle: "Worker hashrate (H/s)", yFmt: v => hpsStr(v) };
    if (mode === "active") return { xLeft: dynLeft || "0 outs", xRight: dynRight || "more outs →", yTitle: "Transactions (ins+outs)", yFmt: v => int(v) + " tx" };
    return { xLeft: dynLeft ? ("← last in " + dynLeft) : "← older", xRight: dynRight ? ("recent " + dynRight + " →") : "recent →", yTitle: "Share of supply", yFmt: v => v.toFixed(2) + "%" };
  }

  function passesSearch(e) {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    if (q.startsWith("#")) return e.rankNum !== null && String(e.rankNum) === q.slice(1);
    if (/^\d+$/.test(q) && mode !== "workers") return String(e.rankNum) === q;
    return String(e.full || "").toLowerCase().includes(q) || String(e.badge || "").toLowerCase().includes(q) || String(e.sub || "").toLowerCase().includes(q);
  }

  function syncEntities(keepPositions) {
    const prevMap = keepPositions ? new Map(entities.map(e => [e.key, e])) : new Map();
    const base = baseEntities().filter(passesSearch);
    base.forEach(e => {
      const old = prevMap.get(e.key);
      e.r = e.rPx || Math.max(8, Math.min(34, Math.sqrt(Math.max(10, e.sizeVal)) * 1.4));
      e.x = old && Number.isFinite(old.x) ? old.x : 0.5 + (jitter(e.key, 11) - 0.5) * 0.3;
      e.y = old && Number.isFinite(old.y) ? old.y : 0.4 + (jitter(e.key, 12) - 0.5) * 0.3;
      e.ph = jitter(e.key, 13) * Math.PI * 2;
    });
    entities = base;
    byKey = new Map(base.map(e => [e.key, e]));
    // also allow selected detail for an entity not currently plotted (e.g. watched item)
  }

  // lookup full detail entity by key even outside current filter set (for watchlist/recent chips)
  function entityFromKey(key) {
    if (byKey.has(key)) return byKey.get(key);
    if (key.startsWith("addr:") && rich && rich.snapshot) {
      const addr = key.slice(5);
      const r = (rich.snapshot.top || []).find(x => x.address === addr);
      if (r) {
        const supply = rich.snapshot.supply || 1;
        const inCnt = Number(r.ins || 0), outCnt = Number(r.outs || 0);
        const bal = Number(r.balance || 0);
        return {
          key, isAddr: true, address: r.address, rankNum: r.rank, badge: "#" + int(r.rank),
          full: r.address, balanceText: xslStr(bal, 4) + " XSL", pctText: (bal / supply * 100).toFixed(2) + "% supply",
          detail: [
            ["Balance", xslStr(bal, 8) + " XSL"], ["% of supply", (bal / supply * 100).toFixed(4) + "%"],
            ["Rich-list rank", "#" + int(r.rank)], ["Incoming txs (ins)", int(inCnt)], ["Outgoing txs (outs)", int(outCnt)],
            ["First in (UTC)", dateUtc(r.first_in)], ["Last in (UTC)", dateUtc(r.last_in)], ["Type", r.multisig ? "Multisig" : "Single-sig"],
          ], detailTitle: "Wallet #" + int(r.rank),
        };
      }
    }
    if (key.startsWith("worker:") && fleet && fleet.workers) {
      const wid = key.slice(7);
      const w = fleet.workers.find(x => x.worker_id === wid);
      if (w) return { key, isAddr: false, full: w.worker_id, badge: w.worker_id, detailTitle: w.worker_id, detail: [["Worker", w.worker_id], ["Hashrate", hpsStr(w.hashrate_hps)], ["Status", w.status || "—"]] };
    }
    return null;
  }

  // ---------- canvas field ----------
  function drawField(nowMs) {
    const cv = $("fldCanvas");
    if (!cv || viewMode !== "field") return;
    const W = cv.clientWidth || 800, H = cv.clientHeight || 520;
    const dpr = Math.max(1, Math.min(2.5, window.devicePixelRatio || 1));
    if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); }
    const ctx = cv.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);

    // deep space gradient
    ctx.fillStyle = "#0b0d14";
    ctx.fillRect(0, 0, W, H);

    const tS = nowMs / 1000;
    // diagonal soft light beams (DiDo aurora feel in our violet palette)
    ctx.save();
    for (let b = 0; b < 4; b++) {
      ctx.save();
      const bx = W * (0.15 + b * 0.27) + Math.sin(tS * 0.06 + b * 1.7) * 45;
      ctx.translate(bx, H * 0.5);
      ctx.rotate(-0.58);
      const bandW = 90 + b * 25;
      const g = ctx.createLinearGradient(-bandW, 0, bandW, 0);
      g.addColorStop(0, "rgba(139,92,246,0)");
      g.addColorStop(0.5, b % 2 ? "rgba(192,132,252,0.045)" : "rgba(167,139,250,0.06)");
      g.addColorStop(1, "rgba(139,92,246,0)");
      ctx.fillStyle = g;
      ctx.fillRect(-bandW, -H * 1.2, bandW * 2, H * 2.4);
      ctx.restore();
    }
    ctx.restore();

    // faint dust dots
    for (let i = 0; i < 55; i++) {
      const x = ((jitter("dust", i) * W) + tS * (1.5 + (i % 4) * 0.5)) % W;
      const y = jitter("dusty", i) * H;
      ctx.fillStyle = "rgba(167,139,250," + (0.05 + (i % 3) * 0.025) + ")";
      ctx.fillRect(x, y, 1.5, 1.5);
    }

    const padL = 58, padR = 26, padT = 46, padB = 54;
    const pw = Math.max(80, W - padL - padR), ph = Math.max(80, H - padT - padB);

    // grid & axis labels
    ctx.strokeStyle = "rgba(50,60,80,0.28)"; ctx.lineWidth = 1;
    ctx.setLineDash([2, 5]);
    ctx.font = "10px ui-monospace, Menlo, Consolas, monospace";
    ctx.textBaseline = "middle";
    const axis = currentAxis();
    for (let k = 0; k <= 4; k++) {
      const f = k / 4;
      const yy = Math.round(padT + (1 - f) * ph) + 0.5;
      ctx.beginPath(); ctx.moveTo(padL, yy); ctx.lineTo(W - padR, yy); ctx.stroke();
      ctx.fillStyle = "#6d7890"; ctx.textAlign = "right";
      // compute corresponding metric value for f when holders (inverse sqrt spread) or linear for others
      let valTxt = "";
      if (mode === "holders") {
        const rows = (rich && rich.snapshot && rich.snapshot.top) ? rich.snapshot.top.slice(0, 250) : [];
        const maxShare = rows.length ? (Number(rows[0].balance || 0) / (rich.snapshot.supply || 1)) : 0.05;
        const yn = Math.max(0, (f - 0.08) / 0.84);
        const trueShare = Math.pow(yn, 1 / 0.62) * maxShare;
        valTxt = (trueShare * 100).toFixed(2) + "%";
      } else if (mode === "active") {
        const rows = (rich && rich.snapshot && rich.snapshot.top) ? rich.snapshot.top : [];
        const mx = rows.reduce((m, r) => Math.max(m, Number(r.ins || 0) + Number(r.outs || 0)), 10);
        valTxt = int(Math.pow(f, 1 / 0.7) * mx);
      } else {
        const mx = Math.max(1, ...entities.map(e => e.yAxisVal || 0));
        valTxt = hpsStr(f * mx);
      }
      ctx.fillText(valTxt, padL - 7, yy);
    }
    ctx.setLineDash([]);

    // y title caption top-left and bottom axis labels
    ctx.fillStyle = "#8a94a0"; ctx.font = "10px ui-monospace, Menlo, Consolas, monospace";
    ctx.textAlign = "left"; ctx.textBaseline = "alphabetic";
    ctx.fillText(axis.yTitle, 8, padT - 24);
    ctx.textBaseline = "alphabetic";
    ctx.fillStyle = "#8a94a0";
    ctx.textAlign = "left"; ctx.fillText(axis.xLeft, padL, H - 12);
    ctx.textAlign = "right"; ctx.fillText(axis.xRight, W - padR, H - 12);

    // physics: ease toward targets + gentle separation
    const targets = entities.map(e => ({
      tx: padL + e.xFrac * pw,
      ty: padT + (1 - e.yFrac) * ph,
    }));
    for (let i = 0; i < entities.length; i++) {
      const e = entities[i];
      e.bx = e.bx === undefined ? targets[i].tx : e.bx + (targets[i].tx - e.bx) * 0.08;
      e.by = e.by === undefined ? targets[i].ty : e.by + (targets[i].ty - e.by) * 0.08;
    }
    // light collision relaxation (1 pass keeps O(n^2) tiny at 30fps)
    for (let i = 0; i < entities.length; i++) {
      const a = entities[i];
      for (let j = i + 1; j < entities.length; j++) {
        const b = entities[j];
        const dx = b.bx - a.bx, dy = b.by - a.by;
        const d = Math.hypot(dx, dy) || 0.01;
        const minD = a.r + b.r + 3;
        if (d < minD) {
          const push = (minD - d) * 0.35;
          const ux = dx / d, uy = dy / d;
          a.bx -= ux * push; a.by -= uy * push;
          b.bx += ux * push; b.by += uy * push;
        }
      }
    }

    // draw bubbles (large first so small bubbles stay clickable on top)
    const order = entities.map((e, idx) => idx).sort((i, j) => entities[j].r - entities[i].r);
    // highlight set: top 3 by sizeVal + selected + watched (cap 7)
    const leaders = new Set(entities.slice().sort((a, b) => b.sizeVal - a.sizeVal).slice(0, 3).map(e => e.key));
    if (selectedKey) leaders.add(selectedKey);
    watchList.forEach(k => { if (byKey.has(k)) leaders.add(k); });

    const labelPills = [];
    order.forEach(idx => {
      const e = entities[idx];
      const wobX = Math.sin(tS * 0.8 + e.ph) * 1.6, wobY = Math.cos(tS * 0.7 + e.ph) * 1.6;
      const x = e.bx + wobX, y = e.by + wobY;
      const isSel = selectedKey === e.key || hoverKey === e.key;
      const isHi = leaders.has(e.key) || isSel;

      ctx.save();
      if (isHi || isSel) {
        const gl = ctx.createRadialGradient(x, y, e.r * 0.4, x, y, e.r * 2.1);
        gl.addColorStop(0, "rgba(167,139,250,0.22)"); gl.addColorStop(1, "rgba(167,139,250,0)");
        ctx.fillStyle = gl; ctx.beginPath(); ctx.arc(x, y, e.r * 2.1, 0, Math.PI * 2); ctx.fill();
      }

      // bubble body: color interpolated between slate-blue (outflow) and violet (inflow)
      const inF = e.inFrac || 0.5;
      const cr = Math.round(96 + (192 - 96) * inF), cg = Math.round(165 + (132 - 165) * inF), cb = Math.round(250);
      ctx.beginPath(); ctx.arc(x, y, e.r, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(" + cr + "," + cg + "," + cb + "," + (isSel ? "0.42" : "0.22") + ")";
      ctx.fill();
      ctx.lineWidth = isSel ? 2.2 : 1.2;
      ctx.strokeStyle = isSel ? "#e9d5ff" : "rgba(167,139,250,0.55)";
      ctx.stroke();

      // outer segmented ratio ring (ins violet / outs grey — or accepted/rejected)
      const rr = e.r + 2.6;
      if (e.r >= 4) {
        ctx.lineWidth = 1.8;
        ctx.strokeStyle = "#c084fc";
        ctx.beginPath(); ctx.arc(x, y, rr, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * inF); ctx.stroke();
        ctx.strokeStyle = "rgba(92,102,118,0.55)";
        ctx.beginPath(); ctx.arc(x, y, rr, -Math.PI / 2 + Math.PI * 2 * inF, Math.PI * 1.5); ctx.stroke();
      }

      // rotating orbit ring + travelling spark on highlighted entities
      if (isHi) {
        ctx.save();
        ctx.setLineDash([7, 5]);
        ctx.lineDashOffset = -tS * 18;
        ctx.strokeStyle = isSel ? "rgba(233,213,255,0.85)" : "rgba(196,181,253,0.6)";
        ctx.lineWidth = 1.3;
        ctx.beginPath(); ctx.arc(x, y, e.r + 9, 0, Math.PI * 2); ctx.stroke();
        ctx.restore();
        const ang = tS * 1.4 + e.ph;
        const sx = x + Math.cos(ang) * (e.r + 9), sy = y + Math.sin(ang) * (e.r + 9);
        ctx.fillStyle = "#f5d0fe";
        ctx.beginPath(); ctx.arc(sx, sy, 2.2, 0, Math.PI * 2); ctx.fill();
      }

      // rank / short inner mark for large bubbles
      if (e.r >= 12) {
        ctx.fillStyle = "#e9d5ff"; ctx.font = "700 10px ui-monospace, Menlo, Consolas, monospace";
        ctx.textAlign = "center"; ctx.textBaseline = "middle";
        const innerTxt = mode === "workers" ? "H" : (e.rankNum !== null ? String(e.rankNum) : "");
        ctx.fillText(innerTxt, x, y);
      }
      ctx.restore();

      // label pills for top highlights / selected (max ~8 pills to stay clean)
      if (isHi && (mode !== "workers" || isSel || watchList.includes(e.key))) {
        labelPills.push({ x, y: y + e.r + 13, badge: e.badge, val: e.pillVal, sel: isSel });
      }
    });

    // draw pill labels sorted avoiding overlaps
    const placed = [];
    ctx.font = "600 10px ui-monospace, Menlo, Consolas, monospace";
    labelPills.sort((a, b) => (a.sel === b.sel ? 0 : (a.sel ? -1 : 1))).forEach(p => {
      const txt = p.val && mode === "holders" ? (p.badge + " · " + p.val) : p.badge;
      const tw = ctx.measureText(txt).width + 14;
      let px = Math.max(tw / 2 + 4, Math.min(W - tw / 2 - 4, p.x));
      let py = Math.min(H - padB + 2, p.y);
      for (let g = 0; g < 8; g++) {
        const clash = placed.find(o => Math.abs(o.x - px) < (o.w + tw) / 2 + 4 && Math.abs(o.y - py) < 22);
        if (!clash) break;
        py -= 22;
      }
      py = Math.max(padT - 6, py);
      placed.push({ x: px, y: py, w: tw });
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(px - tw / 2, py, tw, 19, 9); else ctx.rect(px - tw / 2, py, tw, 19);
      ctx.fillStyle = "rgba(17,19,28,0.94)"; ctx.fill();
      ctx.strokeStyle = p.sel ? "#c084fc" : "rgba(139,92,246,0.55)"; ctx.lineWidth = 1; ctx.stroke();
      ctx.fillStyle = "#d8dee6"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
      ctx.fillText(txt, px, py + 9.5);
    });
  }

  function loop(nowMs) {
    if (!active) { rafId = null; return; }
    rafId = requestAnimationFrame(loop);
    if (viewMode !== "field" || document.hidden) return;
    if (nowMs - lastT < 33) return;
    lastT = nowMs;
    drawField(nowMs);
  }

  // ---------- canvas hit & tooltip ----------
  function hitBubble(clientX, clientY) {
    const cv = $("fldCanvas");
    if (!cv || viewMode !== "field") return null;
    const rect = cv.getBoundingClientRect();
    const mx = clientX - rect.left, my = clientY - rect.top;
    let best = null;
    // iterate entities in reverse draw order (small bubbles on top -> check small first)
    const order = entities.map(e => e).sort((a, b) => a.r - b.r);
    for (const e of order) {
      if (e.bx === undefined) continue;
      if (Math.hypot(mx - e.bx, my - e.by) <= e.r + 5) { best = e; break; }
    }
    return best;
  }

  function showTip(e, clientX, clientY) {
    const tip = $("fldTip");
    if (!tip || !e) return;
    clearEl(tip);
    tip.appendChild(el("div", "cb-tip-main", e.detailTitle || e.badge));
    tip.appendChild(el("div", "fld-tip-val", e.balanceText + " · " + e.pctText));
    const d1 = e.detail.find(x => x[0].includes("Incoming")) || e.detail.find(x => x[0].includes("Accepted"));
    const d2 = e.detail.find(x => x[0].includes("Outgoing")) || e.detail.find(x => x[0].includes("Hashrate"));
    if (d1) tip.appendChild(el("div", "cb-tip-sub", d1[0] + ": " + d1[1]));
    if (d2 && !d2[0].includes("Hashrate")) tip.appendChild(el("div", "cb-tip-sub", d2[0] + ": " + d2[1]));
    tip.appendChild(el("div", "fld-tip-addr", e.full));
    tip.appendChild(el("div", "skl-tip-hint", "Click for details"));
    tip.classList.remove("hidden");
    const st = $("fldStage").getBoundingClientRect();
    const tw = tip.offsetWidth || 220, th = tip.offsetHeight || 120;
    let lx = e.bx !== undefined ? (e.bx + 16) : (clientX - st.left);
    if (lx + tw > st.width - 8) lx = (e.bx || 0) - tw - 16;
    lx = Math.max(8, Math.min(st.width - tw - 8, lx));
    let ty = (e.by !== undefined ? e.by - th - 12 : clientY - st.top - th - 10);
    if (ty < 8) ty = (e.by || 40) + (e.r || 10) + 20;
    tip.style.left = lx + "px";
    tip.style.top = Math.max(8, Math.min(st.height - th - 8, ty)) + "px";
  }

  function hideTip() { const t = $("fldTip"); if (t) t.classList.add("hidden"); }

  // ---------- detail drawer ----------
  function renderDetail() {
    const box = $("fldDetail");
    if (!box) return;
    const e = selectedKey ? entityFromKey(selectedKey) : null;
    if (!e) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden");
    $("fldDT").textContent = e.detailTitle || e.badge || e.full;
    $("fldDAddr").textContent = e.isAddr ? e.full : (e.sub || e.full);
    $("fldDAddr").style.display = e.isAddr ? "block" : "none";
    const tags = $("fldDTags");
    clearEl(tags);
    if (e.isAddr && e.pctText) tags.appendChild(el("span", "pill ok", e.pctText));
    if (e.detail.some(d => d[1] === "Multisig")) tags.appendChild(el("span", "pill", "multisig"));

    const dl = $("fldDKv");
    clearEl(dl);
    (e.detail || []).forEach(([k, v]) => {
      dl.appendChild(el("dt", null, k));
      dl.appendChild(el("dd", null, v));
    });

    const wBtn = $("fldDW");
    const isW = watchList.includes(e.key);
    wBtn.textContent = isW ? "★ Watching" : "☆ Watch";
    wBtn.className = "btn" + (isW ? " on" : "");
    wBtn.onclick = () => toggleWatch(e.key);
    const richBtn = $("fldDRich");
    richBtn.classList.toggle("hidden", !e.isAddr);
    richBtn.onclick = () => {
      document.getElementById("pageTabRich").click();
      setTimeout(() => {
        window.dispatchEvent(new CustomEvent("scruple-rich-jump", { detail: { query: e.full } }));
      }, 80);
    };
    $("fldDClose").onclick = () => { selectedKey = null; renderDetail(); renderCards(); };
  }

  function toggleWatch(key) {
    const i = watchList.indexOf(key);
    if (i >= 0) watchList.splice(i, 1);
    else { watchList.unshift(key); watchList = watchList.slice(0, 50); }
    saveWatch();
    renderWatch();
    renderDetail();
    renderCards();
  }

  function selectEntity(key) {
    const e = entityFromKey(key);
    if (!e) return;
    selectedKey = key;
    if (!recentKeys.includes(key)) {
      recentKeys.unshift(key);
      recentKeys = recentKeys.slice(0, 8);
      renderRecent();
    }
    renderDetail();
    renderCards();
  }

  function renderWatch() {
    const box = $("fldWatch");
    if (!box) return;
    clearEl(box);
    if (!watchList.length) {
      box.appendChild(el("p", "dimtxt fld-note", "Nothing watched yet. Click a bubble and press ☆ Watch — kept in this browser only."));
      return;
    }
    watchList.forEach(k => {
      const e = entityFromKey(k);
      const chip = el("span", "fld-chip");
      const b = el("button", "fld-chip-open", e ? (e.isAddr ? e.badge + " · " + e.pctText : e.badge) : k.slice(0, 16));
      b.type = "button";
      b.title = e ? e.full : k;
      b.addEventListener("click", () => { selectEntity(k); $("fldDetail").scrollIntoView({ block: "nearest", behavior: "smooth" }); });
      const x = el("button", "fld-chip-x", "×");
      x.type = "button"; x.title = "Remove from watchlist";
      x.addEventListener("click", () => toggleWatch(k));
      chip.appendChild(b); chip.appendChild(x);
      box.appendChild(chip);
    });
  }

  function renderRecent() {
    const box = $("fldRecent");
    if (!box) return;
    clearEl(box);
    if (!recentKeys.length) {
      box.appendChild(el("p", "dimtxt fld-note", "Bubbles you inspect appear here during this session."));
      return;
    }
    recentKeys.forEach(k => {
      const e = entityFromKey(k);
      if (!e) return;
      const b = el("button", "fld-rec-btn", e.badge);
      b.type = "button"; b.title = e.full || e.badge;
      b.addEventListener("click", () => { selectEntity(k); });
      box.appendChild(b);
    });
  }

  // ---------- cards view ----------
  function renderCards() {
    const grid = $("fldCards");
    if (!grid || viewMode !== "cards") return;
    clearEl(grid);
    const show = entities.slice(0, 120);
    show.forEach(e => {
      const c = el("div", "panel fld-card" + (selectedKey === e.key ? " sel" : ""));
      const top = el("div", "fld-card-top");
      top.appendChild(el("span", "pill", e.badge));
      const star = el("button", "fld-star" + (watchList.includes(e.key) ? " on" : ""), watchList.includes(e.key) ? "★" : "☆");
      star.type = "button"; star.title = "Toggle watch";
      star.addEventListener("click", ev => { ev.stopPropagation(); toggleWatch(e.key); });
      top.appendChild(star);
      c.appendChild(top);
      c.appendChild(el("div", "fld-card-bal", e.balanceText));
      c.appendChild(el("div", "dimtxt fld-card-sub", e.pctText + " · " + e.xLabelText));
      // mini ratio bar
      const rb = el("div", "skl-split fld-card-ring"); const r1 = el("i"); r1.style.width = (e.inFrac * 100).toFixed(1) + "%"; rb.appendChild(r1); rb.appendChild(el("i", "skl-pool-i")); rb.lastChild.style.width = ((1 - e.inFrac) * 100).toFixed(1) + "%"; rb.lastChild.style.background = "#3b4254";
      c.appendChild(rb);
      c.addEventListener("click", () => { selectEntity(e.key); $("fldDetail").scrollIntoView({ block: "nearest" }); });
      grid.appendChild(c);
    });
    $("fldCardNote").textContent = entities.length > 120 ? ("Showing first 120 of " + entities.length + " matches") : (entities.length + " cards");
  }

  function renderTicker() {
    const t = $("fldTickerTrack");
    if (!t) return;
    const base = baseEntities().slice(0, 16);
    const sig = mode + "|" + base.map(e => e.key + ":" + e.pillVal).join("|");
    if (sig === tickerSig) return;
    tickerSig = sig;
    clearEl(t);
    if (!base.length) return;
    const repeat = Math.max(2, Math.ceil(14 / base.length));
    const items = [];
    for (let r = 0; r < repeat; r++) items.push(...base);
    const doubled = [...items, ...items];
    doubled.forEach(e => {
      const b = el("button", "fld-tk-item");
      b.type = "button";
      b.appendChild(el("span", "fld-tk-b", e.badge));
      b.appendChild(el("span", "fld-tk-v", e.pillVal));
      b.title = e.full || e.badge;
      b.addEventListener("click", () => { selectEntity(e.key); $("fldDetail").scrollIntoView({ block: "nearest" }); });
      t.appendChild(b);
    });
  }

  function refreshView(sigChanged) {
    syncEntities(true);
    const listSig = mode + "|" + viewMode + "|" + searchQuery + "|" + JSON.stringify(filters) + "|" + entities.length + "|" + entities.map(e => e.sizeVal.toFixed(0)).join(",");
    const cntTxt = int(entities.length) + (mode === "workers" ? " workers" : " addresses") + " plotted";
    if ($("fldCount").textContent !== cntTxt) $("fldCount").textContent = cntTxt;
    if (sigChanged || listSig !== lastListSig || viewMode === "cards") {
      lastListSig = listSig;
      renderCards();
    }
    renderTicker();
    renderWatch();
    renderRecent();
    renderDetail();
    drawField(performance.now());
  }

  function renderFiltersUI() {
    $("fldFMinRow").classList.toggle("hidden", mode !== "holders");
    $("fldFFlowRow").classList.toggle("hidden", mode === "workers");
  }

  function switchView(vm) {
    viewMode = vm;
    $("fldBtnField").classList.toggle("on", vm === "field");
    $("fldBtnCards").classList.toggle("on", vm === "cards");
    $("fldStage").classList.toggle("hidden", vm !== "field");
    $("fldCardsWrap").classList.toggle("hidden", vm !== "cards");
    if (vm === "field") drawField(performance.now());
    else renderCards();
  }

  function setActive(v) {
    if (active === v) return;
    active = v;
    if (v) {
      bind();
      fetchAll();
      refreshView(true);
      if (!rafId) rafId = requestAnimationFrame(loop);
      if (!pollTimer) pollTimer = setInterval(() => { if (!document.hidden) fetchAll(); }, 30000);
      if (!cdTimer) cdTimer = setInterval(() => {
        const nxt = Math.max(0, 30 - Math.floor((Date.now() - loadedAt) / 1000));
        const elN = $("fldNextRead");
        if (elN) elN.textContent = loadedAt ? ("Next refresh in " + nxt + "s") : "Loading…";
      }, 1000);
    } else {
      if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      if (cdTimer) { clearInterval(cdTimer); cdTimer = null; }
      hideTip();
    }
  }

  async function fetchAll() {
    try {
      const [r1, r2] = await Promise.all([
        fetch("api/v1/richlist", { credentials: "same-origin", cache: "no-store" }),
        fetch("api/v1/fleet", { credentials: "same-origin", cache: "no-store" }),
      ]);
      if (r1.ok) rich = await r1.json();
      if (r2.ok) fleet = await r2.json();
      loadedAt = Date.now();
      if (rich && rich.ok && rich.snapshot) refreshView(false);
    } catch (_) {}
  }

  let bound = false;
  function bind() {
    if (bound) return;
    bound = true;

    const cv = $("fldCanvas");
    cv.addEventListener("pointermove", e => {
      const hit = hitBubble(e.clientX, e.clientY);
      hoverKey = hit ? hit.key : null;
      cv.style.cursor = hit ? "pointer" : "default";
      if (hit) showTip(hit, e.clientX, e.clientY); else hideTip();
    });
    cv.addEventListener("pointerleave", () => { hoverKey = null; hideTip(); });
    cv.addEventListener("click", e => {
      const hit = hitBubble(e.clientX, e.clientY);
      if (hit) selectEntity(hit.key);
    });

    document.querySelectorAll("#fldEntityTabs button").forEach(b => {
      b.addEventListener("click", () => {
        const m = b.getAttribute("data-mode") || "holders";
        if (m === mode) return;
        mode = m;
        searchQuery = ""; $("fldSearch").value = "";
        selectedKey = null;
        document.querySelectorAll("#fldEntityTabs button").forEach(x => x.classList.toggle("on", x === b));
        renderFiltersUI();
        lastListSig = "";
        refreshView(true);
      });
    });

    $("fldSearchGo").addEventListener("click", () => {
      searchQuery = ($("fldSearch").value || "").trim();
      lastListSig = "";
      refreshView(true);
      if (entities.length === 1) selectEntity(entities[0].key);
    });
    $("fldSearch").addEventListener("keydown", e => { if (e.key === "Enter") $("fldSearchGo").click(); });
    $("fldSearchClear").addEventListener("click", () => {
      searchQuery = ""; $("fldSearch").value = "";
      lastListSig = ""; refreshView(true);
    });

    $("fldBtnField").addEventListener("click", () => switchView("field"));
    $("fldBtnCards").addEventListener("click", () => switchView("cards"));
    $("fldBtnFilters").addEventListener("click", () => $("fldFiltersBar").classList.toggle("hidden"));
    $("fldBtnHelp").addEventListener("click", () => $("fldHelp").classList.toggle("hidden"));

    $("fldMinBal").addEventListener("change", e => { filters.minBal = Number(e.target.value) || 0; lastListSig = ""; refreshView(true); });
    $("fldHideMs").addEventListener("change", e => { filters.hideMs = e.target.checked; lastListSig = ""; refreshView(true); });
    $("fldFlow").addEventListener("change", e => { filters.flow = e.target.value || "all"; lastListSig = ""; refreshView(true); });

    $("fldCopyAddr").addEventListener("click", () => {
      const t = $("fldDAddr").textContent;
      try { if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t); } catch (_) {}
    });

    window.addEventListener("resize", () => { if (active) drawField(performance.now()); });
  }

  window.addEventListener("scruple-page", e => {
    const p = e.detail && e.detail.page;
    setActive(p === "field");
  });

  if (location.hash.replace(/^#\/?/, "") === "field") setActive(true);
})();
