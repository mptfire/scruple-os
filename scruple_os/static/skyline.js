"use strict";

/* ScrupleOS Skyline board — candle skyline of real fleet H/s over time on a waterline.
   Rising H/s candles above water (violet), falling candles below water (blue),
   solo coinbases marked with boat buoys on the waterline. Wheel to zoom, drag to pan,
   click a candle to see who moved it (per-contributor H/s and deltas). Strict CSP safe. */
(() => {
  const $ = id => document.getElementById(id);
  const DASH = "—";

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  function clearEl(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }

  const int = n => (n === null || n === undefined || !isFinite(Number(n)) ? DASH : Math.round(Number(n)).toLocaleString("en-US"));
  function fmtHps(v) {
    if (v === null || v === undefined || !isFinite(Number(v))) return DASH;
    const n = Number(v);
    if (n >= 1e6) return (n / 1e6).toFixed(2) + " MH/s";
    if (n >= 1000) return (n / 1000).toFixed(2) + " kH/s";
    return Math.round(n) + " H/s";
  }
  function fmtHpsExact(v) {
    if (v === null || v === undefined || !isFinite(Number(v))) return DASH;
    return Number(v).toLocaleString(undefined, { maximumFractionDigits: 1 }) + " H/s";
  }
  function fmtSignPct(v, d = 1) {
    if (v === null || v === undefined || !isFinite(Number(v))) return DASH;
    return (v >= 0 ? "+" : "−") + Math.abs(v).toFixed(d) + "%";
  }
  function fmtSignHps(v) {
    if (v === null || v === undefined) return DASH;
    return (v >= 0 ? "+" : "−") + Math.abs(Math.round(v)).toLocaleString() + " H/s";
  }
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function fmtTime(ts) {
    const d = new Date(Number(ts) * 1000);
    const p = n => String(n).padStart(2, "0");
    return p(d.getHours()) + ":" + p(d.getMinutes());
  }
  function fmtClockS(secs) {
    if (secs === null || secs === undefined || !isFinite(Number(secs))) return DASH;
    const s = Math.max(0, Math.round(Number(secs)));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
    if (h) return h + "h " + String(m).padStart(2, "0") + "m";
    return m + ":" + String(r).padStart(2, "0");
  }
  function fmtDay(ts) {
    const d = new Date(Number(ts) * 1000);
    return MONTHS[d.getMonth()] + " " + d.getDate();
  }
  function fmtAxisT(ts) { return hours <= 48 ? fmtTime(ts) : fmtDay(ts); }
  function fmtFullTime(ts) {
    const d = new Date(Number(ts) * 1000);
    return fmtDay(ts) + " " + fmtTime(ts);
  }

  let active = false;
  let hours = 24;
  let scope = "fleet";
  let workerSel = "";
  let lastMovers = [];
  const BUCKET_COUNT = 84;
  let data = null;
  let view = { lo: 0, hi: 1 };
  let hoverI = null;
  let selectedI = null;
  let highlightContrib = null;
  let inspectData = null;
  let bubLayout = [];
  let hoverBubIdx = null;
  let rafId = null, lastFrameT = 0, pollTimer = null, inFlight = false, inspInflight = false, inspSeq = 0, skySeq = 0;
  let bubblesDirty = true;

  // ---------- geometry helpers ----------
  function geom() {
    const cv = $("sklCanvas");
    if (!cv) return null;
    const W = cv.clientWidth || 760, H = cv.clientHeight || 440;
    const padL = 48, padR = 18, plotTop = 30, plotBot = H - 34;
    const wy = Math.round(H * 0.56);
    return { cv, W, H, padL, padR, plotW: Math.max(80, W - padL - padR), plotTop, plotBot, wy };
  }
  function visibleSlice(g) {
    if (!data || !data.buckets || !data.buckets.length) return { list: [], startF: 0, endF: 1, slotW: 10 };
    const n = data.buckets.length;
    const startF = Math.max(0, Math.min(0.98, view.lo));
    const endF = Math.min(1, Math.max(startF + 0.02, view.hi));
    view.lo = startF; view.hi = endF;
    const slotW = g.plotW / Math.max(0.5, endF - startF) * (n ? 1 : 1);
    // slotW in px per one bucket unit = plotW / ((endF-startF)*n)
    const perBucket = g.plotW / ((endF - startF) * n);
    void slotW;
    const list = [];
    for (let i = 0; i < n; i++) {
      const f0 = i / n, f1 = (i + 1) / n;
      if (f1 >= startF && f0 <= endF) list.push(data.buckets[i]);
    }
    return { list, startF, endF, perBucket, n };
  }
  function yMaxOffset(vis) {
    const vals = [];
    for (const b of vis) {
      if (b.empty) continue;
      vals.push(Math.abs(Number(b.chg_pct) || 0));
    }
    if (!vals.length) return 2.0;
    vals.sort((a, b) => a - b);
    // 90th percentile of body moves resists genesis/start ramp outliers flattening the rest
    const p90 = vals[Math.min(vals.length - 1, Math.floor(vals.length * 0.9))] || vals[vals.length - 1];
    return Math.max(2.0, p90 * 1.5);
  }

  // ---------- main skyline draw (30fps loop only while visible) ----------
  function draw(nowMs) {
    const g = geom();
    if (!g || !data || !data.ok) return;
    const dpr = Math.max(1, Math.min(2.5, window.devicePixelRatio || 1));
    if (g.cv.width !== Math.round(g.W * dpr) || g.cv.height !== Math.round(g.H * dpr)) {
      g.cv.width = Math.round(g.W * dpr);
      g.cv.height = Math.round(g.H * dpr);
    }
    const ctx = g.cv.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, g.W, g.H);

    // Sky & water backgrounds
    const sky = ctx.createLinearGradient(0, 0, 0, g.wy);
    sky.addColorStop(0, "#171128"); sky.addColorStop(1, "#101420");
    ctx.fillStyle = sky; ctx.fillRect(0, 0, g.W, g.wy);
    const wat = ctx.createLinearGradient(0, g.wy, 0, g.H);
    wat.addColorStop(0, "#141229"); wat.addColorStop(0.5, "#0b0e18"); wat.addColorStop(1, "#07090f");
    ctx.fillStyle = wat; ctx.fillRect(0, g.wy, g.W, g.H - g.wy);

    // Subtle moving aurora glow above water
    const tS = nowMs / 1000;
    const gx = g.W * (0.35 + 0.25 * Math.sin(tS * 0.12));
    const rad = ctx.createRadialGradient(gx, g.wy - 40, 10, gx, g.wy - 40, g.W * 0.45);
    rad.addColorStop(0, "rgba(139,92,246,0.10)"); rad.addColorStop(1, "rgba(139,92,246,0)");
    ctx.fillStyle = rad; ctx.fillRect(0, 0, g.W, g.wy);

    const sl = visibleSlice(g);
    const yMax = yMaxOffset(sl.list);
    const halfSpan = Math.max(30, Math.min(g.wy - g.plotTop, g.plotBot - g.wy));
    const yPct = p => g.wy - (p / yMax) * halfSpan;

    // grid lines + labels
    ctx.font = "10px ui-monospace, Menlo, Consolas, monospace";
    ctx.textBaseline = "middle";
    [1, 0.5, 0, -0.5, -1].forEach(fr => {
      const yy = Math.round(yPct(yMax * fr)) + 0.5;
      ctx.beginPath();
      if (fr === 0) { ctx.strokeStyle = "rgba(192,132,252,0.55)"; ctx.lineWidth = 1.5; }
      else { ctx.strokeStyle = "rgba(60,70,95,0.28)"; ctx.lineWidth = 1; ctx.setLineDash([2, 5]); }
      ctx.moveTo(g.padL, yy); ctx.lineTo(g.W - g.padR, yy); ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = fr === 0 ? "#a78bfa" : "#6d7890";
      ctx.textAlign = "right";
      const lbl = Math.abs(fr) < 0.01 ? "0" : (fr > 0 ? "+" : "−") + Math.abs(yMax * fr).toFixed(yMax < 10 ? 1 : 0) + "%";
      ctx.fillText(lbl, g.padL - 6, yy);
    });

    // volume bars at bottom strip
    const maxW = data.pulse.max_work_gh || Math.max(0.001, ...sl.list.map(b => b.work_gh || 0));
    for (const b of sl.list) {
      if (b.empty) continue;
      const cx = g.padL + (((b.i + 0.5) / sl.n - sl.startF) / (sl.endF - sl.startF)) * g.plotW;
      const bw = Math.max(1.5, Math.min(18, (g.plotW / ((sl.endF - sl.startF) * sl.n)) * 0.52));
      const vh = Math.max(2, (b.work_gh / maxW) * 14);
      ctx.fillStyle = b.chg_pct >= 0 ? "rgba(167,139,250,0.25)" : "rgba(96,165,250,0.22)";
      ctx.fillRect(cx - bw / 2, g.plotBot - vh, bw, vh);
    }

    // hover band
    if (hoverI !== null) {
      const hb = data.buckets[hoverI];
      if (hb && !hb.empty && hb.i / sl.n >= sl.startF - 0.02 && hb.i / sl.n <= sl.endF + 0.02) {
        const cx = g.padL + (((hb.i + 0.5) / sl.n - sl.startF) / (sl.endF - sl.startF)) * g.plotW;
        const bandW = Math.max(6, g.plotW / ((sl.endF - sl.startF) * sl.n));
        ctx.fillStyle = "rgba(167,139,250,0.07)";
        ctx.fillRect(cx - bandW / 2, g.plotTop - 6, bandW, g.plotBot - g.plotTop + 12);
      }
    }

    // reflections then candles
    const drawSet = (alphaScale, isReflect) => {
      for (const b of sl.list) {
        if (b.empty) continue;
        const cx = g.padL + (((b.i + 0.5) / sl.n - sl.startF) / (sl.endF - sl.startF)) * g.plotW;
        const bw = Math.max(2, Math.min(26, (g.plotW / ((sl.endF - sl.startF) * sl.n)) * 0.58));
        const rise = b.chg_pct >= 0;
        let yC = yPct(b.chg_pct), yH = yPct(b.hi_pct), yL = yPct(b.lo_pct);
        if (isReflect) {
          const refl = y => g.wy + (g.wy - y) * 0.45;
          yC = refl(yC); yH = refl(yH); yL = refl(yL);
        } else {
          yH = Math.max(g.plotTop, Math.min(g.plotBot, yH));
          yL = Math.max(g.plotTop, Math.min(g.plotBot, yL));
        }
        ctx.save();
        ctx.globalAlpha = alphaScale;
        ctx.strokeStyle = rise ? "#c084fc" : "#60a5fa";
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(cx, yH); ctx.lineTo(cx, yL);
        ctx.stroke();
        yC = Math.max(g.plotTop, Math.min(g.plotBot, yC));
        const topB = Math.min(g.wy, yC);
        const hB = Math.max(2, Math.abs(yC - g.wy));
        ctx.fillStyle = rise ? "#a78bfa" : "#60a5fa";
        ctx.fillRect(cx - bw / 2, topB, bw, hB);
        ctx.restore();
      }
    };
    drawSet(0.13, true);
    drawSet(0.88, false);

    // waterline glow
    ctx.beginPath();
    ctx.strokeStyle = "rgba(196,181,253,0.65)";
    ctx.lineWidth = 1.5;
    ctx.moveTo(g.padL, g.wy); ctx.lineTo(g.W - g.padR, g.wy);
    ctx.stroke();

    // water shimmer ripples
    for (let k = 0; k < 9; k++) {
      const yy = g.wy + 10 + k * 11;
      if (yy > g.plotBot - 4) break;
      const ph = Math.sin(tS * 0.9 + k * 1.7);
      ctx.strokeStyle = "rgba(167,139,250," + (0.03 + 0.03 * (ph + 1)) + ")";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(g.padL + 20 + ((k * 53) % 90), yy);
      ctx.lineTo(g.W - g.padR - 20 - ((k * 31) % 120), yy);
      ctx.stroke();
    }

    // selected outline
    if (selectedI !== null && data.buckets[selectedI]) {
      const sb = data.buckets[selectedI];
      if (!sb.empty) {
        const cx = g.padL + (((sb.i + 0.5) / sl.n - sl.startF) / (sl.endF - sl.startF)) * g.plotW;
        ctx.strokeStyle = "rgba(233,213,255,0.75)";
        ctx.setLineDash([3, 3]);
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(cx, g.plotTop); ctx.lineTo(cx, g.plotBot);
        ctx.stroke();
        ctx.setLineDash([]);
      }
    }

    // solo block buoys / boats on waterline
    for (const b of sl.list) {
      if (!b.solo_blocks || !b.solo_blocks.length) continue;
      const cx = g.padL + (((b.i + 0.5) / sl.n - sl.startF) / (sl.endF - sl.startF)) * g.plotW;
      ctx.save();
      ctx.shadowColor = "#a78bfa"; ctx.shadowBlur = 8;
      ctx.fillStyle = "#e9d5ff";
      ctx.beginPath();
      ctx.moveTo(cx - 5, g.wy - 3); ctx.lineTo(cx + 5, g.wy - 3);
      ctx.lineTo(cx + 3, g.wy + 2); ctx.lineTo(cx - 3, g.wy + 2);
      ctx.closePath(); ctx.fill();
      ctx.strokeStyle = "#c4b5fd"; ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.moveTo(cx, g.wy - 3); ctx.lineTo(cx, g.wy - 11); ctx.stroke();
      ctx.fillStyle = "#a78bfa";
      ctx.beginPath(); ctx.moveTo(cx, g.wy - 11); ctx.lineTo(cx + 5, g.wy - 5); ctx.lineTo(cx, g.wy - 5); ctx.closePath(); ctx.fill();
      ctx.beginPath(); ctx.arc(cx, g.wy - 14, 2.4 + 0.6 * Math.sin(tS * 3), 0, Math.PI * 2); ctx.fillStyle = "#f5d0fe"; ctx.fill();
      ctx.restore();
    }

    // floating callout pills (top 2 rise & top 2 fall in view)
    const nonE = sl.list.filter(b => !b.empty);
    if (nonE.length) {
      const byRise = nonE.slice().sort((a, b) => b.chg_pct - a.chg_pct).slice(0, 2);
      const byDrop = nonE.slice().sort((a, b) => a.chg_pct - b.chg_pct).filter(b => b.chg_pct < 0).slice(0, 2);
      const placed = [];
      ctx.font = "600 10px ui-monospace, Menlo, Consolas, monospace";
      const drawPill = (b, above) => {
        const cx = g.padL + (((b.i + 0.5) / sl.n - sl.startF) / (sl.endF - sl.startF)) * g.plotW;
        const label = (b.chg_pct >= 0 ? "+" : "−") + Math.abs(b.chg_pct).toFixed(1) + "%";
        const tw = ctx.measureText(label).width + 16;
        let py = above ? (yPct(b.hi_pct) - 28) : (yPct(b.lo_pct) + 14);
        let px = Math.max(g.padL + tw / 2, Math.min(g.W - g.padR - tw / 2, cx));
        for (let guard = 0; guard < 6; guard++) {
          const clash = placed.find(p => Math.abs(p.x - px) < (p.w + tw) / 2 + 4 && Math.abs(p.y - py) < 22);
          if (!clash) break;
          py += above ? -24 : 24;
        }
        py = Math.max(g.plotTop - 4, Math.min(g.plotBot - 20, py));
        placed.push({ x: px, y: py, w: tw });
        // leader line
        ctx.strokeStyle = "rgba(167,139,250,0.35)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(cx, above ? yPct(b.hi_pct) - 2 : yPct(b.lo_pct) + 2);
        ctx.lineTo(px, py + (above ? 10 : -2));
        ctx.stroke();
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(px - tw / 2, py, tw, 20, 10); else ctx.rect(px - tw / 2, py, tw, 20);
        ctx.fillStyle = "rgba(15,17,26,0.92)"; ctx.fill();
        ctx.strokeStyle = b.chg_pct >= 0 ? "rgba(167,139,250,0.7)" : "rgba(96,165,250,0.7)";
        ctx.stroke();
        ctx.fillStyle = b.chg_pct >= 0 ? "#c4b5fd" : "#93c5fd";
        ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.fillText(label, px, py + 10.5);
      };
      byDrop.forEach(b => drawPill(b, false));
      byRise.forEach(b => drawPill(b, true));
    }

    // NOW marker at right waterline end
    const nowX = g.padL + ((1 - sl.startF) / (sl.endF - sl.startF)) * g.plotW;
    if (nowX >= g.padL && nowX <= g.W - g.padR + 2) {
      ctx.save();
      ctx.fillStyle = "#e9d5ff";
      ctx.shadowColor = "#a78bfa"; ctx.shadowBlur = 10;
      ctx.beginPath(); ctx.arc(nowX, g.wy, 3.2, 0, Math.PI * 2); ctx.fill();
      ctx.restore();
    }

    // time axis labels
    ctx.fillStyle = "#6d7890"; ctx.font = "10px ui-monospace, Menlo, Consolas, monospace";
    const tStart = data.t_start + (data.t_end - data.t_start) * sl.startF;
    const tEnd = data.t_start + (data.t_end - data.t_start) * sl.endF;
    ctx.textBaseline = "alphabetic";
    for (let i = 0; i <= 4; i++) {
      const f = i / 4;
      const tx = g.padL + f * g.plotW;
      ctx.textAlign = i === 0 ? "left" : (i === 4 ? "right" : "center");
      const spanVis = tEnd - tStart;
      ctx.fillText(spanVis <= 48 * 3600 ? fmtTime(tStart + spanVis * f) : fmtDay(tStart + spanVis * f), tx, g.H - 8);
    }
  }

  function loop(nowMs) {
    if (!active) { rafId = null; return; }
    rafId = requestAnimationFrame(loop);
    if (nowMs - lastFrameT < 33) return;
    lastFrameT = nowMs;
    draw(nowMs);
  }

  // ---------- tooltip ----------
  function showTipAt(x, y, lines) {
    const tip = $("sklTip");
    if (!tip) return;
    clearEl(tip);
    lines.forEach(([t, cls]) => tip.appendChild(el("div", cls || "", t)));
    tip.classList.remove("hidden");
    const st = $("sklStage").getBoundingClientRect();
    const tw = tip.offsetWidth || 210;
    const th = tip.offsetHeight || 120;
    let lx = x - st.left + 14;
    if (lx + tw > st.width - 8) lx = x - st.left - tw - 14;
    lx = Math.max(8, Math.min(st.width - tw - 8, lx));
    let ty = y - st.top - th - 10;
    if (ty < 8) ty = y - st.top + 18;
    tip.style.left = lx + "px";
    tip.style.top = ty + "px";
  }
  function hideTip() { const t = $("sklTip"); if (t) t.classList.add("hidden"); }

  function bucketAtClientX(clientX) {
    const g = geom();
    if (!g || !data || !data.buckets) return null;
    const rect = g.cv.getBoundingClientRect();
    const sl = visibleSlice(g);
    const rel = ((clientX - rect.left) - g.padL) / g.plotW;
    const f = sl.startF + rel * (sl.endF - sl.startF);
    const idx = Math.floor(f * sl.n);
    if (idx < 0 || idx >= sl.n) return null;
    return data.buckets[idx];
  }

  // ---------- rails ----------
  function fmtVsTarget(avgIv, target) {
    if (!avgIv || !target) return DASH;
    const diff = (avgIv - target) / target * 100;
    return (diff >= 0 ? "+" : "−") + Math.abs(diff).toFixed(1) + "% vs target";
  }

  function renderScopeChrome() {
    const sel = $("sklWorkerSel");
    if (sel) sel.classList.toggle("hidden", scope !== "worker");
    document.querySelectorAll("#sklScopeTabs button").forEach(b => b.classList.toggle("on", b.getAttribute("data-s") === scope));
    document.querySelectorAll("#sklRangeTabs button").forEach(b => b.classList.toggle("on", Number(b.getAttribute("data-h")) === Number(hours)));
    const info = $("sklScopeInfo");
    if (info) {
      info.textContent = scope === "network" ? "Whole blockchain network H/s"
        : (scope === "solo" ? "Your solo miner H/s only"
        : (scope === "worker" ? ("Pool worker: " + (workerSel || "—")) : "My miners combined fleet H/s"));
    }
  }

  function syncWorkerDropdown(movers) {
    const pools = (movers || []).filter(m => m.kind === "pool");
    if (pools.length) lastMovers = pools;
    const sel = $("sklWorkerSel");
    if (!sel) return;
    const sig = lastMovers.map(m => m.id + "|" + m.label).join(";");
    if (sel._sig !== sig) {
      sel._sig = sig;
      const prev = workerSel;
      clearEl(sel);
      lastMovers.forEach(m => {
        const o = document.createElement("option");
        o.value = m.id; o.textContent = m.label + (m.pool ? " · " + m.pool : "");
        sel.appendChild(o);
      });
      if (prev && lastMovers.some(m => m.id === prev)) sel.value = prev;
      else if (lastMovers.length) { sel.value = lastMovers[0].id; workerSel = lastMovers[0].id; }
    }
    if (!workerSel && lastMovers.length) workerSel = lastMovers[0].id;
  }

  function renderRails() {
    if (!data || !data.ok) return;
    const isNet = data.network === true || scope === "network";
    if (data.movers && data.movers.length && !isNet) syncWorkerDropdown(data.movers);
    else if (data.movers && data.movers.length) lastMovers = data.movers.filter(m => m.kind === "pool");

    const p = data.pulse || {};
    $("sklPulseAvg").textContent = fmtHps(p.avg_hps);
    $("sklPulsePeak").textContent = fmtHps(p.peak_hps);
    $("sklPulseLow").textContent = "Low " + fmtHps(p.low_hps);
    $("sklSoloPct").textContent = (p.solo_share_pct ?? 0).toFixed(1) + "% solo";
    $("sklPoolPct").textContent = (p.pool_share_pct ?? 0).toFixed(1) + "% pool";
    $("sklSoloBar").style.width = Math.max(0, Math.min(100, p.solo_share_pct || 0)) + "%";
    $("sklPoolBar").style.width = Math.max(0, Math.min(100, p.pool_share_pct || 0)) + "%";
    $("sklWorkGh").textContent = (p.work_gh ?? 0).toFixed(2) + " GH";

    $("sklMoversPanel").classList.toggle("hidden", isNet);
    $("sklNetPanel").classList.toggle("hidden", !isNet);
    $("sklSplitBox").classList.toggle("hidden", isNet);
    $("sklPaceBox").classList.toggle("hidden", !isNet);

    if (isNet) {
      const tgt = p.target_s || 300;
      $("sklNbCount").textContent = int(p.blocks_in_span);
      $("sklNbAvg").textContent = fmtClockS(p.avg_interval_s);
      $("sklNbMed").textContent = fmtClockS(p.median_interval_s);
      $("sklNbMin").textContent = fmtClockS(p.min_interval_s);
      $("sklNbMax").textContent = fmtClockS(p.max_interval_s);
      const avgIv = Number(p.avg_interval_s || tgt);
      $("sklPaceBar").style.width = Math.max(2, Math.min(100, (avgIv / (2 * tgt)) * 100)) + "%";
      $("sklPaceVs").textContent = "avg " + fmtClockS(avgIv) + " (" + fmtVsTarget(avgIv, tgt) + ")";
      if ($("sklPoolPend").previousElementSibling) $("sklPoolPend").previousElementSibling.textContent = "Blocks in span";
      $("sklPoolPend").textContent = int(p.blocks_in_span);
      $("sklPoolPend").title = "Blocks found on chain in selected window";
    } else {
      $("sklPoolPend").textContent = p.pool_unpaid_xsl !== null && p.pool_unpaid_xsl !== undefined ? Number(p.pool_unpaid_xsl).toFixed(4) + " XSL" : DASH;
      if ($("sklPoolPend").previousElementSibling) $("sklPoolPend").previousElementSibling.textContent = "Pool unpaid";
      $("sklPoolPend").title = "scruple.eu pool unpaid ledger (not wallet balance)";
    }

    const rBtn = $("sklBigRise"), dBtn = $("sklBigDrop");
    if (p.biggest_rise) {
      rBtn.querySelector("strong").textContent = "+" + p.biggest_rise.chg_pct.toFixed(1) + "%";
      rBtn.querySelector("span").textContent = "at " + fmtTime(p.biggest_rise.t0);
      rBtn.onclick = () => focusBucket(p.biggest_rise.i);
    } else { rBtn.querySelector("strong").textContent = DASH; rBtn.querySelector("span").textContent = "—"; rBtn.onclick = null; }
    if (p.biggest_drop) {
      dBtn.querySelector("strong").textContent = "−" + Math.abs(p.biggest_drop.chg_pct).toFixed(1) + "%";
      dBtn.querySelector("span").textContent = "at " + fmtTime(p.biggest_drop.t0);
      dBtn.onclick = () => focusBucket(p.biggest_drop.i);
    } else { dBtn.querySelector("strong").textContent = DASH; dBtn.querySelector("span").textContent = "—"; dBtn.onclick = null; }

    const hLabel = Number(hours) === 0 ? "All history" : ("Window " + hours + "h");
    $("sklSpanNote").textContent = hLabel + " · " + fmtFullTime(data.t_start) + " → " + fmtFullTime(data.t_end) + " · bucket " + (data.bucket_secs >= 3600 ? (data.bucket_secs / 3600).toFixed(1) + "h" : Math.round(data.bucket_secs / 60) + "m");
    $("sklResetBtn").classList.toggle("hidden", view.lo <= 0.001 && view.hi >= 0.999);

    if (!isNet) {
      const mv = $("sklMovers");
      const mSig = JSON.stringify((data.movers || []).map(m => [m.id, m.hps, m.active])) + "|" + highlightContrib;
      if (mv._sig !== mSig) {
        clearEl(mv);
        mv._sig = mSig;
        (data.movers || []).forEach(m => {
          const b = el("button", "skl-mover" + (highlightContrib === m.id ? " on" : ""));
          b.type = "button";
          const left = el("span", "skl-mleft");
          left.appendChild(el("i", "dot " + (m.active ? "ok" : "")));
          left.appendChild(el("span", "skl-mname", m.label));
          const sub = el("small", "skl-mpool", m.pool);
          const r = el("span", "skl-mhps", fmtHps(m.hps));
          const top = el("div", "skl-mtop"); top.appendChild(left); top.appendChild(r);
          b.appendChild(top); b.appendChild(sub);
          b.addEventListener("click", () => {
            highlightContrib = (highlightContrib === m.id) ? null : m.id;
            renderRails();
            drawBubbles();
            renderContribTable();
          });
          mv.appendChild(b);
        });
      }
    }

    const sb = $("sklBlockList");
    const bSig = JSON.stringify(data.solo_blocks || []);
    if (sb._sig !== bSig) {
      clearEl(sb);
      sb._sig = bSig;
      const cbs = data.solo_blocks || [];
      if (!cbs.length) sb.appendChild(el("p", "skl-empty-note", "No solo blocks paid to tracked wallets in this window."));
      cbs.forEach(cb => {
        const btn = el("button", "skl-blk-row");
        btn.type = "button";
        btn.appendChild(el("strong", null, "Block #" + int(cb.height)));
        btn.appendChild(el("span", null, (cb.amount_grains / 1e8).toFixed(4) + " XSL · " + fmtTime(cb.timestamp)));
        btn.addEventListener("click", () => {
          const bi = Math.min(data.buckets.length - 1, Math.max(0, Math.floor(((cb.timestamp - data.t_start) / (data.t_end - data.t_start)) * data.buckets.length)));
          focusBucket(bi);
        });
        sb.appendChild(btn);
      });
    } else {
      // keep solo block buttons wired if skipped? already wired inside block
    }
    renderScopeChrome();
  }

  function focusBucket(i) {
    if (!data || !data.buckets || !data.buckets[i]) return;
    const n = data.buckets.length;
    const center = (i + 0.5) / n;
    const span = Math.min(1, Math.max(10 / n, 0.12));
    view.lo = Math.max(0, Math.min(1 - span, center - span / 2));
    view.hi = view.lo + span;
    renderRails();
    selectBucket(i);
  }

  // ---------- drill-in "who moved it" ----------
  function renderContribTable() {
    if (inspectData && inspectData.network) return;
    const tb = $("sklContribBody");
    if (!tb) return;
    clearEl(tb);
    if (!inspectData || !inspectData.ok) {
      const tr = document.createElement("tr");
      const td = el("td", "dimtxt", inspInflight ? "Computing contributors for this candle…" : "Click a candle in the skyline to see contributors.");
      td.colSpan = 5; tr.appendChild(td); tb.appendChild(tr);
      return;
    }
    if (!(inspectData.contributors || []).length) {
      const tr = document.createElement("tr");
      const td = el("td", "dimtxt", inspectData.samples_cur === 0 ? "No telemetry samples in this candle window (collector offline) — block events still listed." : "No pool/solo H/s contribution recorded.");
      td.colSpan = 5; tr.appendChild(td); tb.appendChild(tr);
      return;
    }
    (inspectData.contributors || []).forEach(c => {
      const tr = document.createElement("tr");
      if (highlightContrib === c.id || (hoverBubIdx !== null && bubLayout[hoverBubIdx] && bubLayout[hoverBubIdx].id === c.id)) tr.className = "skl-crow-on";
      const td0 = el("td", "vs-l");
      td0.appendChild(el("span", "skl-ckind " + (c.kind === "solo" ? "ok" : ""), c.kind === "solo" ? "S" : "P"));
      td0.appendChild(document.createTextNode(c.label));
      const sub = document.createElement("small"); sub.textContent = c.kind === "solo" ? "solo · own node" : c.pool; td0.appendChild(sub);
      tr.appendChild(td0);
      tr.appendChild(el("td", null, fmtHpsExact(c.avg_hps)));
      tr.appendChild(el("td", null, fmtHpsExact(c.prev_avg_hps)));
      const dTd = el("td", c.delta_hps > 0 ? "text-ok" : (c.delta_hps < 0 ? "text-warn" : ""), fmtSignHps(c.delta_hps));
      tr.appendChild(dTd);
      const shTd = el("td", "skl-share-td");
      const wrap = el("div", "skl-shbar"); const f = el("i"); f.style.width = Math.max(0, Math.min(100, c.share_pct)) + "%";
      wrap.appendChild(f); shTd.appendChild(wrap);
      shTd.appendChild(el("span", "skl-shpct", c.share_pct.toFixed(1) + "%"));
      tr.appendChild(shTd);
      tr.addEventListener("click", () => {
        highlightContrib = (highlightContrib === c.id) ? null : c.id;
        renderContribTable();
        drawBubbles();
      });
      tb.appendChild(tr);
    });
  }

  function layoutBubbles() {
    bubLayout = [];
    const cv = $("sklBubCanvas");
    if (!cv || !inspectData || !inspectData.contributors || !inspectData.contributors.length) return;
    const W = cv.clientWidth || 420, H = cv.clientHeight || 230;
    const cx = W / 2;
    const dxMax = Math.max(50, ...inspectData.contributors.map(c => Math.abs(c.delta_hps || 0))) * 1.3;
    const topC = inspectData.contributors.slice(0, 12);
    const items = topC.map(c => {
      const r = Math.max(11, Math.min(38, Math.sqrt(Math.max(1, c.avg_hps)) * 1.15));
      const x = Math.max(r + 8, Math.min(W - r - 8, cx + (c.delta_hps / dxMax) * (W * 0.40)));
      return { ...c, x, y: H / 2, r, homeX: x };
    });
    // simple relaxation so circles do not overlap
    for (let iter = 0; iter < 80; iter++) {
      for (let i = 0; i < items.length; i++) {
        const a = items[i];
        a.x += (a.homeX - a.x) * 0.06;
        for (let j = i + 1; j < items.length; j++) {
          const b = items[j];
          let dx = b.x - a.x, dy = b.y - a.y;
          let d = Math.hypot(dx, dy);
          const minD = a.r + b.r + 6;
          if (d < 1e-3) { dx = 0.1; dy = 0.1; d = 0.14; }
          if (d < minD) {
            const push = (minD - d) / 2;
            const ux = dx / d, uy = dy / d;
            a.x -= ux * push; a.y -= uy * push;
            b.x += ux * push; b.y += uy * push;
          }
        }
        a.y = Math.max(a.r + 22, Math.min(H - a.r - 24, a.y));
        a.x = Math.max(a.r + 4, Math.min(W - a.r - 4, a.x));
      }
    }
    bubLayout = items;
  }

  function drawBubbles() {
    const cv = $("sklBubCanvas");
    if (!cv) return;
    if (bubblesDirty || !bubLayout.length) { layoutBubbles(); bubblesDirty = false; }
    const W = cv.clientWidth || 420, H = cv.clientHeight || 230;
    const dpr = Math.max(1, Math.min(2.5, window.devicePixelRatio || 1));
    if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); }
    const ctx = cv.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const cx = W / 2;
    // zero line
    ctx.strokeStyle = "rgba(167,139,250,0.4)"; ctx.setLineDash([3, 4]); ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(cx, 22); ctx.lineTo(cx, H - 20); ctx.stroke(); ctx.setLineDash([]);
    ctx.font = "10px ui-monospace, Menlo, Consolas, monospace";
    ctx.fillStyle = "#8a94a0"; ctx.textBaseline = "middle";
    ctx.textAlign = "left"; ctx.fillText("← losing H/s vs prior", 6, 11);
    ctx.textAlign = "right"; ctx.fillText("gaining H/s →", W - 6, 11);

    bubLayout.forEach((b, idx) => {
      const isSolo = b.kind === "solo";
      const hi = highlightContrib === b.id || hoverBubIdx === idx;
      ctx.save();
      if (hi) { ctx.shadowColor = isSolo ? "#a78bfa" : "#60a5fa"; ctx.shadowBlur = 14; }
      ctx.beginPath(); ctx.arc(b.x, b.y, b.r, 0, Math.PI * 2);
      ctx.fillStyle = isSolo ? "rgba(168,85,247,0.35)" : "rgba(96,165,250,0.25)";
      ctx.fill();
      ctx.strokeStyle = isSolo ? "#c084fc" : "#60a5fa"; ctx.lineWidth = hi ? 2.5 : 1.5;
      ctx.stroke();
      if (highlightContrib === b.id) {
        ctx.beginPath(); ctx.setLineDash([3, 3]);
        ctx.arc(b.x, b.y, b.r + 5, 0, Math.PI * 2);
        ctx.strokeStyle = "#e9d5ff"; ctx.lineWidth = 1.4; ctx.stroke(); ctx.setLineDash([]);
      }
      ctx.restore();
      const shortName = b.kind === "solo" ? "Solo" : String(b.label).slice(0, 12);
      ctx.fillStyle = "#d8dee6"; ctx.font = "600 10px ui-monospace, Menlo, Consolas, monospace";
      ctx.textAlign = "center"; ctx.textBaseline = "top";
      ctx.fillText(shortName, b.x, b.y + b.r + 4);
    });
  }

  function fmtClockM(s) { return fmtClockS(s); }

  function renderInspectMeta() {
    if (!inspectData || !inspectData.ok) return;
    if (inspectData.network) {
      $("sklInTitle").textContent = "Network blocks · " + fmtFullTime(inspectData.t0) + " → " + fmtFullTime(inspectData.t1);
      $("sklNwBlocks").textContent = int(inspectData.blocks_in_window);
      $("sklNwAvg").textContent = fmtClockM(inspectData.avg_interval_s);
      $("sklNwMed").textContent = fmtClockM(inspectData.median_interval_s);
      $("sklNwFS").textContent = fmtClockM(inspectData.min_interval_s) + " / " + fmtClockM(inspectData.max_interval_s);
      $("sklNwVs").textContent = (inspectData.vs_target_pct !== null && inspectData.vs_target_pct !== undefined) ? ((inspectData.vs_target_pct >= 0 ? "+" : "−") + Math.abs(inspectData.vs_target_pct).toFixed(1) + "%") : DASH;
      $("sklNwWork").textContent = (inspectData.work_gh || 0).toFixed(2) + " GH";
      const fb = $("sklFastBody"), sb = $("sklSlowBody");
      clearEl(fb); clearEl(sb);
      (inspectData.fastest || []).forEach(b => {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", null, "#" + int(b.height)));
        tr.appendChild(el("td", null, fmtClockM(b.iv_s)));
        fb.appendChild(tr);
      });
      (inspectData.slowest || []).forEach(b => {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", null, "#" + int(b.height)));
        tr.appendChild(el("td", null, fmtClockM(b.iv_s)));
        sb.appendChild(tr);
      });
      return;
    }
    $("sklInTitle").textContent = "Who moved it · " + fmtFullTime(inspectData.t0) + " → " + fmtFullTime(inspectData.t1);
    $("sklInTotal").textContent = fmtHps(inspectData.total_avg_hps);
    $("sklInSolo").textContent = fmtHps(inspectData.solo_avg_hps) + " (" + fmtSignHps(inspectData.solo_delta_hps) + ")";
    $("sklInPool").textContent = fmtHps(inspectData.pool_avg_hps) + " (" + fmtSignHps(inspectData.pool_delta_hps) + ")";
    $("sklInSamples").textContent = inspectData.samples_cur === 0
      ? "0 samples (collector offline in this window — showing block markers)"
      : (int(inspectData.samples_cur) + " samples (prior window: " + int(inspectData.samples_prev) + ")");
    const cbBox = $("sklInBlocks");
    clearEl(cbBox);
    (inspectData.solo_blocks || []).forEach(cb => {
      cbBox.appendChild(el("span", "pill ok", "Block #" + int(cb.height) + " · " + (cb.amount_grains / 1e8).toFixed(4) + " XSL · " + fmtTime(cb.timestamp)));
    });
  }

  async function fetchInspect(t0, t1) {
    const seq = ++inspSeq;
    inspInflight = true;
    const reqScope = scope, reqWorker = workerSel;
    renderContribTable();
    try {
      let q = "api/v1/skyline?t0=" + encodeURIComponent(t0) + "&t1=" + encodeURIComponent(t1) + "&scope=" + encodeURIComponent(reqScope);
      if (reqScope === "worker" && reqWorker) q += "&worker=" + encodeURIComponent(reqWorker);
      const r = await fetch(q, { credentials: "same-origin", cache: "no-store" });
      if (!r.ok || seq !== inspSeq) return;
      const j = await r.json();
      if (!j || !j.ok || seq !== inspSeq) return;
      inspectData = j;
      bubblesDirty = true;
      const isNet = !!j.network;
      $("sklInContribGrid").classList.toggle("hidden", isNet);
      $("sklInNetGrid").classList.toggle("hidden", !isNet);
      $("sklInBlocks").classList.toggle("hidden", isNet);
      renderInspectMeta();
      if (!isNet) {
        renderContribTable();
        drawBubbles();
        if (reqScope === "worker" && reqWorker) { highlightContrib = reqWorker; renderContribTable(); }
      }
    } catch (_) {} finally {
      if (seq === inspSeq) inspInflight = false;
    }
  }

  function selectBucket(i) {
    if (!data || !data.buckets || !data.buckets[i]) return;
    const b = data.buckets[i];
    selectedI = i;
    inspectData = null;
    bubblesDirty = true;
    $("sklInside").classList.remove("hidden");
    $("sklInTitle").textContent = (scope === "network" ? "Network blocks · loading " : "Who moved it · loading ") + fmtFullTime(b.t0) + "…";
    fetchInspect(b.t0, b.t1);
  }

  // ---------- data fetch ----------
  async function fetchSkyline() {
    const seq = ++skySeq;
    const reqHours = hours, reqScope = scope, reqWorker = workerSel;
    inFlight = true;
    try {
      let url = "api/v1/skyline?hours=" + encodeURIComponent(reqHours) + "&buckets=" + BUCKET_COUNT + "&scope=" + encodeURIComponent(reqScope);
      if (reqScope === "worker" && reqWorker) url += "&worker=" + encodeURIComponent(reqWorker);
      const r = await fetch(url, { credentials: "same-origin", cache: "no-store" });
      if (!r.ok || seq !== skySeq) return;
      const j = await r.json();
      if (seq !== skySeq) return;
      if (!j || !j.ok) {
        $("sklHeadlineSub").textContent = (j && j.error) || "Skyline unavailable.";
        $("sklSpanNote").textContent = "waiting for data…";
        return;
      }
      data = j;
      renderRails();
      const desc = reqScope === "network"
        ? (Number(reqHours) === 0 ? "Whole chain H/s since genesis (20-block rolling work window)" : "Whole chain network H/s")
        : (reqScope === "solo" ? "Your solo miner H/s" : (reqScope === "worker" ? ("Pool worker H/s · " + reqWorker) : "My fleet combined H/s"));
      $("sklHeadlineSub").textContent = desc + " · open-to-close per bucket · scroll to zoom, click a candle for details";
      if (selectedI !== null) {
        const b = data.buckets[selectedI];
        if (b && (!b.empty || reqScope === "network")) fetchInspect(b.t0, b.t1);
        else { selectedI = null; inspectData = null; $("sklInside").classList.add("hidden"); }
      }
      draw(performance.now());
    } catch (_) {} finally {
      if (seq === skySeq) inFlight = false;
    }
  }
  function bindEvents() {
    const cv = $("sklCanvas");
    if (!cv || cv._bound) return;
    cv._bound = true;
    let downX = null, startView = null, dragged = false;

    cv.addEventListener("wheel", e => {
      e.preventDefault();
      const g = geom(); if (!g) return;
      const rect = cv.getBoundingClientRect();
      const fx = Math.max(0, Math.min(1, (e.clientX - rect.left - g.padL) / g.plotW));
      const span = view.hi - view.lo;
      const nextSpan = Math.max(6 / BUCKET_COUNT, Math.min(1, span * (e.deltaY < 0 ? 0.85 : 1.18)));
      const anchor = view.lo + fx * span;
      let lo = anchor - fx * nextSpan;
      lo = Math.max(0, Math.min(1 - nextSpan, lo));
      view.lo = lo; view.hi = lo + nextSpan;
      $("sklResetBtn").classList.toggle("hidden", view.lo <= 0.001 && view.hi >= 0.999);
      draw(performance.now());
    }, { passive: false });

    cv.addEventListener("pointerdown", e => {
      downX = e.clientX; startView = { lo: view.lo, hi: view.hi }; dragged = false;
    });
    cv.addEventListener("pointermove", e => {
      const g = geom(); if (!g) return;
      if (downX !== null && startView) {
        if (Math.abs(e.clientX - downX) > 4) dragged = true;
        if (dragged) {
          const dxFrac = (e.clientX - downX) / g.plotW * (startView.hi - startView.lo);
          const sp = startView.hi - startView.lo;
          let lo = Math.max(0, Math.min(1 - sp, startView.lo - dxFrac));
          view.lo = lo; view.hi = lo + sp;
          hideTip();
          return;
        }
      }
      const b = bucketAtClientX(e.clientX);
      hoverI = (b && !b.empty) ? b.i : null;
      if (b && !b.empty) {
        showTipAt(e.clientX, e.clientY, [
          [fmtFullTime(b.t0) + " → " + fmtTime(b.t1), "cb-tip-main"],
          [fmtSignPct(b.chg_pct) + " (" + fmtHps(b.open) + " → " + fmtHps(b.close) + ")", "skl-tip-val"],
          ["High " + fmtHps(b.high) + " · Low " + fmtHps(b.low), "cb-tip-sub"],
          ["Solo " + fmtHps(b.solo_avg_hps) + " · Pool " + fmtHps(b.pool_avg_hps), "cb-tip-sub"],
          ["Work " + (b.work_gh || 0).toFixed(3) + " GH · " + b.n + " samples", "cb-tip-sub"],
          [(b.solo_blocks && b.solo_blocks.length ? "★ " + b.solo_blocks.length + " solo block(s) here · " : "") + "click to see who moved it", "skl-tip-hint"],
        ]);
      } else hideTip();
      draw(performance.now());
    });
    cv.addEventListener("pointerup", e => {
      const wasDrag = dragged;
      downX = null; startView = null; dragged = false;
      if (!wasDrag) {
        const b = bucketAtClientX(e.clientX);
        if (b && !b.empty) selectBucket(b.i);
      } else {
        $("sklResetBtn").classList.toggle("hidden", view.lo <= 0.001 && view.hi >= 0.999);
      }
    });
    cv.addEventListener("pointerleave", () => { downX = null; startView = null; dragged = false; hoverI = null; hideTip(); draw(performance.now()); });
    cv.addEventListener("dblclick", () => { view = { lo: 0, hi: 1 }; renderRails(); draw(performance.now()); });

    $("sklZoomIn").addEventListener("click", () => zoomBy(0.7));
    $("sklZoomOut").addEventListener("click", () => zoomBy(1.4));
    $("sklResetBtn").addEventListener("click", () => { view = { lo: 0, hi: 1 }; renderRails(); draw(performance.now()); });

    document.querySelectorAll("#sklScopeTabs button").forEach(btn => {
      btn.addEventListener("click", () => {
        const ns = btn.getAttribute("data-s") || "fleet";
        if (ns === scope) return;
        scope = ns;
        view = { lo: 0, hi: 1 };
        selectedI = null; inspectData = null; highlightContrib = null;
        $("sklInside").classList.add("hidden");
        renderScopeChrome();
        fetchSkyline();
      });
    });
    const wSel = $("sklWorkerSel");
    if (wSel) wSel.addEventListener("change", () => {
      workerSel = wSel.value || "";
      selectedI = null; inspectData = null;
      $("sklInside").classList.add("hidden");
      renderScopeChrome();
      fetchSkyline();
    });

    document.querySelectorAll("#sklRangeTabs button").forEach(btn => {
      btn.addEventListener("click", () => {
        const rawH = btn.getAttribute("data-h");
        const nh = rawH === "0" ? 0 : (Number(rawH) || 24);
        if (nh === hours) return;
        hours = nh;
        view = { lo: 0, hi: 1 };
        selectedI = null; inspectData = null;
        $("sklInside").classList.add("hidden");
        document.querySelectorAll("#sklRangeTabs button").forEach(x => x.classList.toggle("on", x === btn));
        fetchSkyline();
      });
    });

    $("sklLatestBtn").addEventListener("click", () => {
      if (!data || !data.buckets) return;
      for (let i = data.buckets.length - 1; i >= 0; i--) {
        if (!data.buckets[i].empty) { selectBucket(i); break; }
      }
    });
    $("sklInClose").addEventListener("click", () => {
      selectedI = null; inspectData = null; highlightContrib = null;
      $("sklInside").classList.add("hidden");
      renderRails();
    });
    $("sklInZoom").addEventListener("click", () => { if (selectedI !== null) focusBucket(selectedI); });

    // contributor table event / bubble hover
    const bcv = $("sklBubCanvas");
    bcv.addEventListener("pointermove", e => {
      const rect = bcv.getBoundingClientRect();
      const mx = e.clientX - rect.left, my = e.clientY - rect.top;
      let found = null;
      bubLayout.forEach((b, idx) => { if (Math.hypot(mx - b.x, my - b.y) <= b.r) found = idx; });
      if (found !== hoverBubIdx) {
        hoverBubIdx = found;
        drawBubbles();
        renderContribTable();
      }
      if (found !== null) {
        const b = bubLayout[found];
        const tip = $("sklInTip");
        clearEl(tip);
        tip.appendChild(el("div", "cb-tip-main", b.label));
        tip.appendChild(el("div", "skl-tip-val", fmtHps(b.avg_hps) + " avg · " + fmtSignHps(b.delta_hps)));
        tip.appendChild(el("div", "cb-tip-sub", "Prior window avg " + fmtHps(b.prev_avg_hps) + " · " + b.share_pct + "% of avg total"));
        const st = $("sklBubWrap").getBoundingClientRect();
        tip.style.left = Math.max(6, Math.min(st.width - (tip.offsetWidth || 200) - 6, e.clientX - st.left + 12)) + "px";
        tip.style.top = Math.max(6, e.clientY - st.top - 70) + "px";
        tip.classList.remove("hidden");
      } else $("sklInTip").classList.add("hidden");
    });
    bcv.addEventListener("pointerleave", () => { hoverBubIdx = null; $("sklInTip").classList.add("hidden"); drawBubbles(); renderContribTable(); });
    bcv.addEventListener("click", () => {
      if (hoverBubIdx !== null && bubLayout[hoverBubIdx]) {
        const id = bubLayout[hoverBubIdx].id;
        highlightContrib = (highlightContrib === id) ? null : id;
        drawBubbles(); renderContribTable(); renderRails();
      }
    });

    window.addEventListener("resize", () => { if (active) { bubblesDirty = true; draw(performance.now()); drawBubbles(); } });
  }

  function zoomBy(factor) {
    const span = view.hi - view.lo;
    const nextSpan = Math.max(6 / BUCKET_COUNT, Math.min(1, span * factor));
    const mid = (view.lo + view.hi) / 2;
    let lo = mid - nextSpan / 2;
    lo = Math.max(0, Math.min(1 - nextSpan, lo));
    view.lo = lo; view.hi = lo + nextSpan;
    renderRails();
    draw(performance.now());
  }

  function setActive(v) {
    if (active === v) return;
    active = v;
    if (v) {
      bindEvents();
      renderScopeChrome();
      fetchSkyline();
      if (!pollTimer) pollTimer = setInterval(() => { if (!document.hidden) fetchSkyline(); }, 30000);
      if (!rafId) rafId = requestAnimationFrame(loop);
      if (selectedI !== null) renderContribTable();
      bubblesDirty = true;
    } else {
      if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      hideTip();
    }
  }

  window.addEventListener("scruple-page", e => {
    const p = e.detail && e.detail.page;
    setActive(p === "skyline");
  });

  if (location.hash.replace(/^#\/?/, "") === "skyline") setActive(true);
})();
