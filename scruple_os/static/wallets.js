/* Private Wallets & Activity page (#/wallets) — server-gated session, zero token persistence. */
(() => {
  "use strict";

  const $ = id => document.getElementById(id);
  const SVG_NS = "http:" + "//www.w3.org/2000/svg";
  const G = 100000000;

  let active = false;
  let bound = false;
  let timer = null;
  let data = null;
  let hideBal = false;
  let win = "24";
  let kindF = "all";
  let walletF = "all";
  let chartSel = "all";
  let shown = 100;
  let toastTimer = null;
  let chartPts = [];
  let chartLo = 0, chartHi = 1;

  function clearNode(n) {
    if (!n) return;
    while (n.firstChild) n.removeChild(n.firstChild);
  }
  function el(tag, cls, txt) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }
  function sEl(tag, attrs) {
    const n = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
    return n;
  }

  function fmtXslG(grains, withUnit = true, signed = false) {
    if (grains === null || grains === undefined) return "—";
    const n = Number(grains) / G;
    const abs = Math.abs(n);
    const str = abs.toFixed(8).replace(/(\.\d{4}\d*?)0+$/, "$1").replace(/\.$/, ".0000");
    const prefix = n < 0 ? "−" : (signed && n > 0 ? "+" : "");
    return prefix + str + (withUnit ? " XSL" : "");
  }

  function fmtTimeUTC(ts) {
    const d = new Date(Number(ts || 0) * 1000);
    if (!Number.isFinite(d.getTime()) || !ts) return "—";
    const p = v => String(v).padStart(2, "0");
    return d.getUTCFullYear() + "-" + p(d.getUTCMonth() + 1) + "-" + p(d.getUTCDate()) + " " + p(d.getUTCHours()) + ":" + p(d.getUTCMinutes());
  }

  function toast(msg) {
    let t = $("pwToast");
    if (!t) {
      t = el("div", "pw-toast hidden");
      t.id = "pwToast";
      document.body.appendChild(t);
    }
    t.textContent = msg;
    t.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 1800);
  }

  function copyText(text, label) {
    const done = () => toast((label || "Copied") + " to clipboard");
    const fallback = () => {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        ta.style.top = "0";
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
        done();
      } catch (_) {
        toast("Select & copy manually: " + text.slice(0, 24));
      }
    };
    try {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done).catch(fallback);
      } else {
        fallback();
      }
    } catch (_) { fallback(); }
  }

  async function apiGet(path) {
    const r = await fetch(path, {credentials: "same-origin", cache: "no-store"});
    let j = null;
    try { j = await r.json(); } catch (_) {}
    return {status: r.status, json: j};
  }
  async function apiPost(path, body) {
    const r = await fetch(path, {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body || {}),
    });
    let j = null;
    try { j = await r.json(); } catch (_) {}
    return {status: r.status, json: j};
  }

  function showPane(which) {
    $("pwOffCard").classList.toggle("hidden", which !== "off");
    $("pwLockCard").classList.toggle("hidden", which !== "lock");
    $("pwMain").classList.toggle("hidden", which !== "main");
  }

  function wipePrivateDom() {
    clearNode($("pwCards"));
    clearNode($("pwActBody"));
    clearNode($("pwChartSvg"));
    clearNode($("pwYAxis"));
    clearNode($("pwChartSel"));
    clearNode($("pwActWalletSel"));
    for (const id of ["pwTotCombined", "pwTotMature", "pwTotImmature", "pwTotNet", "pwTotWallets", "pwCovText", "pwActCount"]) {
      const n = $(id); if (n) n.textContent = "—";
    }
    $("pwLabelsSub").textContent = "—";
    $("pwCross").classList.add("hidden");
    $("pwTip").classList.add("hidden");
    $("pwMoreBtn").classList.add("hidden");
    chartPts = [];
  }

  function stopTimer() {
    if (timer) { clearInterval(timer); timer = null; }
  }

  function lockUI() {
    data = null;
    stopTimer();
    wipePrivateDom();
    const inp = $("pwTokenInput");
    if (inp) inp.value = "";
    showPane("lock");
  }

  async function loadOverview() {
    try {
      const r = await apiGet("api/v1/private/overview");
      if (r.status === 401 || !r.json || r.json.unlocked === false) {
        lockUI();
        return;
      }
      if (r.status !== 200 || !r.json.ok) return;
      data = r.json;
      if (data.empty) {
        wipePrivateDom();
        $("pwCovText").textContent = data.message || "Waiting for collector snapshot…";
        showPane("main");
        return;
      }
      renderAll();
      showPane("main");
    } catch (_) {
      // transient network failure — keep last state visible until next poll
    }
  }

  async function boot() {
    try {
      const r = await apiGet("api/v1/private/status");
      if (r.status === 404 || (r.json && r.json.enabled === false)) {
        stopTimer();
        wipePrivateDom();
        showPane("off");
        return;
      }
      if (r.json && r.json.unlocked) {
        showPane("main");
        await loadOverview();
        stopTimer();
        timer = setInterval(() => {
          if (active && !document.hidden && data) loadOverview();
        }, 30000);
      } else {
        lockUI();
      }
    } catch (_) {
      lockUI();
    }
  }

  function setActive(on) {
    if (on === active) return;
    active = on;
    if (active) {
      bindOnce();
      boot();
    } else {
      stopTimer();
    }
  }

  function netForWindow() {
    if (!data || !data.totals) return 0;
    if (win === "all") {
      let s = 0;
      for (const a of (data.activity || [])) s += Number(a.net_grains || 0);
      return s;
    }
    const cutoff = Math.floor(Date.now() / 1000) - Number(win) * 3600;
    let s = 0;
    for (const a of (data.activity || [])) {
      if (Number(a.timestamp || 0) >= cutoff) s += Number(a.net_grains || 0);
    }
    return s;
  }

  function renderAll() {
    if (!data) return;
    const t = data.totals || {};
    const mask = v => hideBal ? "••••••" : v;
    $("pwTotCombined").textContent = mask(fmtXslG(t.combined_grains));
    $("pwTotMature").textContent = mask(fmtXslG(t.mature_grains));
    $("pwTotImmature").textContent = mask(fmtXslG(t.immature_grains));
    const nv = netForWindow();
    $("pwTotNet").textContent = mask(fmtXslG(nv, true, true));
    $("pwTotNet").className = "pw-big " + (nv > 0 ? "pw-pos" : nv < 0 ? "pw-neg" : "");
    $("pwNetLabel").textContent = win === "24" ? "Net flow (24h)" : win === "168" ? "Net flow (7d)" : "Net flow (last 500 events)";
    $("pwTotWallets").textContent = String(t.wallets_count || (data.wallets || []).length);
    $("pwLabelsSub").textContent = (data.wallets || []).map(w => w.label).join(" · ") || "—";

    const age = data.server_age_secs !== undefined ? data.server_age_secs : 0;
    $("pwAgeChip").textContent = "updated " + Math.max(0, Number(age || 0)) + "s ago";
    $("pwAgeChip").classList.toggle("warn", Number(age) > 180);

    const cov = data.coverage || {};
    $("pwCovText").textContent = (cov.note || "Coverage unavailable") + "  ·  Tip height " + Number(data.height || 0).toLocaleString();

    renderCards();
    renderSelectors();
    drawChart();
    renderActivity();
  }

  function renderCards() {
    const box = $("pwCards");
    clearNode(box);
    const tip = Number(data.height || 0);
    for (const w of (data.wallets || [])) {
      const card = el("div", "panel pw-card");
      const top = el("div", "pw-c-top");
      top.appendChild(el("span", "pw-c-lbl", w.label || "Wallet"));
      if (w.multisig) top.appendChild(el("span", "pw-tag", "Multisig"));
      if (w.rank_known && w.richlist_rank) top.appendChild(el("span", "pw-tag gold", "Rich list #" + Number(w.richlist_rank).toLocaleString()));
      if (w.sent_txs === 0) top.appendChild(el("span", "pw-tag", "0 out (indexed)"));
      const sp = el("span", "spacer"); top.appendChild(sp);
      top.appendChild(el("span", "pw-muted", (w.utxos || 0) + " UTXOs"));
      card.appendChild(top);

      card.appendChild(el("div", "pw-c-bal", hideBal ? "••••••" : fmtXslG(w.combined_grains)));

      const kv = el("div", "pw-kv");
      const addKv = (k, val, cls) => {
        const wrap = el("div");
        wrap.appendChild(el("span", "", k));
        wrap.appendChild(el("b", cls || "", val));
        kv.appendChild(wrap);
      };
      addKv("Mature", hideBal ? "••••" : fmtXslG(w.mature_grains));
      addKv("Immature", hideBal ? "••••" : fmtXslG(w.immature_grains));
      addKv("24h net", hideBal ? "••••" : fmtXslG(w.net_24h_grains, true, true), w.net_24h_grains > 0 ? "pw-pos" : w.net_24h_grains < 0 ? "pw-neg" : "");
      addKv("7d net", hideBal ? "••••" : fmtXslG(w.net_7d_grains, true, true), w.net_7d_grains > 0 ? "pw-pos" : w.net_7d_grains < 0 ? "pw-neg" : "");
      card.appendChild(kv);

      const im = w.immature || [];
      if (im.length) {
        const imWrap = el("div", "pw-imm");
        for (const u of im) {
          imWrap.appendChild(el("div", "", "+" + (hideBal ? "••••" : fmtXslG(u.amount_grains)) + " · " + u.blocks_left + " blocks to maturity (h " + Number(u.height).toLocaleString() + ")"));
          const tr = el("div", "pw-track");
          const fill = el("div", "pw-fill");
          const prog = u.maturity > 0 ? Math.max(0, Math.min(1, 1 - (u.blocks_left / u.maturity))) : 0;
          fill.style.width = (prog * 100).toFixed(1) + "%";
          tr.appendChild(fill);
          imWrap.appendChild(tr);
        }
        card.appendChild(imWrap);
      }

      const addrEl = el("code", "pw-addr", w.address);
      addrEl.title = "Click to copy full address";
      addrEl.addEventListener("click", () => copyText(w.address, "Full address copied"));
      card.appendChild(addrEl);

      const viewBtn = el("button", "pw-c-link", "Filter activity to this wallet ↓");
      viewBtn.type = "button";
      viewBtn.addEventListener("click", () => {
        walletF = w.hash;
        shown = 100;
        const sel = $("pwActWalletSel");
        if (sel) sel.value = walletF;
        renderActivity();
        $("pwKindTabs").scrollIntoView({behavior: "smooth", block: "center"});
      });
      card.appendChild(viewBtn);
      box.appendChild(card);
    }
  }

  function renderSelectors() {
    const cs = $("pwChartSel");
    const prevCs = chartSel;
    clearNode(cs);
    const oAll = el("option", "", "Portfolio (combined, " + ((data.wallets || []).length) + " wallets)");
    oAll.value = "all";
    cs.appendChild(oAll);
    for (const w of (data.wallets || [])) {
      const o = el("option", "", w.label);
      o.value = w.hash;
      cs.appendChild(o);
    }
    cs.value = prevCs;
    if (cs.value !== prevCs) { chartSel = "all"; cs.value = "all"; }

    const ws = $("pwActWalletSel");
    clearNode(ws);
    const ow = el("option", "", "All wallets");
    ow.value = "all";
    ws.appendChild(ow);
    for (const w of (data.wallets || [])) {
      const o = el("option", "", w.label);
      o.value = w.hash;
      ws.appendChild(o);
    }
    ws.value = walletF;
    if (ws.value !== walletF) { walletF = "all"; ws.value = "all"; }
  }

  function niceStep(range, count) {
    if (range <= 0) return G / 10000;
    const raw = range / Math.max(1, count);
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    const r = raw / mag;
    const mult = r < 1.5 ? 1 : r < 3 ? 2 : r < 7 ? 5 : 10;
    return mult * mag;
  }

  function drawChart() {
    const svg = $("pwChartSvg");
    const yAxis = $("pwYAxis");
    clearNode(svg);
    clearNode(yAxis);
    const series = data && data.balance_series ? data.balance_series : [];
    if (series.length < 2) return;

    const pts = series.map(p => {
      const vmap = p.v || {};
      let val = 0;
      if (chartSel === "all") {
        for (const k of Object.keys(vmap)) val += Number(vmap[k] || 0);
      } else {
        val = Number(vmap[chartSel] || 0);
      }
      return {t: Number(p.t || 0), v: val};
    });
    chartPts = pts;

    let lo = Infinity, hi = -Infinity, t0 = pts[0].t, t1 = pts[pts.length - 1].t;
    for (const p of pts) { if (p.v < lo) lo = p.v; if (p.v > hi) hi = p.v; }
    const span = hi - lo;
    const pad = Math.max(span * 0.2, G * 0.0001);
    lo = Math.max(0, lo - pad);
    hi = hi + pad;
    if (t1 <= t0) t1 = t0 + 1;
    chartLo = lo; chartHi = hi;

    const W = 1000, H = 250, padB = 8, padT = 10;
    const xOf = t => ((t - t0) / (t1 - t0)) * W;
    const yOf = v => (padB + (1 - (v - lo) / (hi - lo || 1)) * (H - padB - padT));

    const defs = sEl("defs", {});
    const grad = sEl("linearGradient", {id: "pwFillGrad", x1: "0", y1: "0", x2: "0", y2: "1"});
    grad.appendChild(sEl("stop", {offset: "0%", "stop-color": "#a78bfa", "stop-opacity": "0.30"}));
    grad.appendChild(sEl("stop", {offset: "100%", "stop-color": "#a78bfa", "stop-opacity": "0.01"}));
    defs.appendChild(grad);
    svg.appendChild(defs);

    // grid lines in y-axis labels (HTML so text is never stretched)
    const step = niceStep(hi - lo, 4);
    for (let v = Math.ceil(lo / step) * step; v <= hi; v += step) {
      const topPct = (1 - (v - lo) / (hi - lo || 1)) * 100;
      const lab = el("div", "pw-ylab", hideBal ? "••••" : fmtXslG(v, false));
      lab.style.top = Math.max(4, Math.min(96, topPct)) + "%";
      yAxis.appendChild(lab);
      const gl = sEl("line", {x1: 0, y1: yOf(v), x2: W, y2: yOf(v), stroke: "rgba(167,139,250,0.10)", "stroke-width": 1, "vector-effect": "non-scaling-stroke"});
      svg.appendChild(gl);
    }

    let d = "";
    pts.forEach((p, i) => { d += (i === 0 ? "M" : "L") + xOf(p.t).toFixed(1) + "," + yOf(p.v).toFixed(1) + " "; });
    const areaD = d + "L" + W + "," + H + " L0," + H + " Z";
    svg.appendChild(sEl("path", {d: areaD, fill: "url(#pwFillGrad)", stroke: "none"}));
    svg.appendChild(sEl("path", {d: d, fill: "none", stroke: "#c4b5fd", "stroke-width": "2", "stroke-linejoin": "round", "stroke-linecap": "round", "vector-effect": "non-scaling-stroke"}));
  }

  function renderActivity() {
    const body = $("pwActBody");
    clearNode(body);
    if (!data) return;
    const tip = Number(data.height || 0);
    let list = (data.activity || []).filter(a => {
      if (walletF !== "all" && a.hash !== walletF) return false;
      if (kindF !== "all") {
        if (kindF === "received" && a.kind !== "received") return false;
        if (kindF === "sent" && a.kind !== "sent") return false;
        if (kindF === "mined" && a.kind !== "mined") return false;
      }
      if (win !== "all") {
        const cutoff = Math.floor(Date.now() / 1000) - Number(win) * 3600;
        if (Number(a.timestamp || 0) < cutoff) return false;
      }
      return true;
    });
    $("pwActCount").textContent = list.length + " events shown";
    const slice = list.slice(0, shown);
    const kindLabel = {received: "Received", sent: "Sent", mined: "Mined", self: "Self"};
    for (const a of slice) {
      const tr = el("tr");
      tr.appendChild(el("td", "", fmtTimeUTC(a.timestamp)));
      tr.appendChild(el("td", "", a.label || "Wallet"));
      const kindTd = el("td");
      kindTd.appendChild(el("span", "pw-type " + a.kind, kindLabel[a.kind] || a.kind));
      tr.appendChild(kindTd);
      const netTd = el("td", "r " + (a.net_grains > 0 ? "pw-pos" : a.net_grains < 0 ? "pw-neg" : ""), hideBal ? "••••••" : fmtXslG(a.net_grains, false, true));
      tr.appendChild(netTd);
      const conf = tip >= a.block_h ? (tip - a.block_h + 1).toLocaleString() : "0";
      tr.appendChild(el("td", "", "#" + Number(a.block_h).toLocaleString() + " (" + conf + ")"));
      const txTd = el("td");
      const code = el("code", "pw-txid", a.txid || "—");
      code.title = "Click to copy full transaction ID";
      code.addEventListener("click", () => { if (a.txid) copyText(a.txid, "Full TxID copied"); });
      txTd.appendChild(code);
      tr.appendChild(txTd);
      body.appendChild(tr);
    }
    if (!slice.length) {
      const tr = el("tr");
      const td = el("td", "pw-muted", "No activity matching these filters in the current window.");
      td.colSpan = 6;
      tr.appendChild(td);
      body.appendChild(tr);
    }
    const more = $("pwMoreBtn");
    more.classList.toggle("hidden", list.length <= shown);
  }

  async function doUnlock() {
    const inp = $("pwTokenInput");
    const token = inp ? inp.value : "";
    if (!token) {
      $("pwUnlockErr").textContent = "Enter the private page passphrase.";
      return;
    }
    $("pwUnlockErr").textContent = "";
    try {
      const r = await apiPost("api/v1/private/unlock", {token});
      if (inp) inp.value = "";
      if (r.status === 200 && r.json && r.json.unlocked) {
        await boot();
      } else if (r.status === 429) {
        $("pwUnlockErr").textContent = "Too many unlock attempts — wait one minute and try again.";
      } else {
        $("pwUnlockErr").textContent = "Invalid private token or private page unavailable.";
      }
    } catch (_) {
      $("pwUnlockErr").textContent = "Network error contacting dashboard.";
    }
  }

  async function doLock() {
    try { await apiPost("api/v1/private/lock", {}); } catch (_) {}
    lockUI();
  }

  function bindOnce() {
    if (bound) return;
    bound = true;
    $("pwUnlockBtn").addEventListener("click", doUnlock);
    $("pwTokenInput").addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); doUnlock(); } });
    $("pwLockBtn").addEventListener("click", doLock);
    $("pwRefreshBtn").addEventListener("click", () => { loadOverview(); });
    $("pwHideBalBtn").addEventListener("click", () => {
      hideBal = !hideBal;
      $("pwHideBalBtn").textContent = hideBal ? "Show balances" : "Hide balances";
      renderAll();
    });
    $("pwWinTabs").querySelectorAll("button[data-win]").forEach(b => {
      b.addEventListener("click", () => {
        win = b.getAttribute("data-win");
        $("pwWinTabs").querySelectorAll("button[data-win]").forEach(x => x.classList.toggle("on", x === b));
        shown = 100;
        renderAll();
      });
    });
    $("pwKindTabs").querySelectorAll("button[data-kind]").forEach(b => {
      b.addEventListener("click", () => {
        kindF = b.getAttribute("data-kind");
        $("pwKindTabs").querySelectorAll("button[data-kind]").forEach(x => x.classList.toggle("on", x === b));
        shown = 100;
        renderActivity();
      });
    });
    $("pwActWalletSel").addEventListener("change", e => { walletF = e.target.value; shown = 100; renderActivity(); });
    $("pwChartSel").addEventListener("change", e => { chartSel = e.target.value; drawChart(); });
    $("pwMoreBtn").addEventListener("click", () => { shown += 100; renderActivity(); });

    const wrap = $("pwChartWrap");
    wrap.addEventListener("mousemove", e => {
      if (!chartPts.length) return;
      const rect = wrap.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const frac = Math.max(0, Math.min(1, x / (rect.width || 1)));
      let best = chartPts[0];
      for (const p of chartPts) if (Math.abs(p.t - (chartPts[0].t + frac * (chartPts[chartPts.length - 1].t - chartPts[0].t))) < Math.abs(best.t - (chartPts[0].t + frac * (chartPts[chartPts.length - 1].t - chartPts[0].t)))) best = p;
      const cross = $("pwCross"), tip = $("pwTip");
      cross.style.left = x + "px";
      cross.classList.remove("hidden");
      tip.textContent = fmtTimeUTC(best.t) + " UTC · " + (hideBal ? "••••••" : fmtXslG(best.v));
      tip.classList.remove("hidden");
      const leftPos = x + 160 > rect.width ? x - 215 : x + 12;
      tip.style.left = Math.max(4, leftPos) + "px";
      tip.style.top = "14px";
    });
    wrap.addEventListener("mouseleave", () => {
      $("pwCross").classList.add("hidden");
      $("pwTip").classList.add("hidden");
    });

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && active && data) loadOverview();
    });
  }

  window.addEventListener("scruple-page", e => {
    const p = e.detail && e.detail.page;
    setActive(p === "wallets");
  });

  if (location.hash.replace(/^#\/?/, "") === "wallets") {
    active = true;
    bindOnce();
    boot();
  }
})();
