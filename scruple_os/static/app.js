"use strict";

const $ = id => document.getElementById(id);
const fmt = (n, d = 1) => (n === null || n === undefined) ? "—" : Number(n).toLocaleString(undefined, {maximumFractionDigits: d});
const fmtXs = x => (x === null || x === undefined) ? "—" : (x < 0.01 ? Number(x).toFixed(6) : Number(x).toFixed(4)) + " XSL";

let fleet = null, rigState = null, wallet = null, hist = [], histSummary = {};
let selectedRig = null, hoursSel = 6, metricSel = "hps", healthTarget = "";
let chartStyle = "osc", chartHoverX = null;
try {
  const savedStyle = localStorage.getItem("scrupleos.chartStyle");
  if (savedStyle === "osc" || savedStyle === "bars" || savedStyle === "step") chartStyle = savedStyle;
} catch (_) {}
let pollTimer = null, histTimer = null;
let authStatus = {auth_required: false, nip46_enabled: false, nip46_relays: []};
let nip46Gen = 0, nip46Loaded = false;

function sha256HexFallback(str) {
  const utf8 = new TextEncoder().encode(str);
  const words = [];
  for (let i = 0; i < utf8.length; i++) words[i >> 2] = (words[i >> 2] || 0) | (utf8[i] << (24 - (i % 4) * 8));
  const bitLen = utf8.length * 8;
  words[bitLen >> 5] = (words[bitLen >> 5] || 0) | (0x80 << (24 - (bitLen % 32)));
  words[(((bitLen + 64) >> 9) << 4) + 15] = bitLen;
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const W = new Array(64);
  const rotr = (n, x) => (x >>> n) | (x << (32 - n));
  for (let i = 0; i < words.length; i += 16) {
    let [a,b,c,d,e,f,g,h] = H;
    for (let j = 0; j < 64; j++) {
      W[j] = j < 16 ? (words[i + j] | 0) : (
        ((rotr(17, W[j-2]) ^ rotr(19, W[j-2]) ^ (W[j-2] >>> 10)) + W[j-7] +
         (rotr(7, W[j-15]) ^ rotr(18, W[j-15]) ^ (W[j-15] >>> 3)) + W[j-16]) | 0
      );
      const t1 = (h + (rotr(6, e) ^ rotr(11, e) ^ rotr(25, e)) + ((e & f) ^ (~e & g)) + K[j] + W[j]) | 0;
      const t2 = ((rotr(2, a) ^ rotr(13, a) ^ rotr(22, a)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
    H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
  }
  return H.map(x => (x >>> 0).toString(16).padStart(8, "0")).join("");
}

async function sha256Hex(str) {
  if (window.crypto && window.crypto.subtle) {
    const buf = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
  }
  return sha256HexFallback(str);
}

function fmtAge(secs) {
  if (secs === null || secs === undefined) return "—";
  const s = Math.max(0, Math.round(secs));
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m";
  if (s < 86400) return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
  return Math.floor(s / 86400) + "d " + Math.floor((s % 86400) / 3600) + "h";
}

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function makeCell(text, cls) {
  const td = document.createElement("td");
  if (cls) {
    const sp = document.createElement("span");
    sp.className = cls;
    sp.textContent = text;
    td.appendChild(sp);
  } else {
    td.textContent = text;
  }
  return td;
}

function stopPolling() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  if (histTimer) { clearInterval(histTimer); histTimer = null; }
}

function startPolling() {
  stopPolling();
  refreshAll();
  fetchHist(hoursSel);
  pollTimer = setInterval(refreshAll, 5000);
  histTimer = setInterval(() => fetchHist(hoursSel), 120000);
}

async function loadNip46Bundle() {
  if (nip46Loaded && window.ScrupleNIP46) return window.ScrupleNIP46;
  await new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = "static/nip46.bundle.js";
    s.onload = () => { nip46Loaded = true; resolve(); };
    s.onerror = () => reject(new Error("Failed to load NIP-46 bundle"));
    document.head.appendChild(s);
  });
  return window.ScrupleNIP46;
}

async function prepareLoginChallenge() {
  const chalRes = await fetch("api/v1/auth/challenge", {method: "POST", credentials: "same-origin"});
  const chal = await chalRes.json();
  if (!chalRes.ok || !chal.ok) throw new Error("Unable to obtain login challenge");
  const body = JSON.stringify({challenge: chal.challenge});
  const payloadHash = await sha256Hex(body);
  const unsigned = {
    kind: chal.kind || 27235,
    created_at: Math.floor(Date.now() / 1000),
    tags: [
      ["u", chal.url],
      ["method", "POST"],
      ["payload", payloadHash],
      ["challenge", chal.challenge]
    ],
    content: ""
  };
  return { unsigned, body };
}

async function submitSignedLogin(ev, body) {
  const bytes = new TextEncoder().encode(JSON.stringify(ev));
  let bin = "";
  bytes.forEach(b => { bin += String.fromCharCode(b); });
  const b64 = btoa(bin);
  const res = await fetch("api/v1/auth/login", {
    method: "POST",
    credentials: "same-origin",
    headers: {"Content-Type": "application/json", "Authorization": "Nostr " + b64},
    body
  });
  if (!res.ok) throw new Error("Authentication rejected");
  $("gate").classList.add("hidden");
  $("logoutBtn").classList.toggle("hidden", !authStatus.auth_required);
  startPolling();
}

async function doSignInExt() {
  const err = $("gateerr");
  err.textContent = "";
  if (!window.nostr || typeof window.nostr.signEvent !== "function") {
    err.textContent = "No NIP-07 extension detected. Enable site access for this origin.";
    return;
  }
  try {
    const { unsigned, body } = await prepareLoginChallenge();
    const ev = await window.nostr.signEvent(unsigned);
    await submitSignedLogin(ev, body);
  } catch (e) {
    err.textContent = (e && e.message) ? e.message : "Sign-in cancelled or failed.";
  }
}

async function startQrLogin() {
  nip46Gen += 1;
  const myGen = nip46Gen;
  const err = $("gateerr");
  err.textContent = "Connecting to NIP-46 relays…";
  try {
    const n46 = await loadNip46Bundle();
    const { uri, qrDataUrl, clientSk } = await n46.makeConnectQr(authStatus.nip46_relays, "ScrupleOS");
    if (myGen !== nip46Gen) return;
    $("qrImg").src = qrDataUrl;
    $("qrUri").textContent = uri;
    err.textContent = "Scan QR with your mobile signer and approve…";
    let loginBody = "";
    const signed = await n46.signWithNostrConnect(
      uri,
      clientSk,
      async () => {
        const prep = await prepareLoginChallenge();
        loginBody = prep.body;
        return prep.unsigned;
      },
      () => myGen !== nip46Gen
    );
    if (myGen !== nip46Gen) return;
    await submitSignedLogin(signed, loginBody);
  } catch (e) {
    if (myGen === nip46Gen) err.textContent = (e && e.message) ? e.message : "NIP-46 QR login failed.";
  }
}

async function startBunkerLogin() {
  nip46Gen += 1;
  const myGen = nip46Gen;
  const err = $("gateerr");
  const rawInput = ($("bunkerInput").value || "").trim();
  if (rawInput.toLowerCase().startsWith("nsec1")) {
    err.textContent = "Refused: never paste private nsec keys. Use a bunker:// URI or NIP-07 extension.";
    return;
  }
  err.textContent = "Connecting to bunker…";
  try {
    const n46 = await loadNip46Bundle();
    let loginBody = "";
    const signed = await n46.signWithBunker(
      rawInput,
      async () => {
        const prep = await prepareLoginChallenge();
        loginBody = prep.body;
        return prep.unsigned;
      },
      () => myGen !== nip46Gen
    );
    if (myGen !== nip46Gen) return;
    await submitSignedLogin(signed, loginBody);
  } catch (e) {
    if (myGen === nip46Gen) err.textContent = (e && e.message) ? e.message : "Bunker login failed.";
  }
}

function switchLoginTab(tab) {
  nip46Gen += 1;
  $("gateerr").textContent = "";
  $("ltExt").classList.toggle("on", tab === "ext");
  $("ltQr").classList.toggle("on", tab === "qr");
  $("ltBunker").classList.toggle("on", tab === "bunker");
  $("lpExt").classList.toggle("hidden", tab !== "ext");
  $("lpQr").classList.toggle("hidden", tab !== "qr");
  $("lpBunker").classList.toggle("hidden", tab !== "bunker");
  if (tab === "qr") startQrLogin();
}

$("signin").addEventListener("click", doSignInExt);
$("ltExt").addEventListener("click", () => switchLoginTab("ext"));
$("ltQr").addEventListener("click", () => switchLoginTab("qr"));
$("ltBunker").addEventListener("click", () => switchLoginTab("bunker"));
$("qrRefresh").addEventListener("click", startQrLogin);
$("qrCancel").addEventListener("click", () => switchLoginTab("ext"));
$("bunkerSign").addEventListener("click", startBunkerLogin);
$("bunkerCancel").addEventListener("click", () => switchLoginTab("ext"));

$("logoutBtn").addEventListener("click", async () => {
  stopPolling();
  nip46Gen += 1;
  await fetch("api/v1/auth/logout", {method: "POST", credentials: "same-origin"}).catch(() => {});
  $("gateerr").textContent = "Signed out.";
  $("gate").classList.remove("hidden");
});

async function refreshAll() {
  try {
    const rigUrl = selectedRig ? ("api/v1/rig/" + encodeURIComponent(selectedRig)) : "api/v1/state";
    const [fRes, rRes, wRes] = await Promise.all([
      fetch("api/v1/fleet", {credentials: "same-origin"}),
      fetch(rigUrl, {credentials: "same-origin"}),
      fetch("api/v1/wallet", {credentials: "same-origin"}),
    ]);
    if (fRes.status === 401 || rRes.status === 401) {
      stopPolling();
      $("gate").classList.remove("hidden");
      $("gateerr").textContent = "Session expired — sign in again.";
      return;
    }
    if (fRes.ok) fleet = await fRes.json();
    if (rRes.ok) rigState = await rRes.json();
    else if (rRes.status === 404) $("fresh").textContent = "waiting for telemetry records…";
    if (wRes.ok) wallet = await wRes.json();
    render();
  } catch (e) {
    $("fresh").textContent = "reconnecting…";
  }
}

async function fetchHist(h) {
  const q = "api/v1/history?hours=" + encodeURIComponent(h) + (selectedRig ? "&rig=" + encodeURIComponent(selectedRig) : "");
  const r = await fetch(q, {credentials: "same-origin"});
  if (!r.ok) return;
  const j = await r.json().catch(() => ({}));
  hist = j.points || [];
  histSummary = j.summary || {};
  renderChartSummary();
  drawSpark();
}

$("rangeGrp").querySelectorAll("button").forEach(btn => {
  btn.addEventListener("click", () => {
    hoursSel = Number(btn.getAttribute("data-h"));
    $("rangeGrp").querySelectorAll("button").forEach(b => b.classList.toggle("on", b === btn));
    fetchHist(hoursSel);
  });
});

function setMetric(m) {
  metricSel = m;
  $("mHps").classList.toggle("on", m === "hps");
  $("mTemp").classList.toggle("on", m === "tctl");
  renderChartSummary();
  drawChart();
}
$("mHps").addEventListener("click", () => setMetric("hps"));
$("mTemp").addEventListener("click", () => setMetric("tctl"));

function syncStyleButtons() {
  document.querySelectorAll("#styleGrp button").forEach(b => {
    b.classList.toggle("on", b.dataset.s === chartStyle);
  });
}
syncStyleButtons();
document.querySelectorAll("#styleGrp button").forEach(b => {
  b.addEventListener("click", () => {
    const s = b.dataset.s;
    if (s !== "osc" && s !== "bars" && s !== "step") return;
    chartStyle = s;
    try { localStorage.setItem("scrupleos.chartStyle", s); } catch (_) {}
    syncStyleButtons();
    drawChart();
  });
});

function switchTab(name) {
  $("tabWorkers").classList.toggle("on", name === "workers");
  $("tabLedger").classList.toggle("on", name === "ledger");
  $("tabSecurity").classList.toggle("on", name === "security");
  $("paneWorkers").classList.toggle("hidden", name !== "workers");
  $("paneLedger").classList.toggle("hidden", name !== "ledger");
  $("paneSecurity").classList.toggle("hidden", name !== "security");
}
$("tabWorkers").addEventListener("click", () => switchTab("workers"));
$("tabLedger").addEventListener("click", () => switchTab("ledger"));
$("tabSecurity").addEventListener("click", () => switchTab("security"));

let lastLogLines = [];

async function fetchLogs() {
  if (authStatus && authStatus.deploy_target === "vps") return;
  try {
    const url = selectedRig ? ("api/v1/logs?rig=" + encodeURIComponent(selectedRig)) : "api/v1/logs";
    const r = await fetch(url, {credentials: "same-origin"});
    if (!r.ok) return;
    const j = await r.json();
    if (j.disabled) {
      lastLogLines = [];
      $("logsPre").textContent = "Logs disabled in VPS mode.";
    } else if (j.lines && j.lines.length) {
      lastLogLines = j.lines.slice();
      $("logsPre").textContent = lastLogLines.join("\n");
    } else {
      lastLogLines = [];
      $("logsPre").textContent = "No recent journal lines captured yet.";
    }
  } catch (_) {}
}

setInterval(() => {
  const d = new Date();
  $("clock").textContent = d.toLocaleTimeString([], {hour12: false}) + " " + d.toLocaleDateString();
}, 1000);

function meter(barEl, valEl, v, max, warnAt, unit = " °C") {
  if (v === null || v === undefined) { valEl.textContent = "—"; barEl.firstChild.style.width = "0%"; return; }
  valEl.textContent = Math.round(v) + unit;
  const pct = Math.max(0, Math.min(100, v / max * 100));
  barEl.firstChild.style.width = pct + "%";
  barEl.classList.toggle("hot", v >= max);
  barEl.classList.toggle("warm", v >= warnAt && v < max);
}

function renderFleetBar() {
  const bar = $("fleetBar");
  clearEl(bar);
  if (!fleet || !fleet.rigs || (fleet.rigs.length <= 1 && !selectedRig)) return;

  const allBtn = document.createElement("button");
  allBtn.type = "button";
  allBtn.className = "rigpill" + (selectedRig === null ? " on" : "");
  const allDot = document.createElement("span");
  allDot.className = "dot " + (fleet.active_rigs > 0 ? "ok" : "off");
  allBtn.appendChild(allDot);
  allBtn.appendChild(document.createTextNode("All Rigs (" + fleet.total_rigs + ") · " + fmt(fleet.total_hashrate_hps, 0) + " H/s"));
  allBtn.addEventListener("click", () => { selectedRig = null; refreshAll(); fetchHist(hoursSel); });
  bar.appendChild(allBtn);

  (fleet.rigs || []).forEach(r => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "rigpill" + (selectedRig === r.rig_id ? " on" : "");
    const dot = document.createElement("span");
    const stale = r.fresh && r.fresh.stale;
    dot.className = "dot " + (stale ? "bad" : (r.config_regression ? "warn" : (r.mining_active ? "ok" : "")));
    b.appendChild(dot);
    b.appendChild(document.createTextNode(r.rig_id + " · " + fmt(r.total_hashrate_hps, 0) + " H/s"));
    b.addEventListener("click", () => { selectedRig = r.rig_id; refreshAll(); fetchHist(hoursSel); });
    bar.appendChild(b);
  });
}

function renderChartSummary() {
  const isTemp = metricSel === "tctl";
  const unit = isTemp ? " °C" : " H/s";
  const dec = isTemp ? 1 : 0;
  const avgVal = isTemp ? histSummary.avg_temp : histSummary.avg_hps;
  const peakVal = isTemp ? histSummary.peak_temp : histSummary.peak_hps;
  const minVal = isTemp ? histSummary.min_temp : histSummary.min_hps;
  $("sumAvg").textContent = avgVal !== null && avgVal !== undefined ? fmt(avgVal, dec) + unit : "—";
  $("sumPeak").textContent = peakVal !== null && peakVal !== undefined ? fmt(peakVal, dec) + unit : "—";
  $("sumMin").textContent = minVal !== null && minVal !== undefined ? fmt(minVal, dec) + unit : "—";
  $("sumSpan").textContent = histSummary.span_secs ? fmtAge(histSummary.span_secs) : "—";
}

function render() {
  renderFleetBar();
  const s = rigState;
  if (!s) return;

  const hh = s.host_health || {}, mn = s.miners || {}, der = s.derived || {};
  const solo = mn.solo || {}, poolM = mn.pool || {}, pool = s.pool_api || {};
  const node = s.node || {}, win = s.window || {}, fr = s.fresh || {}, pwr = s.power || {};
  const posture = s.node_posture || {};
  const daily = s.daily_usage || (fleet && !selectedRig ? fleet.daily_usage : null) || {};
  const pm = (fleet && !selectedRig ? fleet.pool_miner : null) || s.pool_miner || {};
  const hasPool = Boolean(poolM.active || poolM.enabled || (poolM.pending_xsl !== null && poolM.pending_xsl !== undefined) || (pm && pm.ok));
  const soloOnly = (mn.mode === "xsl-solo" && !(pm && pm.ok)) || (!hasPool && Boolean(solo.active || solo.enabled));

  const stale = fr.stale === true || fr.age_secs > 300;
  const workerRows = (fleet && !selectedRig ? fleet.workers : s.workers) || [];
  const activeWorkers = fleet && !selectedRig ? fleet.active_workers : workerRows.filter(w => w.active).length;

  const mining = !!(selectedRig ? der.mining_active : (fleet ? (fleet.active_rigs > 0 || (pm.ok && pm.active_worker_count > 0)) : der.mining_active));
  if (stale) {
    $("chipMine").textContent = "Stale";
    $("chipMine").className = "chip bad";
  } else if (mining) {
    $("chipMine").textContent = "● Mining";
    $("chipMine").className = "chip ok";
  } else {
    $("chipMine").textContent = win.state === "off-schedule" ? "Off-schedule" : "Idle";
    $("chipMine").className = "chip off";
  }

  const heroHps = selectedRig ? der.total_hashrate_hps : (fleet ? fleet.total_hashrate_hps : der.total_hashrate_hps);
  $("hps").textContent = heroHps ? fmt(heroHps, 0) + " H/s" : (mining ? "0 H/s" : "—");
  const thrText = solo.threads ? (solo.threads + "T solo") : (poolM.threads ? (poolM.threads + "T pool") : "RandomX CPU");
  const cpuShort = hh.cpu_model ? (" · " + hh.cpu_model.replace(/\s+/g, " ")) : "";
  const countStr = selectedRig
    ? ("rig " + selectedRig + " · " + activeWorkers + "/" + workerRows.length + " active")
    : (activeWorkers + "/" + workerRows.length + " workers active");
  $("hpsSub").textContent = countStr + cpuShort;

  $("stWorkers").textContent = workerRows.length ? (activeWorkers + " / " + workerRows.length) : "0";
  const uptimeStr = s.uptime_secs !== null && s.uptime_secs !== undefined ? ("up " + fmtAge(s.uptime_secs)) : thrText;
  const poolRej = pm.ok ? pm.rejected_shares : poolM.rejected;
  $("stWorkersSub").textContent = hasPool ? ("rej " + (poolRej ?? 0) + " · " + uptimeStr) : uptimeStr;

  $("stEff").textContent = der.hashes_per_watt ? fmt(der.hashes_per_watt, 1) + " H/W" : (pwr.watts ? fmt(pwr.watts, 0) + " W" : "—");
  const kwhText = daily.kwh_today !== null && daily.kwh_today !== undefined ? (fmt(daily.kwh_today, 3) + " kWh today") : (pwr.kwh_day_est ? fmt(pwr.kwh_day_est, 2) + " kWh/d est" : "");
  $("stWatts").textContent = pwr.watts
    ? (fmt(pwr.watts, 0) + " W (" + (pwr.source || "rapl") + ")" + (kwhText ? " · " + kwhText : ""))
    : (kwhText || "power n/a");

  const hrsToday = daily.hours_mined_today !== null && daily.hours_mined_today !== undefined ? (fmt(daily.hours_mined_today, 2) + "h today") : "—";
  $("stHoursToday").textContent = hrsToday;
  const evText = der.expected_xsl_day_window !== null && der.expected_xsl_day_window !== undefined ? (fmtXs(der.expected_xsl_day_window) + "/d") : "—";
  const etaText = (!hasPool || mn.mode === "xsl-solo") && der.solo_expected_hours_per_block
    ? (" · ~" + fmt(der.solo_expected_hours_per_block, 0) + "h/blk")
    : "";
  $("stEvSub").textContent = evText + etaText;

  const blocksCount = fleet && !selectedRig ? fleet.blocks_found_total : (der.blocks_found_total ?? 0);
  $("stBlocks").textContent = String(blocksCount ?? 0) + " blk";

  // Watch-Only Wallet & Rewards
  const wo = (wallet && wallet.ok) ? wallet : (s.watch_only || {});
  const hasNodeWallet = Boolean(wo && wo.ok);
  const payoutDisplay = wo.masked_address || s.payout_address || "unconfigured";
  ["lblWoMature", "woMature", "lblWoImmature", "woImmature", "lblWoTotal", "woTotal"].forEach(id => {
    $(id).classList.toggle("hidden", !hasNodeWallet);
  });
  $("woPayoutAddr").textContent = payoutDisplay;
  $("woMature").textContent = wo.mature_xsl !== undefined && wo.mature_xsl !== null ? fmtXs(wo.mature_xsl) : "—";
  $("woImmature").textContent = wo.immature_xsl !== undefined && wo.immature_xsl !== null ? fmtXs(wo.immature_xsl) : "—";
  $("woTotal").textContent = wo.total_xsl !== undefined && wo.total_xsl !== null ? fmtXs(wo.total_xsl) : "—";

  const poolPendingXsl = (poolM.pending_xsl !== null && poolM.pending_xsl !== undefined) ? poolM.pending_xsl : (pm.ok ? pm.pending_xsl : null);
  if (hasNodeWallet) {
    $("woTargetPill").textContent = "watch-only RPC";
    $("woTargetPill").className = "pill ok";
    $("woNoNodeNote").classList.add("hidden");
    $("woNoNodeNote").textContent = "";
    const rewardEst = wo.total_xsl !== undefined && wo.total_xsl !== null ? fmtXs(wo.total_xsl) : (blocksCount ? (blocksCount + " blk") : "0.0000 XSL");
    $("stRewards").textContent = (poolPendingXsl !== null && poolPendingXsl !== undefined && !soloOnly)
      ? (rewardEst + " · pend " + fmtXs(poolPendingXsl))
      : ("wallet " + rewardEst);
    if (soloOnly) {
      $("woExtraLabel").textContent = "utxos / blocks";
      $("woUtxoPool").textContent = (wo.utxo_count ?? "—") + " utxos · " + String(blocksCount ?? 0) + " blk";
    } else {
      $("woExtraLabel").textContent = "utxos / pool unpaid";
      const paidTxt = (pm.ok && pm.paid_xsl !== null && pm.paid_xsl !== undefined) ? (" (paid " + fmtXs(pm.paid_xsl) + ")") : "";
      $("woUtxoPool").textContent = (wo.utxo_count ?? "—") + " / " + (poolPendingXsl !== null && poolPendingXsl !== undefined ? fmtXs(poolPendingXsl) + paidTxt : "—");
    }
  } else {
    $("woTargetPill").textContent = (pm.ok || s.collector_transport === "pool-only") ? "pool only · no node" : (s.payout_address ? "no node RPC" : "unconfigured");
    $("woTargetPill").className = "pill";
    if (!soloOnly) {
      $("woExtraLabel").textContent = "pool unpaid / paid";
      const pendTxt = (poolPendingXsl !== null && poolPendingXsl !== undefined) ? fmtXs(poolPendingXsl) : "—";
      const paidOnlyTxt = (pm.ok && pm.paid_xsl !== null && pm.paid_xsl !== undefined) ? fmtXs(pm.paid_xsl) : null;
      $("woUtxoPool").textContent = paidOnlyTxt !== null ? (pendTxt + " / " + paidOnlyTxt) : pendTxt;
      $("stRewards").textContent = (poolPendingXsl !== null && poolPendingXsl !== undefined)
        ? ("pool pend " + fmtXs(poolPendingXsl))
        : (blocksCount ? (blocksCount + " blk") : "no node");
    } else {
      $("woExtraLabel").textContent = "blocks mined";
      $("woUtxoPool").textContent = String(blocksCount ?? 0) + " blk";
      $("stRewards").textContent = blocksCount ? (blocksCount + " blk") : "no node";
    }
    $("woNoNodeNote").textContent = "No Scruple node connected — showing minimal info only (zero third-party explorer APIs). Connect a local node in Settings for on-chain UTXOs.";
    $("woNoNodeNote").classList.remove("hidden");
  }

  const matEl = $("matList");
  clearEl(matEl);
  const imBlocks = wo.immature_blocks || [];
  imBlocks.slice(0, 4).forEach(b => {
    const item = document.createElement("div");
    item.className = "matitem";
    const row = document.createElement("div");
    row.className = "matrow";
    const left = document.createElement("span");
    left.textContent = "Block #" + b.height + " (" + fmtXs(b.amount_xsl) + ")";
    const right = document.createElement("span");
    right.textContent = b.blocks_remaining !== null && b.blocks_remaining !== undefined ? (b.blocks_remaining + " blocks left") : "immature";
    row.appendChild(left); row.appendChild(right);
    const bar = document.createElement("div");
    bar.className = "bar ok";
    const fill = document.createElement("i");
    const confs = Number(b.confirmations || 0);
    const mat = Number(node.coinbase_maturity || 24);
    fill.style.width = Math.max(4, Math.min(100, (confs / mat) * 100)) + "%";
    bar.appendChild(fill);
    item.appendChild(row); item.appendChild(bar);
    matEl.appendChild(item);
  });

  // Chain, Node & Epoch
  const hasNode = Boolean(node && node.ok);
  ["lblChEndpoint", "chEndpoint", "lblChMempool", "chMempool"].forEach(id => {
    $(id).classList.toggle("hidden", !hasNode);
  });
  const epParts = [s.lan_ip, s.node_rpc_endpoint].filter(Boolean);
  $("chEndpoint").textContent = epParts.length ? epParts.join(" · ") : (s.host || "—");
  const height = node.height ?? solo.height ?? pool.height;
  const lbTs = node.last_block_timestamp ?? pool.last_block_timestamp;
  const lbAge = lbTs ? fmtAge(Date.now() / 1000 - Number(lbTs)) + " ago" : "—";
  $("chHeight").textContent = (height ?? "—") + " · " + lbAge;
  const netHps = node.network_hashrate_hps || pool.network_hashrate_hps;
  $("chNet").textContent = (netHps ? (netHps / 1e6).toFixed(2) + " MH/s" : "—") + " / " + (der.net_share_pct !== undefined && der.net_share_pct !== null ? der.net_share_pct.toFixed(3) + "%" : "—");
  const fmtSecsMin = sec => {
    const s = Math.max(0, Math.round(Number(sec)));
    if (s < 60) return s + "s";
    const m = Math.floor(s / 60), rem = s % 60;
    return (rem ? (m + "m " + rem + "s") : (m + "m")) + " (" + s + "s)";
  };
  const avgBt = node.avg_block_time_secs ?? pool.avg_block_time_secs;
  const tgtBt = Number(pool.target_block_time_secs || 300);
  $("chBlockTime").textContent = avgBt
    ? (fmtSecsMin(avgBt) + " · target " + fmtSecsMin(tgtBt))
    : ("target " + fmtSecsMin(tgtBt));
  $("chMempool").textContent = (node.mempool ?? "—") + " tx · " + (node.peer_count ?? "—") + " peers";

  if (!hasNode) {
    $("posturePill").textContent = pool.ok ? "pool stats only" : "no node";
    $("posturePill").className = "pill";
  } else if (posture.outbound_only === true) {
    $("posturePill").textContent = "outbound-only";
    $("posturePill").className = "pill ok";
  } else if (posture.outbound_only === false) {
    $("posturePill").textContent = "listening";
    $("posturePill").className = "pill warn";
  } else {
    $("posturePill").textContent = "unknown";
    $("posturePill").className = "pill";
  }

  const epNum = node.randomx_epoch ?? pool.randomx_epoch;
  const epPct = node.randomx_epoch_progress_pct ?? pool.randomx_epoch_progress_pct;
  const epRem = node.randomx_blocks_until_rotation ?? pool.randomx_blocks_until_rotation;
  $("epLabel").textContent = "RandomX epoch " + (epNum ?? "—") + (epPct !== null && epPct !== undefined ? " (" + epPct + "%)" : "");
  $("epRem").textContent = epRem !== null && epRem !== undefined ? (epRem + " blocks to rotation") : "—";
  $("epBar").firstChild.style.width = epPct ? Math.max(0, Math.min(100, epPct)) + "%" : "0%";

  // Host health & hardware / selected worker inspector
  const fmtDiff = v => {
    if (v === null || v === undefined) return "—";
    const n = Number(v);
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return fmt(n, 0);
  };
  const targetOpts = [];
  const seenTargets = new Set();
  if (fleet && Array.isArray(fleet.rigs) && fleet.rigs.length) {
    fleet.rigs.forEach(r => {
      if (!r || !r.rig_id) return;
      const val = "rig:" + r.rig_id;
      if (!seenTargets.has(val)) {
        seenTargets.add(val);
        targetOpts.push({val, label: r.rig_id + " (host)"});
      }
    });
  } else if (s.collector_transport !== "pool-only" && s.rig_id) {
    const val = "rig:" + s.rig_id;
    seenTargets.add(val);
    targetOpts.push({val, label: s.rig_id + " (host)"});
  }
  const allPoolWorkers = (pm.active_workers || []).concat(pm.offline_workers || []);
  workerRows.forEach(w => {
    if (!w || w.source !== "pool_api" || !w.worker_id) return;
    const val = "pool:" + w.worker_id;
    if (!seenTargets.has(val)) {
      seenTargets.add(val);
      targetOpts.push({
        val,
        label: w.worker_id + (w.status === "offline" ? " (offline)" : " (pool)"),
      });
    }
  });
  if (!healthTarget || !seenTargets.has(healthTarget)) {
    const preferred = s.collector_transport !== "pool-only" && s.rig_id ? ("rig:" + s.rig_id) : "";
    healthTarget = seenTargets.has(preferred) ? preferred : (targetOpts.length ? targetOpts[0].val : "");
  }
  const tSel = $("healthTargetSel");
  clearEl(tSel);
  targetOpts.forEach(opt => {
    const o = document.createElement("option");
    o.value = opt.val;
    o.textContent = opt.label;
    tSel.appendChild(o);
  });
  if (healthTarget) tSel.value = healthTarget;
  tSel.classList.toggle("hidden", targetOpts.length <= 1);
  $("panelHealth").classList.toggle("hidden", targetOpts.length === 0);

  const regr = !!hh.config_regression;
  if (healthTarget.startsWith("pool:")) {
    const wId = healthTarget.slice(5);
    const w = workerRows.find(row => row && row.source === "pool_api" && row.worker_id === wId) || {worker_id: wId};
    const meta = allPoolWorkers.find(pw => pw && pw.worker_name === wId) || {};
    const stName = w.status || (w.active ? "active" : "offline");
    $("healthTitle").textContent = "worker stats · " + (w.worker_id || wId);
    $("healthHostView").classList.add("hidden");
    $("healthWorkerView").classList.remove("hidden");
    $("tuningPill").textContent = stName === "active" ? "Pool API · active" : ("Pool API · " + stName);
    $("tuningPill").className = "pill " + (stName === "active" ? "ok" : (stName === "api-stale" ? "warn" : "bad"));
    $("wkName").textContent = w.worker_id || wId;
    $("wkPool").textContent = (w.rig_id || "pool") + " · " + (w.transport || "pool-api");
    $("wkAgent").textContent = w.agent || meta.agent || "—";
    $("wkHps").textContent = w.hashrate_hps !== null && w.hashrate_hps !== undefined ? fmt(w.hashrate_hps, 0) + " H/s" : "0 H/s";
    $("wkShares").textContent = (w.accepted ?? 0) + " / " + (w.rejected ?? 0) + " rej";
    $("wkUptime").textContent = w.active
      ? (w.uptime_secs !== null && w.uptime_secs !== undefined ? ("up " + fmtAge(w.uptime_secs)) : "active")
      : (w.last_seen_secs !== null && w.last_seen_secs !== undefined ? ("seen " + fmtAge(w.last_seen_secs) + " ago") : "offline");
    $("wkHours").textContent = w.hours_today !== null && w.hours_today !== undefined ? fmt(w.hours_today, 2) + "h today" : "—";
    const sDiff = w.share_difficulty ?? meta.share_difficulty;
    const bDiff = w.best_difficulty ?? meta.best_difficulty;
    $("wkDiff").textContent = (sDiff !== null && sDiff !== undefined || bDiff !== null && bDiff !== undefined)
      ? (fmtDiff(sDiff) + " / " + fmtDiff(bDiff)) : "—";
    $("wkNoSensorNote").textContent = "Pool-API worker only — CPU model, temps & power require running scruple-os collect on this machine.";
  } else {
    const hostOs = (hh.host_os || "").toLowerCase();
    $("healthTitle").textContent = "host health · " + (s.rig_id || s.host || "host");
    $("healthWorkerView").classList.add("hidden");
    $("healthHostView").classList.remove("hidden");
    if (hostOs === "windows" || hostOs === "macos") {
      $("tuningPill").textContent = hostOs === "windows" ? "Windows host" : "macOS host";
      $("tuningPill").className = "pill " + (regr ? "bad" : "ok");
      $("tuningSummary").textContent = "Host Details (mem · freq · expected · pool)";
    } else {
      $("tuningPill").textContent = regr ? "Host Tuning: REGRESSION" : "Host Tuning: OK";
      $("tuningPill").className = "pill " + (regr ? "bad" : "ok");
      $("tuningSummary").textContent = "Host Tuning Details (hugepages · governor · freq · mem · fan · warnings)";
    }
    $("cpuModel").textContent = hh.cpu_model || "—";
    $("rigUptime").textContent = s.uptime_secs !== null && s.uptime_secs !== undefined ? fmtAge(s.uptime_secs) : "—";
    $("hoursToday").textContent = hrsToday;
    $("kwhToday").textContent = kwhText || "—";

    $("sensorPill").textContent = hh.temp_sensor || "hwmon";
    $("lblTemp1").textContent = hh.temp_sensor === "coretemp" ? "Package" : "Tctl / Temp";
    meter($("barTctl"), $("vTctl"), hh.temp_c ?? hh.tctl_c, 90, 75);
    meter($("barTccd"), $("vTccd"), hh.tccd_c, 90, 75);
    $("hp").textContent = hh.hugepages_total !== undefined && hh.hugepages_total !== null ? hh.hugepages_free + "/" + hh.hugepages_total : "—";
    $("gov").textContent = hh.governor || "—";
    $("gov").classList.toggle("text-bad", regr);
    $("loadmhz").textContent = (hh.loadavg_1m !== undefined && hh.cpu_mhz_avg !== undefined && hh.cpu_mhz_avg !== null)
      ? hh.loadavg_1m.toFixed(1) + " / " + Math.round(hh.cpu_mhz_avg).toLocaleString() + " MHz" : "—";
    $("memUsed").textContent = (hh.mem_used_mib && hh.mem_total_mib) ? ((hh.mem_used_mib / 1024).toFixed(1) + " / " + (hh.mem_total_mib / 1024).toFixed(1) + " GiB") : "—";
    $("fanRpm").textContent = hh.fan_rpm !== null && hh.fan_rpm !== undefined ? hh.fan_rpm + " RPM" : "—";
    $("xslDay24").textContent = der.expected_xsl_day_24h !== null && der.expected_xsl_day_24h !== undefined ? fmtXs(der.expected_xsl_day_24h) : "—";
    $("poolPanel").classList.toggle("hidden", !hasPool);
    if (hasPool) {
      $("poolInfo").textContent = ((pm.ok && pm.pool_name) || pool.pool_name || "pool") + (pool.current_effort_pct !== undefined && pool.current_effort_pct !== null ? (" · " + Math.round(pool.current_effort_pct) + "%") : "");
      const pplnsSuffix = (pm.ok && pm.estimated_pplns_share_pct !== null && pm.estimated_pplns_share_pct !== undefined) ? (" · PPLNS " + fmt(pm.estimated_pplns_share_pct, 2) + "%") : "";
      $("poolPend").textContent = poolPendingXsl !== null && poolPendingXsl !== undefined ? (fmtXs(poolPendingXsl) + pplnsSuffix) : "—";
    }
    $("totHashes").textContent = solo.total_hashes !== null && solo.total_hashes !== undefined ? solo.total_hashes.toLocaleString() : "—";
    const warns = (s.parse_warnings || []).length;
    $("warns").textContent = warns ? (warns + ": " + s.parse_warnings.join(", ")) : "none";
    $("warns").classList.toggle("text-warn", warns > 0);
    if (regr && !$("tuningDetails").open) $("tuningDetails").open = true;
  }

  // Banners
  $("bannerStale").classList.toggle("on", stale);
  if (stale) $("staleAge").textContent = fmtAge(fr.age_secs) + " ago";
  $("bannerRegr").classList.toggle("on", regr);
  if (regr) $("regrReasons").textContent = (hh.config_regression_reasons || []).join("; ") || "?";
  const secList = fleet && !selectedRig ? (fleet.security_warnings || []) : (s.security_warnings || []);
  $("bannerSec").classList.toggle("on", secList.length > 0);
  if (secList.length) $("secReasons").textContent = secList.join(", ");

  $("fresh").textContent = "fresh " + fmtAge(fr.age_secs) + " ago · schema v" + (s.schema_version || 1);

  // Workers table
  const wb = $("workersBody");
  clearEl(wb);
  if (!workerRows.length) {
    const tr = document.createElement("tr");
    const td = makeCell("No active workers reported");
    td.colSpan = 11;
    tr.appendChild(td);
    wb.appendChild(tr);
  } else {
    workerRows.forEach(w => {
      const wTarget = w.source === "pool_api" ? ("pool:" + w.worker_id) : ("rig:" + (w.rig_id || s.rig_id));
      const tr = document.createElement("tr");
      tr.className = "wk-row" + (wTarget === healthTarget ? " sel" : "");
      tr.title = "Inspect in Hardware / Worker panel";
      tr.addEventListener("click", () => {
        healthTarget = wTarget;
        if (wTarget.startsWith("rig:")) {
          const nextRig = w.rig_id || s.rig_id;
          if (fleet && Array.isArray(fleet.rigs) && fleet.rigs.length > 1 && selectedRig !== nextRig) {
            selectedRig = nextRig;
            refreshAll();
            fetchHist(hoursSel);
            return;
          }
        }
        render();
      });
      tr.appendChild(makeCell(w.worker_id || "—"));
      tr.appendChild(makeCell(w.rig_id || s.rig_id || "—"));
      tr.appendChild(makeCell(w.mode || "—"));
      tr.appendChild(makeCell(w.template_source || "—", w.template_source === "own-node" ? "pill ok" : "pill"));
      tr.appendChild(makeCell(w.transport || "—", w.transport === "ws" ? "pill bad" : "pill ok"));
      tr.appendChild(makeCell(w.hashrate_hps !== null && w.hashrate_hps !== undefined ? fmt(w.hashrate_hps, 0) + " H/s" : "—"));
      tr.appendChild(makeCell(w.threads !== null && w.threads !== undefined ? String(w.threads) : "—"));
      const shTxt = w.mode === "pool" ? ((w.accepted ?? 0) + " / " + (w.rejected ?? 0) + " rej") : ((w.blocks_found ?? 0) + " blk");
      tr.appendChild(makeCell(shTxt));
      const upTxt = w.active
        ? (w.uptime_secs !== null && w.uptime_secs !== undefined ? ("up " + fmtAge(w.uptime_secs)) : "active")
        : (w.last_seen_secs !== null && w.last_seen_secs !== undefined ? ("seen " + fmtAge(w.last_seen_secs) + " ago") : "—");
      tr.appendChild(makeCell(upTxt));
      const hrsCell = (w.hours_today !== null && w.hours_today !== undefined) ? (fmt(w.hours_today, 1) + "h") : "—";
      const schedCell = (w.schedule && w.schedule !== "24/7") ? (" · " + w.schedule) : "";
      tr.appendChild(makeCell(hrsCell + schedCell));
      const stName = w.status || (w.active ? "active" : "idle");
      const stCls = stName === "active" ? "pill ok" : (stName === "offline" ? "pill bad" : (stName === "api-stale" ? "pill warn" : "pill"));
      tr.appendChild(makeCell(stName, stCls));
      wb.appendChild(tr);
    });
  }

  // Ledger table
  const lb = $("ledgerBody");
  clearEl(lb);
  const events = wo.recent_events || [];
  if (!imBlocks.length && !events.length) {
    const tr = document.createElement("tr");
    const td = makeCell("No watch-only blocks or transactions yet");
    td.colSpan = 6;
    tr.appendChild(td);
    lb.appendChild(tr);
  } else {
    imBlocks.forEach(b => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell("coinbase", "pill warn"));
      tr.appendChild(makeCell(String(b.height)));
      tr.appendChild(makeCell("immature (" + (b.blocks_remaining ?? "?") + " left)", "pill warn"));
      tr.appendChild(makeCell(fmtXs(b.amount_xsl)));
      tr.appendChild(makeCell((b.confirmations ?? 0) + " confs"));
      tr.appendChild(makeCell("maturity @" + (b.maturity_target ?? "—")));
      lb.appendChild(tr);
    });
    events.forEach(e => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(e.coinbase ? "coinbase" : (e.direction || "tx"), "pill"));
      tr.appendChild(makeCell(e.block_height !== null && e.block_height !== undefined ? String(e.block_height) : "mempool"));
      const confs = Number(e.confirmations || 0);
      tr.appendChild(makeCell(confs > 0 ? "confirmed" : "mempool", confs > 0 ? "pill ok" : "pill warn"));
      tr.appendChild(makeCell(fmtXs(e.amount_xsl)));
      tr.appendChild(makeCell(confs + " confs"));
      tr.appendChild(makeCell(e.txid_short || "—"));
      lb.appendChild(tr);
    });
  }

  // Security & Posture table (honest unknown when fields are None/null)
  const sb = $("secBody");
  clearEl(sb);
  const obVal = posture.outbound_only === true ? "ok" : (posture.outbound_only === false ? "warn" : "unknown");
  const obMsg = posture.outbound_only === true ? "inbound disabled" : (posture.outbound_only === false ? "listening on P2P" : "not reported");
  const rpcVal = posture.rpc_loopback === true ? "ok" : (posture.rpc_loopback === false ? "bad" : "unknown");
  const rpcMsg = posture.rpc_loopback === true ? "localhost only" : (posture.rpc_loopback === false ? "non-loopback RPC" : "not reported");
  const secRows = [
    ["node", "P2P outbound-only (--no-listen)", obVal, obMsg],
    ["node", "RPC loopback binding", rpcVal, rpcMsg],
    ["host", "Config regression", hh.config_regression ? "bad" : "ok", hh.config_regression ? (hh.config_regression_reasons || []).join("; ") : "none"],
    ["fleet", "Security warnings", secList.length ? "bad" : "ok", secList.length ? secList.join(", ") : "none"],
  ];
  secRows.forEach(row => {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(row[0]));
    tr.appendChild(makeCell(row[1]));
    const pillCls = row[2] === "ok" ? "pill ok" : (row[2] === "warn" ? "pill warn" : (row[2] === "bad" ? "pill bad" : "pill"));
    tr.appendChild(makeCell(row[2], pillCls));
    tr.appendChild(makeCell(row[3]));
    sb.appendChild(tr);
  });

  drawChart();
}

function fmtAxisVal(v, isTemp) {
  if (isTemp) return fmt(v, 0) + "°C";
  if (v >= 1e6) return fmt(v / 1e6, 2) + "M";
  if (v >= 1e3) return fmt(v / 1e3, 1) + "k";
  return fmt(v, 0);
}

function fmtShortTs(unixSec) {
  if (!unixSec) return "—";
  const d = new Date(unixSec * 1000);
  const pad = n => String(n).padStart(2, "0");
  return pad(d.getHours()) + ":" + pad(d.getMinutes());
}

function tempStrokeHex(tVal) {
  if (tVal >= 82) return "#e74c3c";
  if (tVal >= 74) return "#f39c12";
  if (tVal >= 65) return "#a855f7";
  return "#2ecc71";
}

function drawChart() {
  const canvas = $("chartCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const dpr = Math.max(1, Math.min(3, window.devicePixelRatio || 1));
  const rect = canvas.getBoundingClientRect();
  const W = Math.max(300, Math.round(rect.width || 760));
  const H = Math.max(150, Math.round(rect.height || 176));
  if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) {
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
  }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);

  const isTemp = metricSel === "tctl";
  const rangeLbl = hoursSel >= 24 ? (hoursSel / 24) + "D" : hoursSel + "H";
  const modeLbl = chartStyle === "bars" ? "SPECTRUM BARS" : (chartStyle === "step" ? "PULSE STEP" : "OSCILLOSCOPE");
  $("chartTitle").textContent = (isTemp ? "TEMP " : "HASHRATE ") + modeLbl + " · " + rangeLbl;

  const valKey = isTemp ? "tctl" : "hps";
  const valid = (hist || []).filter(p => p && p[valKey] !== null && p[valKey] !== undefined);
  if (valid.length < 2) {
    ctx.fillStyle = "#6d658a";
    ctx.font = "11px monospace";
    ctx.fillText("collecting telemetry…", 16, Math.round(H / 2));
    $("axisStart").textContent = "—";
    $("axisMid").textContent = "—";
    $("axisEnd").textContent = "—";
    $("chartHover").textContent = "waiting for >= 2 samples";
    return;
  }

  const PAD_L = 48;
  const PAD_R = 10;
  const plotW = Math.max(80, W - PAD_L - PAD_R);
  const t0 = Number(valid[0].t);
  const t1 = Number(valid[valid.length - 1].t);
  const tSpan = Math.max(t1 - t0, 1);
  $("axisStart").textContent = fmtShortTs(t0);
  $("axisMid").textContent = fmtShortTs((t0 + t1) / 2);
  $("axisEnd").textContent = fmtShortTs(t1);

  const vals = valid.map(p => Number(p[valKey]));
  const rawMin = Math.min(...vals);
  const rawMax = Math.max(...vals);
  const avgV = vals.reduce((a, b) => a + b, 0) / vals.length;
  const vSpan = rawMax - rawMin;
  const padLo = isTemp ? Math.max(2, vSpan * 0.22) : Math.max(60, vSpan * 0.22);
  const padHi = isTemp ? Math.max(2, vSpan * 0.16) : Math.max(60, vSpan * 0.16);
  const yMin = Math.max(0, rawMin - padLo);
  const yMax = Math.max(yMin + 1, rawMax + padHi);

  const topY = 8;
  const topH = H - 16;
  const xForT = t => PAD_L + ((Number(t) - t0) / tSpan) * plotW;
  const yForV = v => topY + topH - Math.max(0, Math.min(1, (v - yMin) / (yMax - yMin))) * topH;

  // Graticule + Y-axis labels
  ctx.save();
  ctx.font = "10px monospace";
  ctx.textBaseline = "middle";
  ctx.textAlign = "right";
  const ticks = [1, 0.66, 0.33, 0];
  ticks.forEach(frac => {
    const yy = Math.round(topY + (1 - frac) * topH) + 0.5;
    ctx.strokeStyle = "rgba(42, 34, 64, 0.72)";
    ctx.lineWidth = 1;
    ctx.setLineDash([2, 4]);
    ctx.beginPath();
    ctx.moveTo(PAD_L, yy);
    ctx.lineTo(W - PAD_R, yy);
    ctx.stroke();
    ctx.fillStyle = "#6d658a";
    ctx.fillText(fmtAxisVal(yMin + frac * (yMax - yMin), isTemp), PAD_L - 6, yy);
  });
  ctx.setLineDash([]);
  ctx.restore();

  // Dashed AVG guide
  const avgY = Math.round(yForV(avgV)) + 0.5;
  ctx.save();
  ctx.strokeStyle = "rgba(192, 132, 252, 0.38)";
  ctx.lineWidth = 1;
  ctx.setLineDash([4, 4]);
  ctx.beginPath();
  ctx.moveTo(PAD_L, avgY);
  ctx.lineTo(W - PAD_R, avgY);
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.font = "9px monospace";
  ctx.fillStyle = "rgba(192, 132, 252, 0.78)";
  ctx.textAlign = "right";
  ctx.fillText("AVG " + fmtAxisVal(avgV, isTemp), W - PAD_R - 2, Math.max(topY + 9, avgY - 4));
  ctx.restore();

  const interpAt = targetT => {
    let lo = 0, hi = valid.length - 1;
    while (lo + 1 < hi) {
      const mid = (lo + hi) >> 1;
      if (Number(valid[mid].t) <= targetT) lo = mid; else hi = mid;
    }
    const pA = valid[lo], pB = valid[hi];
    const tA = Number(pA.t), tB = Number(pB.t);
    const ratio = tB > tA ? Math.max(0, Math.min(1, (targetT - tA) / (tB - tA))) : 0;
    const v = Number(pA[valKey]) * (1 - ratio) + Number(pB[valKey]) * ratio;
    const nearest = ratio >= 0.5 ? pB : pA;
    return {v, nearest};
  };

  if (chartStyle === "bars") {
    const N = Math.max(28, Math.min(64, Math.floor(plotW / 10)));
    const slotW = plotW / N;
    const barW = Math.max(3, Math.floor(slotW) - 2);
    const segH = 3, segGap = 1;
    let hoverIdx = -1;
    if (chartHoverX !== null && chartHoverX >= PAD_L && chartHoverX <= W - PAD_R) {
      hoverIdx = Math.max(0, Math.min(N - 1, Math.floor((chartHoverX - PAD_L) / slotW)));
    }
    const buckets = [];
    for (let i = 0; i < N; i++) {
      const b0 = t0 + (i / N) * tSpan;
      const b1 = t0 + ((i + 1) / N) * tSpan;
      const inBucket = valid.filter(p => Number(p.t) >= b0 && Number(p.t) <= b1);
      let bVal, refPt;
      if (inBucket.length) {
        bVal = inBucket.reduce((s, p) => s + Number(p[valKey]), 0) / inBucket.length;
        refPt = inBucket[inBucket.length - 1];
      } else {
        const res = interpAt((b0 + b1) * 0.5);
        bVal = res.v;
        refPt = res.nearest;
      }
      buckets.push({bVal, refPt, bx: PAD_L + i * slotW + (slotW - barW) * 0.5});
    }
    buckets.forEach((bk, i) => {
      const topBarY = yForV(bk.bVal);
      const botBarY = topY + topH;
      const barH = Math.max(2, botBarY - topBarY);
      const isHov = i === hoverIdx;
      if (isHov) {
        ctx.fillStyle = "rgba(168, 85, 247, 0.12)";
        ctx.fillRect(PAD_L + i * slotW, topY, slotW, topH);
      }
      for (let yy = botBarY - segH; yy >= topBarY; yy -= (segH + segGap)) {
        const heightRatio = Math.max(0, Math.min(1, (botBarY - yy) / topH));
        if (isTemp) {
          ctx.fillStyle = tempStrokeHex(bk.bVal);
        } else {
          ctx.fillStyle = heightRatio > 0.66 ? "#c084fc" : (heightRatio > 0.33 ? "#8b5cf6" : "#4c397a");
        }
        ctx.globalAlpha = isHov ? 1 : 0.88;
        ctx.fillRect(Math.round(bk.bx), Math.round(yy), barW, segH);
      }
      ctx.globalAlpha = 1;
      ctx.fillStyle = isTemp ? "#ffffff" : "#e9d5ff";
      ctx.fillRect(Math.round(bk.bx), Math.round(topBarY), barW, 2);
    });
    if (hoverIdx >= 0) {
      const bk = buckets[hoverIdx];
      const delta = bk.bVal - avgV;
      const dStr = (delta >= 0 ? "+" : "") + fmt(delta, isTemp ? 1 : 0);
      const unit = isTemp ? " °C" : " H/s";
      $("chartHover").textContent = fmtShortTs(Number(bk.refPt.t)) + " · " + fmt(bk.bVal, isTemp ? 1 : 0) + unit + " (" + dStr + " vs avg)";
    } else {
      $("chartHover").textContent = valid.length + " pts · " + N + " bars · hover for sample";
    }
    return;
  }

  // Oscilloscope / Pulse Step trace
  const isStep = chartStyle === "step";
  const tracePath = pts => {
    let prevY = null;
    pts.forEach((pt, idx) => {
      const x = pt[0], y = pt[1];
      if (idx === 0) {
        ctx.moveTo(x, y);
      } else {
        if (isStep && prevY !== null) ctx.lineTo(x, prevY);
        ctx.lineTo(x, y);
      }
      prevY = y;
    });
  };

  const hasPoolSplit = !isTemp && valid.some(p => p.pool_hps !== null && p.pool_hps !== undefined && Number(p.pool_hps) > 0 && p.base_hps !== null && p.base_hps !== undefined);
  if (hasPoolSplit) {
    const basePts = valid.map(p => [xForT(p.t), yForV(Number(p.base_hps ?? p.hps))]);
    ctx.save();
    ctx.beginPath();
    tracePath(basePts);
    ctx.strokeStyle = "rgba(99, 102, 241, 0.72)";
    ctx.lineWidth = 1.25;
    ctx.stroke();
    ctx.lineTo(basePts[basePts.length - 1][0], topY + topH);
    ctx.lineTo(basePts[0][0], topY + topH);
    ctx.closePath();
    ctx.fillStyle = "rgba(99, 102, 241, 0.14)";
    ctx.fill();
    ctx.restore();
  }

  const mainStroke = isTemp ? tempStrokeHex(rawMax) : "#c084fc";
  const grad = ctx.createLinearGradient(0, topY, 0, topY + topH);
  if (isTemp) {
    grad.addColorStop(0, "rgba(243, 156, 18, 0.28)");
    grad.addColorStop(1, "rgba(46, 204, 113, 0.03)");
  } else {
    grad.addColorStop(0, "rgba(168, 85, 247, 0.34)");
    grad.addColorStop(1, "rgba(139, 92, 246, 0.02)");
  }

  const mainPts = valid.map(p => [xForT(p.t), yForV(Number(p[valKey]))]);
  ctx.save();
  ctx.beginPath();
  tracePath(mainPts);
  ctx.shadowColor = isTemp ? mainStroke : "#a855f7";
  ctx.shadowBlur = 8;
  ctx.strokeStyle = mainStroke;
  ctx.lineWidth = 2;
  ctx.stroke();
  ctx.shadowBlur = 0;
  ctx.lineTo(mainPts[mainPts.length - 1][0], topY + topH);
  ctx.lineTo(mainPts[0][0], topY + topH);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();
  if (isStep) {
    const stride = Math.max(1, Math.ceil(mainPts.length / 48));
    ctx.fillStyle = "#e9d5ff";
    for (let i = 0; i < mainPts.length; i += stride) {
      ctx.beginPath();
      ctx.arc(mainPts[i][0], mainPts[i][1], 2, 0, Math.PI * 2);
      ctx.fill();
    }
  }
  ctx.restore();

  // Magnetic hover crosshair
  if (chartHoverX !== null && chartHoverX >= PAD_L && chartHoverX <= W - PAD_R) {
    let bestPt = valid[0], bestDist = Infinity;
    valid.forEach(p => {
      const dist = Math.abs(xForT(p.t) - chartHoverX);
      if (dist < bestDist) { bestDist = dist; bestPt = p; }
    });
    const hx = xForT(bestPt.t);
    const hv = Number(bestPt[valKey]);
    const hy = yForV(hv);
    ctx.save();
    ctx.strokeStyle = "rgba(192, 132, 252, 0.55)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(hx, topY);
    ctx.lineTo(hx, topY + topH);
    ctx.stroke();
    ctx.fillStyle = "#07060c";
    ctx.strokeStyle = "#e9d5ff";
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(hx, hy, 4, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    ctx.restore();

    const delta = hv - avgV;
    const dStr = (delta >= 0 ? "+" : "") + fmt(delta, isTemp ? 1 : 0);
    let info = fmtShortTs(Number(bestPt.t)) + " · " + fmt(hv, isTemp ? 1 : 0) + (isTemp ? " °C" : " H/s");
    if (!isTemp && bestPt.pool_hps > 0 && bestPt.base_hps !== null && bestPt.base_hps !== undefined) {
      info += " (" + fmt(bestPt.base_hps, 0) + " solo + " + fmt(bestPt.pool_hps, 0) + " pool)";
    }
    info += " [" + dStr + " vs avg]";
    $("chartHover").textContent = info;
  } else {
    const suffix = hasPoolSplit ? " · solo+pool stacked · hover for sample" : " · hover for sample";
    $("chartHover").textContent = valid.length + " pts" + suffix;
  }
}

$("chartCanvas").addEventListener("mousemove", e => {
  const rect = e.currentTarget.getBoundingClientRect();
  chartHoverX = e.clientX - rect.left;
  drawChart();
});
$("chartCanvas").addEventListener("mouseleave", () => {
  chartHoverX = null;
  drawChart();
});
window.addEventListener("resize", () => drawChart());

$("rawlink").addEventListener("click", async () => {
  const endpoint = selectedRig ? ("api/v1/rig/" + encodeURIComponent(selectedRig)) : "api/v1/fleet";
  const r = await fetch(endpoint, {credentials: "same-origin"});
  const j = await r.json().catch(() => ({error: "unavailable"}));
  $("rawPre").textContent = JSON.stringify(j, null, 2);
  $("rawModal").classList.remove("hidden");
});
$("rawClose").addEventListener("click", () => $("rawModal").classList.add("hidden"));
$("rawModal").addEventListener("click", e => { if (e.target === $("rawModal")) $("rawModal").classList.add("hidden"); });

let settingsAddrs = [];
let settingsWritable = true;
const DEFAULT_LOOPBACK_RPC = "http:" + "//127.0.0.1:18332";

function renderAddrList() {
  const listEl = $("setAddrList");
  clearEl(listEl);
  if (!settingsAddrs.length) {
    const empty = document.createElement("div");
    empty.className = "dimtxt";
    empty.textContent = "No watch-only wallet addresses configured.";
    listEl.appendChild(empty);
    return;
  }
  settingsAddrs.forEach((addr, idx) => {
    const item = document.createElement("div");
    item.className = "addr-item";
    const span = document.createElement("span");
    span.textContent = addr;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn";
    btn.textContent = "Remove";
    btn.addEventListener("click", () => {
      settingsAddrs.splice(idx, 1);
      renderAddrList();
    });
    item.appendChild(span);
    item.appendChild(btn);
    listEl.appendChild(item);
  });
}

async function openSettingsModal() {
  $("setMsg").textContent = "Loading…";
  $("cfgModal").classList.remove("hidden");
  const r = await fetch("api/v1/config", {credentials: "same-origin"});
  const j = await r.json().catch(() => ({error: "unavailable"}));
  $("cfgPre").textContent = JSON.stringify(j, null, 2);
  if (!r.ok || !j.ok) {
    $("setMsg").textContent = "Failed to load configuration.";
    return;
  }
  const wo = j.watch_only || {};
  const col = j.collector || {};
  settingsAddrs = Array.isArray(wo.addresses) ? wo.addresses.slice() : [];
  renderAddrList();
  $("setPoolMiner").checked = Boolean(col.pool_miner_api_enabled);
  $("setMaskAddr").checked = Boolean(wo.mask_addresses);
  const isVps = Boolean(authStatus && authStatus.deploy_target === "vps");
  $("cfgNodeSec").classList.toggle("hidden", isVps);
  $("cfgLogsDetails").classList.toggle("hidden", isVps);
  if (!isVps && $("cfgLogsDetails").open) fetchLogs();
  if (!isVps) {
    const hasRpc = Boolean(col.rpc_url);
    $("setLocalNode").checked = hasRpc;
    $("setRpcUrl").value = col.rpc_url || DEFAULT_LOOPBACK_RPC;
    $("setNodeDir").value = col.node_data_dir || "";
    $("setNodeFields").classList.toggle("hidden", !hasRpc);
  }
  $("setWinStart").value = col.window_start_hour !== undefined ? String(col.window_start_hour) : "0";
  $("setWinEnd").value = col.window_end_hour !== undefined ? String(col.window_end_hour) : "24";
  $("setWatts").value = (col.rated_tdp_watts !== null && col.rated_tdp_watts !== undefined) ? String(col.rated_tdp_watts) : "";
  settingsWritable = Boolean(j.settings_writable);
  $("setSave").disabled = !settingsWritable;
  $("setMsg").textContent = settingsWritable ? "" : "Read-only config mode.";
}

$("setLocalNode").addEventListener("change", () => {
  $("setNodeFields").classList.toggle("hidden", !$("setLocalNode").checked);
});

$("setAddrAdd").addEventListener("click", () => {
  const raw = ($("setAddrInput").value || "").trim();
  if (!raw) return;
  if (raw.toLowerCase().startsWith("nsec1")) {
    $("setMsg").textContent = "Refused: private keys (nsec) are never allowed.";
    return;
  }
  if (!settingsAddrs.includes(raw)) settingsAddrs.push(raw);
  $("setAddrInput").value = "";
  $("setMsg").textContent = "";
  renderAddrList();
});

$("setSave").addEventListener("click", async () => {
  $("setMsg").textContent = "Saving…";
  $("setSave").disabled = true;
  try {
    const rawWatts = ($("setWatts").value || "").trim();
    const body = {
      watch_only_addresses: settingsAddrs,
      watch_only_mask_addresses: $("setMaskAddr").checked,
      pool_miner_api_enabled: $("setPoolMiner").checked,
      window_start_hour: Number($("setWinStart").value || 0),
      window_end_hour: Number($("setWinEnd").value || 24),
      rated_tdp_watts: rawWatts === "" ? null : Number(rawWatts),
    };
    const isVps = Boolean(authStatus && authStatus.deploy_target === "vps");
    if (!isVps) {
      if ($("setLocalNode").checked) {
        body.rpc_url = ($("setRpcUrl").value || DEFAULT_LOOPBACK_RPC).trim();
        body.node_data_dir = ($("setNodeDir").value || "").trim();
      } else {
        body.rpc_url = "";
        body.node_data_dir = "";
      }
    }
    const res = await fetch("api/v1/settings", {
      method: "POST",
      credentials: "same-origin",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
    const j = await res.json().catch(() => ({}));
    if (!res.ok || !j.ok) {
      $("setMsg").textContent = j.error || "Save failed.";
      return;
    }
    $("setMsg").textContent = "Saved. Collecting fresh telemetry…";
    await fetch("api/v1/refresh", {method: "POST", credentials: "same-origin"}).catch(() => {});
    await refreshAll();
    await fetchHist(hoursSel);
    $("setMsg").textContent = j.persisted ? "Saved to config and refreshed." : "Updated in memory and refreshed.";
  } catch (e) {
    $("setMsg").textContent = "Request failed.";
  } finally {
    $("setSave").disabled = !settingsWritable;
  }
});

$("refreshBtn").addEventListener("click", async () => {
  const btn = $("refreshBtn");
  btn.disabled = true;
  btn.textContent = "Refreshing…";
  try {
    await fetch("api/v1/refresh", {method: "POST", credentials: "same-origin"});
    await refreshAll();
    await fetchHist(hoursSel);
  } catch (e) {
    $("fresh").textContent = "refresh failed";
  } finally {
    btn.disabled = false;
    btn.textContent = "Refresh";
  }
});

$("healthTargetSel").addEventListener("change", () => {
  healthTarget = $("healthTargetSel").value || "";
  if (healthTarget.startsWith("rig:")) {
    const nextRig = healthTarget.slice(4);
    if (fleet && Array.isArray(fleet.rigs) && fleet.rigs.length > 1 && selectedRig !== nextRig) {
      selectedRig = nextRig;
      refreshAll();
      fetchHist(hoursSel);
      return;
    }
  }
  render();
});

$("configBtn").addEventListener("click", openSettingsModal);
$("cfgClose").addEventListener("click", () => $("cfgModal").classList.add("hidden"));
$("cfgModal").addEventListener("click", e => { if (e.target === $("cfgModal")) $("cfgModal").classList.add("hidden"); });
$("cfgLogsDetails").addEventListener("toggle", () => { if ($("cfgLogsDetails").open) fetchLogs(); });
$("logsRefreshBtn").addEventListener("click", fetchLogs);
$("logsExportBtn").addEventListener("click", async () => {
  if (!lastLogLines.length) await fetchLogs();
  const text = lastLogLines.length ? lastLogLines.join("\n") + "\n" : ($("logsPre").textContent + "\n");
  const blob = new Blob([text], {type: "text/plain;charset=utf-8"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const stamp = new Date().toISOString().replace(/[:T]/g, "-").slice(0, 19);
  a.href = url;
  a.download = "scruple-os-logs-" + stamp + ".log";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

async function boot() {
  try {
    const res = await fetch("api/v1/auth/status", {credentials: "same-origin"});
    authStatus = await res.json();
    const tgt = authStatus.deploy_target || "local";
    $("footInfo").textContent = authStatus.auth_required
      ? ("Nostr auth · " + tgt + " · watch-only")
      : "Local · watch-only";
    $("loginTabs").classList.toggle("hidden", !authStatus.nip46_enabled);
    if (!authStatus.auth_required || authStatus.authenticated) {
      $("gate").classList.add("hidden");
      $("logoutBtn").classList.toggle("hidden", !authStatus.auth_required);
      startPolling();
    } else {
      $("gate").classList.remove("hidden");
      if (!window.nostr && !authStatus.nip46_enabled) {
        $("gateerr").textContent = "No NIP-07 extension detected on this origin yet.";
      }
    }
  } catch (e) {
    $("fresh").textContent = "connection failed";
  }
}
boot();
