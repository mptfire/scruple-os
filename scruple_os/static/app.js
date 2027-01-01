"use strict";

const $ = id => document.getElementById(id);
const fmt = (n, d = 1) => (n === null || n === undefined) ? "—" : Number(n).toLocaleString(undefined, {maximumFractionDigits: d});
const fmtXs = x => (x === null || x === undefined) ? "—" : (x < 0.01 ? Number(x).toFixed(6) : Number(x).toFixed(4)) + " XSL";

let fleet = null, rigState = null, wallet = null, hist = [], histSummary = {};
let selectedRig = null, hoursSel = 24, metricSel = "hps", healthTarget = "";
let chartHoverT = null, histLoadedKey = "", histReqSeq = 0, histAbort = null, chartDispCache = [];
let chainLive = {height: null, lastBlockTs: null, targetSecs: 300, etaBase: null, etaAt: 0};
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
  pollTimer = setInterval(refreshAll, 30000);
  histTimer = setInterval(() => { if (!$("pageMining").classList.contains("hidden")) fetchHist(hoursSel); }, 120000);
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
  initVersusPanel();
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

function updateKeyChip(st) {
  const el = $("chipKey");
  if (!el) return;
  // the log-key chip is only meaningful where log-at-rest encryption is used (vps)
  if (st && st.deploy_target && st.deploy_target !== "vps") {
    el.classList.add("hidden");
    return;
  }
  el.classList.remove("hidden");
  const lk = (st && st.log_key) || {};
  if (lk.present) {
    el.textContent = "log key ✓";
    el.className = "chip ok";
    el.title = lk.delivered_at ? ("delivered " + lk.delivered_at + " (memory only)") : "in memory";
  } else {
    el.textContent = "log key ✗";
    el.className = "chip warn";
    el.title = "waiting for collector push (≤60s after restart)";
  }
}

async function refreshAll() {
  try {
    const rigUrl = selectedRig ? ("api/v1/rig/" + encodeURIComponent(selectedRig)) : "api/v1/state";
    const [fRes, rRes, wRes, kRes] = await Promise.all([
      fetch("api/v1/fleet", {credentials: "same-origin"}),
      fetch(rigUrl, {credentials: "same-origin"}),
      fetch("api/v1/wallet", {credentials: "same-origin"}),
      fetch("api/v1/auth/status", {credentials: "same-origin"}),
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
    if (kRes.ok) updateKeyChip(await kRes.json());
    render();
  } catch (e) {
    $("fresh").textContent = "reconnecting…";
  }
}

const currentHistKey = () => hoursSel + "|" + (selectedRig || "");

async function fetchHist(h) {
  const seq = ++histReqSeq;
  if (histAbort) histAbort.abort();
  const ctrl = new AbortController();
  histAbort = ctrl;
  const q = "api/v1/history?hours=" + encodeURIComponent(h) + (selectedRig ? "&rig=" + encodeURIComponent(selectedRig) : "");
  $("chartBox").classList.add("busy");
  try {
    const r = await fetch(q, {credentials: "same-origin", signal: ctrl.signal});
    if (!r.ok || seq !== histReqSeq) return;
    const j = await r.json().catch(() => ({}));
    if (seq !== histReqSeq) return;
    hist = j.points || [];
    histSummary = j.summary || {};
    histLoadedKey = hoursSel + "|" + (selectedRig || "");
    chartHoverT = null;
    renderChartSummary();
    drawChart();
  } catch (e) {
    if (e && e.name !== "AbortError" && seq === histReqSeq) $("chartHover").textContent = "history unavailable";
  } finally {
    if (seq === histReqSeq) $("chartBox").classList.remove("busy");
  }
}

$("rangeGrp").querySelectorAll("button").forEach(btn => {
  btn.addEventListener("click", () => {
    const nextH = Number(btn.getAttribute("data-h"));
    if (nextH === hoursSel && histLoadedKey === currentHistKey()) return;
    hoursSel = nextH;
    $("rangeGrp").querySelectorAll("button").forEach(b => b.classList.toggle("on", b === btn));
    $("chartBox").classList.add("busy");
    fetchHist(hoursSel);
  });
});

function setMetric(m) {
  metricSel = m;
  $("mHps").classList.toggle("on", m === "hps");
  $("mTemp").classList.toggle("on", m === "tctl");
  chartHoverT = null;
  renderChartSummary();
  drawChart();
}
$("mHps").addEventListener("click", () => setMetric("hps"));
$("mTemp").addEventListener("click", () => setMetric("tctl"));

function switchTab(name) {
  $("tabWorkers").classList.toggle("on", name === "workers");
  $("tabChain").classList.toggle("on", name === "chain");
  $("tabLedger").classList.toggle("on", name === "ledger");
  $("tabSecurity").classList.toggle("on", name === "security");
  $("paneWorkers").classList.toggle("hidden", name !== "workers");
  $("paneChain").classList.toggle("hidden", name !== "chain");
  $("paneLedger").classList.toggle("hidden", name !== "ledger");
  $("paneSecurity").classList.toggle("hidden", name !== "security");
}
$("tabWorkers").addEventListener("click", () => switchTab("workers"));
$("tabChain").addEventListener("click", () => switchTab("chain"));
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
  tickChainMotion();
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
    if (stale) b.classList.add("stale");
    b.appendChild(dot);
    const freshAge = r.fresh && r.fresh.age_secs;
    const freshTxt = stale ? " · STALE" : (freshAge !== null && freshAge !== undefined ? " · fresh " + fmtAge(freshAge) : "");
    b.appendChild(document.createTextNode(r.rig_id + " · " + fmt(r.total_hashrate_hps, 0) + " H/s" + freshTxt));
    b.addEventListener("click", () => { selectedRig = r.rig_id; refreshAll(); fetchHist(hoursSel); });
    bar.appendChild(b);
  });
}

function renderChartSummary() {
  const isTemp = metricSel === "tctl";
  const key = isTemp ? "tctl" : "hps";
  const unit = isTemp ? " °C" : " H/s";
  const dec = isTemp ? 1 : 0;
  $("chartHeading").textContent = isTemp ? "temperature history" : "hashrate history";
  $("chartTitle").textContent = (isTemp ? "TEMP" : "HASHRATE") + " · " + (hoursSel >= 168 ? (hoursSel / 24) + "D" : hoursSel + "H");
  const pts = (hist || []).filter(p => p && p[key] !== null && p[key] !== undefined);
  if (!pts.length) {
    ["sumAvg", "sumPeak", "sumMin", "sumSpan"].forEach(id => { $(id).textContent = "—"; });
    return;
  }
  const vals = pts.map(p => Number(p[key]));
  const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
  const lo = Math.min(...vals), hi = Math.max(...vals);
  const span = pts.length >= 2 ? Number(pts[pts.length - 1].t) - Number(pts[0].t) : 0;
  $("sumAvg").textContent = fmt(avg, dec) + unit;
  $("sumPeak").textContent = fmt(hi, dec) + unit;
  $("sumMin").textContent = fmt(lo, dec) + unit;
  $("sumSpan").textContent = span > 0 ? fmtAge(span) : "<1m";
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
  const freshChip = $("chipFresh");
  if (freshChip) {
    const ageS = fr.age_secs;
    freshChip.textContent = (stale ? "STALE " : "fresh ") + (ageS !== null && ageS !== undefined ? fmtAge(ageS) + " ago" : "—");
    freshChip.className = "chip " + (stale ? "bad" : "ok");
  }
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

  $("kWorkers").textContent = workerRows.length ? (activeWorkers + " / " + workerRows.length) : "0";
  const soloHpsNow = solo.hashrate_hps || 0;
  const poolWorkersHps = workerRows.filter(w => w && w.mode === "pool" && w.active)
    .reduce((acc, w) => acc + Number(w.hashrate_hps || 0), 0);
  $("kWorkersSub").textContent = (soloHpsNow > 0 || poolWorkersHps > 0)
    ? ("solo " + fmtHps(soloHpsNow) + " · pool " + fmtHps(poolWorkersHps))
    : (s.uptime_secs ? "up " + fmtAge(s.uptime_secs) : thrText);

  const kwhText = daily.kwh_today !== null && daily.kwh_today !== undefined ? (fmt(daily.kwh_today, 2) + " kWh today") : (pwr.kwh_day_est ? fmt(pwr.kwh_day_est, 2) + " kWh/d est" : "");
  $("kPower").textContent = pwr.watts ? (fmt(pwr.watts, 0) + " W") : (der.hashes_per_watt ? fmt(der.hashes_per_watt, 1) + " H/W" : "—");
  $("kPowerSub").textContent = (der.hashes_per_watt ? (fmt(der.hashes_per_watt, 1) + " H/W") : "efficiency n/a") + (kwhText ? (" · " + kwhText) : "");

  const hrsToday = daily.hours_mined_today !== null && daily.hours_mined_today !== undefined ? (fmt(daily.hours_mined_today, 1) + "h today") : "—";
  const evRaw = der.expected_xsl_day_window !== null && der.expected_xsl_day_window !== undefined ? der.expected_xsl_day_window : der.expected_xsl_day_24h;
  $("kExp").textContent = evRaw !== null && evRaw !== undefined ? (fmtXs(evRaw) + "/d") : "—";
  const etaText = der.solo_expected_hours_per_block ? ("~" + fmt(der.solo_expected_hours_per_block, 0) + "h/blk solo") : "";
  $("kExpSub").textContent = [etaText, hrsToday !== "—" ? hrsToday + " mined" : ""].filter(Boolean).join(" · ") || "—";

  const blocksCount = fleet && !selectedRig ? fleet.blocks_found_total : (der.blocks_found_total ?? 0);

  // Watch-Only Wallet & Rewards
  const wo = (wallet && wallet.ok) ? wallet : (s.watch_only || {});
  const hasNodeWallet = Boolean(wo && wo.ok);
  const payoutDisplay = wo.masked_address || s.payout_address || "unconfigured";
  ["lblWoMature", "woMature", "lblWoImmature", "woImmature", "lblWoTotal", "woTotal"].forEach(id => {
    $(id).classList.toggle("hidden", !hasNodeWallet);
  });
  const addrWrap = $("woPayoutAddr");
  clearEl(addrWrap);
  const fullAddrs = (Array.isArray(wo.addresses) && wo.addresses.length ? wo.addresses : [payoutDisplay]).filter(Boolean);
  fullAddrs.forEach(a => {
    const line = document.createElement("div");
    line.className = "addrline";
    line.textContent = a;
    addrWrap.appendChild(line);
  });
  $("woMature").textContent = wo.mature_xsl !== undefined && wo.mature_xsl !== null ? fmtXs(wo.mature_xsl) : "—";
  $("woImmature").textContent = wo.immature_xsl !== undefined && wo.immature_xsl !== null ? fmtXs(wo.immature_xsl) : "—";
  $("woTotal").textContent = wo.total_xsl !== undefined && wo.total_xsl !== null ? fmtXs(wo.total_xsl) : "—";

  const poolPendingXsl = (poolM.pending_xsl !== null && poolM.pending_xsl !== undefined) ? poolM.pending_xsl : (pm.ok ? pm.pending_xsl : null);
  if (hasNodeWallet) {
    $("woTargetPill").textContent = "watch-only RPC";
    $("woTargetPill").className = "pill ok";
    $("woNoNodeNote").classList.add("hidden");
    $("woNoNodeNote").textContent = "";
    $("woExtraLabel").textContent = "utxos tracked";
    $("woUtxoPool").textContent = (wo.utxo_count ?? 0) + " utxos" + (wo.immature_xsl ? (" · " + fmtXs(wo.immature_xsl) + " maturing") : "");
  } else {
    $("woTargetPill").textContent = (pm.ok || s.collector_transport === "pool-only") ? "pool only · no node" : (s.payout_address ? "no node RPC" : "unconfigured");
    $("woTargetPill").className = "pill";
    $("woExtraLabel").textContent = "blocks found";
    $("woUtxoPool").textContent = String(blocksCount ?? 0);
    $("woNoNodeNote").textContent = "No Scruple node connected — showing pool stats only. Connect a local node in Settings for on-chain UTXOs.";
    $("woNoNodeNote").classList.remove("hidden");
  }
  if (poolPendingXsl !== null && poolPendingXsl !== undefined) {
    $("kPoolPend").textContent = fmtXs(poolPendingXsl);
    const minPayGr = pool.min_payout_grains || 0;
    const minPayTxt = minPayGr ? ("min " + fmtXs(minPayGr / 1e8)) : "";
    const paidTxt = (pm.ok && pm.paid_xsl !== null && pm.paid_xsl !== undefined) ? ("paid " + fmtXs(pm.paid_xsl)) : "";
    $("kPoolSub").textContent = [minPayTxt, paidTxt].filter(Boolean).join(" · ") || ((pm.pool_name || pool.pool_name || "pool") + " ledger");
  } else {
    $("kPoolPend").textContent = soloOnly ? "solo only" : "—";
    $("kPoolSub").textContent = String(blocksCount ?? 0) + " blocks found";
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
  $("chEndpoint").textContent = s.node_rpc_endpoint || s.lan_ip || s.host || "—";
  const height = node.height ?? solo.height ?? pool.height;
  const lbTs = node.last_block_timestamp ?? pool.last_block_timestamp;
  const netHps = node.network_hashrate_hps || pool.network_hashrate_hps;
  const poolShare = pool.pool_network_share_pct;
  const shareTxt = poolShare !== null && poolShare !== undefined && pm.ok
    ? ("pool " + Number(poolShare).toFixed(1) + "%")
    : (der.net_share_pct !== null && der.net_share_pct !== undefined ? der.net_share_pct.toFixed(3) + "%" : "—");
  $("chNet").textContent = netHps ? fmtHps(netHps) : "—";
  const avgBt = node.avg_block_time_secs ?? pool.avg_block_time_secs;
  const tgtBt = Number(pool.target_block_time_secs || 300);
  $("chBlockTime").textContent = avgBt ? fmtClockAge(avgBt) : fmtClockAge(tgtBt);
  $("chMempool").textContent = (node.mempool ?? pool.mempool_txs ?? "—") + " tx · " + (node.peer_count ?? "—") + " peers";

  const effortPct = pool.current_effort_pct;
  $("chEffort").textContent = (effortPct !== null && effortPct !== undefined) ? (fmt(effortPct, 0) + "% round effort") : (height ? ("Chain " + Number(height).toLocaleString()) : "Round clock");
  chainLive = {
    height: height !== null && height !== undefined ? Number(height) : null,
    lastBlockTs: lbTs ? Number(lbTs) : null,
    targetSecs: tgtBt > 0 ? tgtBt : 300,
    etaBase: (pool.expected_block_eta_secs !== null && pool.expected_block_eta_secs !== undefined) ? Number(pool.expected_block_eta_secs) : null,
    etaAt: Date.now() / 1000,
  };
  tickChainMotion();
  renderBlockRhythm(node.recent_blocks || [], tgtBt);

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
  $("epLabel").textContent = "RandomX epoch " + (epNum ?? "—") + (epPct !== null && epPct !== undefined ? " (" + Number(epPct).toFixed(1) + "%)" : "");
  $("epRem").textContent = epRem !== null && epRem !== undefined ? (epRem + " blocks left") : "—";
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

  // Workers table (7 clean columns)
  const wb = $("workersBody");
  clearEl(wb);
  if (!workerRows.length) {
    const tr = document.createElement("tr");
    const td = makeCell("No active workers reported");
    td.colSpan = 7;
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

      const cName = document.createElement("td");
      const nm = document.createElement("div");
      nm.className = "wkname";
      nm.textContent = w.worker_id || "—";
      cName.appendChild(nm);
      const subBits = [];
      if (w.threads) subBits.push(w.threads + "T");
      if (w.agent && w.source !== "pool_api") subBits.push(w.agent);
      if (subBits.length) {
        const sub = document.createElement("div");
        sub.className = "wksub";
        sub.textContent = subBits.join(" · ");
        cName.appendChild(sub);
      }
      tr.appendChild(cName);

      const poolCell = makeCell(poolShortLabel(w));
      poolCell.title = (w.rig_id || "") + " · " + (w.transport || "") + " · " + (w.template_source || "");
      tr.appendChild(poolCell);
      tr.appendChild(makeCell(fmtHps(w.hashrate_hps)));

      const shCell = document.createElement("td");
      if (w.mode === "pool") {
        shCell.appendChild(document.createTextNode(fmtCompactNum(w.accepted)));
        if (w.rejected !== null && w.rejected !== undefined) {
          const rs = document.createElement("span");
          rs.className = "numsub";
          rs.textContent = (w.rejected ? (w.rejected + " rej") : "0 rej");
          shCell.appendChild(rs);
        }
        shCell.title = String(w.accepted ?? 0) + " accepted / " + String(w.rejected ?? 0) + " rejected";
      } else {
        shCell.textContent = String(w.blocks_found ?? 0) + " blk";
      }
      tr.appendChild(shCell);

      const upTxt = w.active
        ? (w.uptime_secs !== null && w.uptime_secs !== undefined ? ("up " + fmtAge(w.uptime_secs)) : "active")
        : (w.last_seen_secs !== null && w.last_seen_secs !== undefined ? ("seen " + fmtAge(w.last_seen_secs) + " ago") : "—");
      tr.appendChild(makeCell(upTxt));
      const hrsCell = (w.hours_today !== null && w.hours_today !== undefined) ? (fmt(w.hours_today, 1) + "h") : "—";
      tr.appendChild(makeCell(hrsCell));

      const stRaw = w.status || (w.active ? "active" : "idle");
      const stCls = stRaw === "active" ? "pill ok" : (stRaw === "offline" ? "pill bad" : (stRaw === "api-stale" ? "pill warn" : "pill"));
      const stLabel = {active: "Active", offline: "Offline", "api-stale": "Stale", idle: "Idle"}[stRaw] || stRaw;
      tr.appendChild(makeCell(stLabel, stCls));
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

  renderChainExplorer(s, pool, node);
  drawChart();
}

function fmtHps(v) {
  if (v === null || v === undefined) return "—";
  const n = Number(v);
  if (n >= 1e6) return (n / 1e6).toFixed(2) + " MH/s";
  if (n >= 1e4) return (n / 1e3).toFixed(1) + " kH/s";
  if (n >= 1e3) return (n / 1e3).toFixed(2) + " kH/s";
  return fmt(n, 0) + " H/s";
}

function fmtCompactNum(v) {
  if (v === null || v === undefined) return "—";
  const n = Number(v);
  if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
  if (n >= 1e4) return (n / 1e3).toFixed(1) + "k";
  return String(Math.round(n));
}

function fmtDurShort(secs) {
  const t = Math.max(0, Math.round(Number(secs) || 0));
  if (t < 60) return t + "s";
  const m = Math.floor(t / 60), r = t % 60;
  if (t < 3600) return r ? (m + "m " + r + "s") : (m + "m");
  const h = Math.floor(m / 60);
  return (m % 60 ? (h + "h " + (m % 60) + "m") : (h + "h"));
}

function fmtClockAge(secs) {
  const t = Math.max(0, Math.floor(Number(secs) || 0));
  if (t < 60) return t + "s";
  if (t < 3600) {
    const m = Math.floor(t / 60), r = t % 60;
    return r ? (m + "m " + r + "s") : (m + "m");
  }
  return fmtAge(t);
}

function humanEta(secs) {
  if (secs === null || secs === undefined) return "";
  const s = Math.max(0, Math.round(Number(secs)));
  if (s < 90) return "in about a minute";
  if (s < 5400) return "in about " + Math.round(s / 60) + "m";
  const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60);
  return "in about " + (m ? (h + "h " + m + "m") : (h + "h"));
}

function fmtBytes(b) {
  if (b === null || b === undefined) return "—";
  const n = Number(b);
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MiB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KiB";
  return n + " B";
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function fmtTipTime(ts) {
  const d = new Date(Number(ts) * 1000);
  const p = n => String(n).padStart(2, "0");
  return MONTHS[d.getMonth()] + " " + d.getDate() + ", " + p(d.getHours()) + ":" + p(d.getMinutes());
}

function poolShortLabel(w) {
  if (!w) return "—";
  if (w.mode === "solo" || w.transport === "local-rpc" || w.template_source === "own-node") return "Solo · own node";
  const raw = String(w.rig_id || "").replace(/^pool\//, "").trim();
  if (!raw) return w.pool_name || "Pool";
  if (raw.includes(".")) return raw.split(/\s+/)[0];
  const first = raw.split(/\s+/)[0].replace(/'s$/i, "");
  return first || raw;
}

function fmtAxisTick(v, isTemp) {
  if (isTemp) return Math.round(v) + "°";
  if (v === 0) return "0";
  const trim = (x, d) => x.toFixed(d).replace(/\.?0+$/, "");
  if (v >= 1e6) return trim(v / 1e6, 2) + "M";
  if (v >= 1e3) return trim(v / 1e3, 2) + "k";
  return trim(v, v < 10 ? 1 : 0);
}

function niceCeil(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const q = v / p;
  const steps = [1, 1.2, 1.6, 2, 2.4, 3.2, 4, 4.8, 6, 6.4, 8, 10];
  const m = steps.find(st => st >= q - 1e-9) || 10;
  return m * p;
}

function medianStep(pts) {
  if (pts.length < 2) return 60;
  const ds = [];
  for (let i = 1; i < pts.length; i++) {
    const d = Number(pts[i].t) - Number(pts[i - 1].t);
    if (d > 0) ds.push(d);
  }
  if (!ds.length) return 60;
  ds.sort((a, b) => a - b);
  return ds[Math.floor(ds.length / 2)] || 60;
}

function splitSegments(pts, gapSec) {
  const segs = [];
  let cur = [];
  pts.forEach(p => {
    if (cur.length && Number(p.t) - Number(cur[cur.length - 1].t) > gapSec) {
      segs.push(cur);
      cur = [];
    }
    cur.push(p);
  });
  if (cur.length) segs.push(cur);
  return segs;
}

function smoothSegments(segs, winSec) {
  if (!winSec) return segs.map(seg => seg.map(p => ({t: Number(p.t), v: Number(p.v), src: p})));
  const half = winSec / 2;
  return segs.map(seg => {
    let lo = 0, hi = 0, sum = 0;
    return seg.map((p, idx) => {
      const t = Number(p.t);
      while (hi < seg.length && Number(seg[hi].t) <= t + half) {
        sum += Number(seg[hi].v); hi++;
      }
      while (lo < hi && Number(seg[lo].t) < t - half) {
        sum -= Number(seg[lo].v); lo++;
      }
      const n = Math.max(1, hi - lo);
      void idx;
      return {t, v: sum / n, src: p.src || p};
    });
  });
}

function smoothingWindowFor(hours, isTemp) {
  if (isTemp) return 0;
  if (hours <= 6) return 0;
  if (hours <= 36) return 20 * 60;
  if (hours <= 240) return 3600;
  return 3 * 3600;
}

const SVG_NS = "http:" + "//www.w3.org/2000/svg";
function svgNode(tag, attrs) {
  const el = document.createElementNS(SVG_NS, tag);
  Object.keys(attrs || {}).forEach(k => el.setAttribute(k, String(attrs[k])));
  return el;
}
function lineD(seg, px, py) {
  return seg.map((p, i) => (i === 0 ? "M" : "L") + px(p.t).toFixed(1) + "," + py(p.v).toFixed(1)).join(" ");
}

function pickTimeTicks(t0, t1, count) {
  const steps = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 259200, 604800, 1209600, 2592000];
  const span = Math.max(1, t1 - t0);
  const step = steps.find(st => span / st <= count) || steps[steps.length - 1];
  const offset = new Date().getTimezoneOffset() * -60;
  const first = Math.ceil((t0 + offset) / step) * step - offset;
  const out = [];
  for (let t = first; t <= t1; t += step) out.push({t, step});
  return out;
}

let lastChartModel = null;

function drawChart() {
  const mp = $("pageMining");
  if (mp && mp.classList.contains("hidden")) { miningChartDirty = true; return; }
  const svg = $("chartSvg");
  if (!svg) return;
  const isTemp = metricSel === "tctl";
  const valKey = isTemp ? "tctl" : "hps";
  const clearChartLayers = () => ["chartGrid", "chartAreas", "chartLines", "chartYAxis", "chartXAxis"].forEach(id => clearEl($(id)));
  const hideOverlays = () => ["chartCursor", "chartDot", "chartTip"].forEach(id => $(id).classList.add("hidden"));

  if (!hist.length || histLoadedKey !== currentHistKey()) {
    clearChartLayers();
    hideOverlays();
    $("chartEmpty").classList.remove("hidden");
    $("chartEmpty").textContent = "Loading telemetry history…";
    $("chartNote").textContent = "";
    $("chartHover").textContent = "";
    chartDispCache = [];
    lastChartModel = null;
    return;
  }

  const raw = (hist || []).filter(p => p && p[valKey] !== null && p[valKey] !== undefined)
    .map(p => ({t: Number(p.t), v: Number(p[valKey]), src: p}))
    .sort((a, b) => a.t - b.t);

  if (raw.length < 2) {
    clearChartLayers();
    hideOverlays();
    $("chartEmpty").classList.remove("hidden");
    $("chartEmpty").textContent = "History is still building. Samples are stored about every minute, so a line appears once there are two.";
    $("chartNote").textContent = "";
    $("chartHover").textContent = "waiting for >= 2 samples";
    chartDispCache = [];
    lastChartModel = null;
    return;
  }

  const med = medianStep(raw);
  const gapSec = Math.max(600, med * 3);
  const winSec = smoothingWindowFor(hoursSel, isTemp);
  const rawSegs = splitSegments(raw, gapSec);
  const segWrapped = rawSegs.map(seg => seg.map(x => ({t: x.t, v: x.v, src: x.src})));
  const segs = smoothSegments(segWrapped, winSec).filter(s2 => s2.length > 0);
  const disp = segs.reduce((all, seg) => all.concat(seg), []);
  chartDispCache = disp;

  const t0 = raw[0].t, t1 = raw[raw.length - 1].t;
  const tSpan = Math.max(1, t1 - t0);
  const vals = disp.map(p => p.v);
  let yMin = 0, yMax = niceCeil(Math.max(...vals, 1));
  if (isTemp) {
    const lo = Math.min(...vals), hi = Math.max(...vals);
    yMin = Math.floor((lo - 2) / 2) * 2;
    yMax = Math.max(yMin + 6, Math.ceil((hi + 2) / 2) * 2);
  }
  const px = t => (t - t0) / tSpan * 1000;
  const py = v => 320 - Math.max(0, Math.min(1, (v - yMin) / Math.max(1e-9, yMax - yMin))) * 320;

  clearChartLayers();
  $("chartEmpty").classList.add("hidden");

  const yTicks = [];
  for (let i = 0; i <= 4; i++) yTicks.push(yMin + (yMax - yMin) * (i / 4));
  yTicks.forEach(v => {
    const y = py(v).toFixed(1);
    $("chartGrid").appendChild(svgNode("line", {x1: 0, x2: 1000, y1: y, y2: y, class: Math.abs(v - yMin) < 1e-6 ? "baseline" : "gridline"}));
  });
  yTicks.slice().reverse().forEach(v => {
    const sp = document.createElement("span");
    sp.textContent = fmtAxisTick(v, isTemp);
    $("chartYAxis").appendChild(sp);
  });

  segs.forEach(seg => {
    if (seg.length >= 2) {
      const line = lineD(seg, px, py);
      const area = line + " L" + px(seg[seg.length - 1].t).toFixed(1) + ",320 L" + px(seg[0].t).toFixed(1) + ",320 Z";
      $("chartAreas").appendChild(svgNode("path", {d: area, class: "charea" + (isTemp ? " temp" : "")}));
      $("chartLines").appendChild(svgNode("path", {d: line, class: "chline" + (isTemp ? " temp" : "")}));
    } else {
      $("chartLines").appendChild(svgNode("circle", {cx: px(seg[0].t).toFixed(1), cy: py(seg[0].v).toFixed(1), r: 5, class: "chiso"}));
    }
  });

  const ticks = pickTimeTicks(t0, t1, window.innerWidth < 640 ? 4 : 6);
  ticks.forEach(tk => {
    const d = new Date(tk.t * 1000);
    const p2 = n => String(n).padStart(2, "0");
    const sp = document.createElement("span");
    sp.textContent = tk.step < 3600 ? (p2(d.getHours()) + ":" + p2(d.getMinutes())) : (tk.step < 86400 ? (p2(d.getHours()) + ":00") : (MONTHS[d.getMonth()] + " " + d.getDate()));
    sp.style.left = (px(tk.t) / 10) + "%";
    $("chartXAxis").appendChild(sp);
  });

  const winMin = winSec / 60;
  $("chartNote").textContent = winSec
    ? ("Averaged over " + (winMin === 60 ? "1 hour" : (winMin >= 120 ? (winMin / 60) + " hours" : winMin + " min")) + " to hide share-to-share noise · hover for raw samples")
    : (raw.length + " samples · line breaks across collection gaps");
  $("chartHover").textContent = disp.length + " pts" + (!isTemp && raw.some(p => p.src.pool_hps > 0) ? " · fleet solo + pool" : "") + " · hover graph";

  lastChartModel = {disp, t0, tSpan, px, py, yMin, isTemp, valKey, winSec};
  updateHoverOverlay();
}

function updateHoverOverlay() {
  const m = lastChartModel;
  if (!m || chartHoverT === null) {
    ["chartCursor", "chartDot", "chartTip"].forEach(id => $(id).classList.add("hidden"));
    return;
  }
  let best = m.disp[0], bestDist = Infinity;
  m.disp.forEach(p => {
    const d = Math.abs(p.t - chartHoverT);
    if (d < bestDist) { bestDist = d; best = p; }
  });
  const leftPct = (m.px(best.t) / 10);
  const topPct = (m.py(best.v) / 3.2);
  $("chartTip").style.left = leftPct + "%";
  $("chartCursor").style.left = leftPct + "%";
  $("chartDot").style.left = leftPct + "%";
  $("chartDot").style.top = topPct + "%";
  const tip = $("chartTip");
  tip.classList.remove("hidden", "left", "right");
  tip.classList.add(leftPct > 60 ? "left" : "right");
  $("chartCursor").classList.remove("hidden");
  $("chartDot").classList.remove("hidden");

  $("tipTime").textContent = fmtTipTime(best.t);
  const unit = m.isTemp ? " °C" : " H/s";
  const dec = m.isTemp ? 1 : 0;
  $("tipVal").textContent = fmt(best.v, dec) + unit;
  const src = best.src || {};
  if (!m.isTemp && Number(src.pool_hps) > 0 && src.base_hps !== null && src.base_hps !== undefined) {
    $("tipSub").textContent = "solo " + fmtHps(src.base_hps) + " + pool " + fmtHps(src.pool_hps);
  } else {
    $("tipSub").textContent = src.rig_id ? String(src.rig_id) : "";
  }
  $("tipRaw").textContent = (m.winSec && Number.isFinite(Number(src[m.valKey]))) ? ("raw " + fmt(Number(src[m.valKey]), dec) + unit) : "";
}

$("chartPlot").addEventListener("pointermove", e => {
  if (!lastChartModel) return;
  const rect = $("chartPlot").getBoundingClientRect();
  if (!rect.width) return;
  const frac = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
  chartHoverT = lastChartModel.t0 + frac * lastChartModel.tSpan;
  updateHoverOverlay();
});
$("chartPlot").addEventListener("pointerdown", e => {
  if (!lastChartModel) return;
  const rect = $("chartPlot").getBoundingClientRect();
  if (!rect.width) return;
  const frac = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
  chartHoverT = lastChartModel.t0 + frac * lastChartModel.tSpan;
  updateHoverOverlay();
});
$("chartPlot").addEventListener("pointerleave", () => {
  chartHoverT = null;
  updateHoverOverlay();
});
window.addEventListener("resize", () => drawChart());

// Live chain motion helpers
function tickChainMotion() {
  if (chainLive.lastBlockTs) {
    const nowS = Date.now() / 1000;
    const age = Math.max(0, nowS - chainLive.lastBlockTs);
    if (chainLive.height !== null) {
      $("chHeight").textContent = Number(chainLive.height).toLocaleString();
    }
    const frac = Math.min(1, age / Math.max(1, chainLive.targetSecs));
    const bar = $("roundBar");
    bar.classList.toggle("warm", age > chainLive.targetSecs && age <= chainLive.targetSecs * 2);
    bar.classList.toggle("hot", age > chainLive.targetSecs * 2);
    bar.firstChild.style.width = (frac * 100).toFixed(1) + "%";
    $("roundClock").textContent = fmtClockAge(age) + " elapsed";
  } else {
    $("roundClock").textContent = "—";
  }
  if (chainLive.etaBase !== null) {
    const rem = chainLive.etaBase - (Date.now() / 1000 - chainLive.etaAt);
    $("chEta").textContent = "next block expected " + humanEta(rem);
  } else {
    $("chEta").textContent = "pool round estimate unavailable";
  }
}

function renderBlockRhythm(recentBlocks, targetSecs) {
  const box = $("blockBars");
  clearEl(box);
  if (!Array.isArray(recentBlocks) || recentBlocks.length < 2) {
    $("rhythmLegend").textContent = "waiting for headers";
    return;
  }
  const hs = recentBlocks.slice().sort((a, b) => Number(a.height) - Number(b.height));
  const bars = [];
  for (let i = 1; i < hs.length; i++) {
    const dt = Number(hs[i].timestamp) - Number(hs[i - 1].timestamp);
    if (dt >= 0) bars.push({h: Number(hs[i].height), dt});
  }
  const lastN = bars.slice(-12);
  const tgt = Math.max(60, Number(targetSecs) || 300);
  lastN.forEach(b => {
    const el = document.createElement("i");
    const ratio = b.dt / tgt;
    el.className = ratio < 0.8 ? "fast" : (ratio <= 1.8 ? "norm" : (ratio <= 3.0 ? "slow" : "vslow"));
    el.style.height = Math.max(14, Math.min(100, ratio * 42)) + "%";
    el.title = "Block #" + b.h.toLocaleString() + " · interval " + fmtDurShort(b.dt);
    box.appendChild(el);
  });
  const avgIv = lastN.reduce((a, b) => a + b.dt, 0) / Math.max(1, lastN.length);
  $("rhythmLegend").textContent = "avg " + fmtAge(avgIv);
}

// Mini block + mempool explorer tab
function shortHash(h) {
  const str = String(h || "");
  return str.length > 16 ? (str.slice(0, 6) + "…" + str.slice(-6)) : (str || "—");
}

function renderChainExplorer(s, pool, node) {
  const mpCount = node.mempool !== null && node.mempool !== undefined ? node.mempool : pool.mempool_txs;
  const mpBytes = node.mempool_bytes !== null && node.mempool_bytes !== undefined ? node.mempool_bytes : pool.mempool_bytes;
  $("mpCount").textContent = mpCount !== null && mpCount !== undefined ? (Number(mpCount).toLocaleString() + " tx") : "—";
  $("mpBytes").textContent = fmtBytes(mpBytes);
  const mfee = pool.mempool_median_fee_per_byte;
  $("mpFee").textContent = (mfee !== null && mfee !== undefined && Number(mfee) > 0) ? (Number(mfee).toFixed(1) + " gr/B") : "—";
  const ds = Number(node.dsproof_count || 0);
  $("mpDsproof").textContent = String(ds);
  $("mpDsproof").className = ds > 0 ? "text-bad" : "text-ok";
  $("mpPoolNote").textContent = (pool.mempool_txs !== null && pool.mempool_txs !== undefined)
    ? ("pool view: " + pool.mempool_txs + " tx · " + fmtBytes(pool.mempool_bytes)) : "";

  // Recent blocks: prefer pool recent blocks (has effort & maturity), fallback to node headers
  const hRow = $("recentBlocksHeadRow");
  clearEl(hRow);
  const bBody = $("recentBlocksBody");
  clearEl(bBody);
  const poolBlocks = Array.isArray(s.pool_blocks) ? s.pool_blocks : [];
  const hdrBlocks = Array.isArray(node.recent_blocks) ? node.recent_blocks : [];

  const addTh = txt => { const th = document.createElement("th"); th.textContent = txt; hRow.appendChild(th); };
  const addTrCells = cells => {
    const tr = document.createElement("tr");
    cells.forEach(c => {
      const td = document.createElement("td");
      if (c && typeof c === "object") {
        if (c.text !== undefined) td.textContent = c.text;
        if (c.cls) td.className = c.cls;
        if (c.title) td.title = c.title;
      } else td.textContent = String(c);
      tr.appendChild(td);
    });
    bBody.appendChild(tr);
  };

  if (poolBlocks.length) {
    ["Height", "Status", "Reward", "Effort", "Found", "Hash"].forEach(addTh);
    poolBlocks.slice(0, 10).forEach(b => {
      const st = b.status || "—";
      const stCls = st === "confirmed" ? "pill ok" : (st === "immature" ? "pill warn" : "pill");
      addTrCells([
        Number(b.height).toLocaleString(),
        {text: st, cls: stCls},
        b.reward_grains !== undefined ? (Number(b.reward_grains) / 1e8).toFixed(2) : "—",
        b.effort_pct !== undefined ? (Math.round(b.effort_pct) + "%") : "—",
        b.timestamp ? fmtAge(Date.now() / 1000 - Number(b.timestamp)) + " ago" : "—",
        {text: shortHash(b.hash), cls: "hashcell", title: b.hash || ""},
      ]);
    });
  } else if (hdrBlocks.length) {
    ["Height", "Tx", "Interval", "Found", "Hash"].forEach(addTh);
    const sorted = hdrBlocks.slice().sort((a, b) => Number(b.height) - Number(a.height));
    sorted.slice(0, 10).forEach((b, idx) => {
      const prev = sorted[idx + 1];
      const iv = prev ? (Number(b.timestamp) - Number(prev.timestamp)) : null;
      addTrCells([
        Number(b.height).toLocaleString(),
        b.tx_count !== undefined ? String(b.tx_count) : "—",
        iv !== null && iv >= 0 ? fmtDurShort(iv) : "—",
        b.timestamp ? fmtAge(Date.now() / 1000 - Number(b.timestamp)) + " ago" : "—",
        {text: shortHash(b.hash), cls: "hashcell", title: b.hash || ""},
      ]);
    });
  } else {
    ["Height", "Status", "Detail"].forEach(addTh);
    addTrCells(["—", "no headers yet", "Recent block headers arrive with the next collector push (≤60s)."]);
  }

  const mBody = $("mempoolBody");
  clearEl(mBody);
  const txs = Array.isArray(node.mempool_txs) ? node.mempool_txs : [];
  if (!txs.length) {
    const tr = document.createElement("tr");
    const td = makeCell("Mempool is empty — no unconfirmed transactions right now.");
    td.colSpan = 4;
    td.className = "dimtxt";
    tr.appendChild(td);
    mBody.appendChild(tr);
  } else {
    txs.forEach(tx => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(tx.txid || "—", "hashcell wrapcell"));
      tr.appendChild(makeCell(tx.fee_per_byte !== undefined ? fmt(tx.fee_per_byte, 1) + " gr/B" : "—"));
      tr.appendChild(makeCell(tx.fee_grains !== undefined ? fmt(tx.fee_grains, 0) + " gr" : "—"));
      tr.appendChild(makeCell((tx.inputs !== undefined && tx.outputs !== undefined) ? (tx.inputs + " / " + tx.outputs) : "—"));
      mBody.appendChild(tr);
    });
  }
}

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
  $("setPoolUrl").value = col.pool_api_url || "";
  $("setPoolUrlRow").classList.toggle("hidden", !(authStatus && authStatus.deploy_target === "local"));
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
    if (authStatus && authStatus.deploy_target === "local") {
      const poolUrl = ($("setPoolUrl").value || "").trim();
      if (poolUrl) body.pool_api_url = poolUrl;
    }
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

const PAGE_MAP = {
  mining: {tab: "pageTabMining", box: "pageMining", title: "ScrupleOS — XSL Fleet Dashboard", hash: "#/"},
  wallets: {tab: "pageTabWallets", box: "pageWallets", title: "ScrupleOS — Private Wallets", hash: "#/wallets"},
  skyline: {tab: "pageTabSkyline", box: "pageSkyline", title: "ScrupleOS — Hashrate Skyline", hash: "#/skyline"},
  field: {tab: "pageTabField", box: "pageField", title: "ScrupleOS — Field", hash: "#/field"},
  richlist: {tab: "pageTabRich", box: "pageRich", title: "ScrupleOS — Rich List", hash: "#/richlist"},
  chain: {tab: "pageTabChain", box: "pageChain", title: "Scruple — Chain Overview", hash: "#/chain"},
};
function pageFromHash() {
  const key = location.hash.replace(/^#\/?/, "");
  return PAGE_MAP[key] ? key : "mining";
}
let lastAppliedPage = null, miningChartDirty = false;
function applyPage(page, pushHash) {
  const target = PAGE_MAP[page] || PAGE_MAP.mining;
  const isSame = (page === lastAppliedPage);
  lastAppliedPage = page;
  Object.keys(PAGE_MAP).forEach(k => {
    const cfg = PAGE_MAP[k];
    $(cfg.tab).classList.toggle("on", k === page);
    $(cfg.box).classList.toggle("hidden", k !== page);
  });
  document.title = target.title;
  if (pushHash && location.hash !== target.hash) {
    // replaceState avoids queuing a duplicate hashchange -> applyPage cycle per click
    history.pushState(null, "", target.hash);
  }
  if (isSame) return;
  if (page === "mining" && miningChartDirty) {
    miningChartDirty = false;
    drawChart();
  }
  window.dispatchEvent(new CustomEvent("scruple-page", {detail: {page}}));
}
$("pageTabMining").addEventListener("click", () => applyPage("mining", true));
$("pageTabWallets").addEventListener("click", () => applyPage("wallets", true));
$("pageTabSkyline").addEventListener("click", () => applyPage("skyline", true));
$("pageTabField").addEventListener("click", () => applyPage("field", true));
$("pageTabRich").addEventListener("click", () => applyPage("richlist", true));
$("pageTabChain").addEventListener("click", () => applyPage("chain", true));
window.addEventListener("popstate", () => applyPage(pageFromHash(), false));
window.addEventListener("hashchange", () => applyPage(pageFromHash(), false));
applyPage(pageFromHash(), false);

let vsHours = "168", vsData = null, vsSeq = 0, vsInflight = false, vsInit = false;
const vsRows = [];

function initVersusPanel() {
  if (vsInit) return;
  vsInit = true;
  const body = $("vsBody");
  if (!body) return;

  const fmtVsHrs = s => {
    const t = Math.max(0, Math.round(Number(s || 0) / 60));
    if (t < 60) return Math.max(1, t) + "m";
    const h = Math.floor(t / 60), m = t % 60;
    if (h >= 24) return Math.floor(h / 24) + "d " + (h % 24) + "h";
    return m ? h + "h " + m + "m" : h + "h";
  };
  const fmtXslN = v => (v === null || v === undefined ? "—" : Number(v).toFixed(4));
  const fmtRateN = v => (v === null || v === undefined ? "—" : Number(v).toFixed(Number(v) >= 1 ? 3 : 4) + " XSL/day");
  const fmtDate = ts => {
    const d = new Date(Number(ts) * 1000);
    const p = n => String(n).padStart(2, "0");
    return (d.getMonth() + 1) + "/" + d.getDate() + " " + p(d.getHours()) + ":" + p(d.getMinutes());
  };

  const specs = [
    { lbl: "Earned in window", get: d => [
      { m: fmtXslN(d.solo.earned_xsl) + (d.solo.earned_xsl !== null ? " XSL" : ""), s: d.solo.blocks_found + (d.solo.blocks_found === 1 ? " on-chain block" : " on-chain blocks") },
      { m: d.pool.earned_xsl !== null ? fmtXslN(d.pool.earned_xsl) + " XSL" : "—", s: "scruple.eu ledger delta" }], w: "higher" },
    { lbl: "Earning rate (while active)", get: d => [
      { m: fmtRateN(d.solo.day_rate_active_xsl), s: "" }, { m: fmtRateN(d.pool.day_rate_active_xsl), s: "" }], w: "higherRate" },
    { lbl: "Yield per GH of work", get: d => [
      { m: d.solo.xsl_per_gh !== null ? d.solo.xsl_per_gh.toFixed(2) + " XSL/GH" : "—", s: "work-normalized" },
      { m: d.pool.xsl_per_gh !== null ? d.pool.xsl_per_gh.toFixed(2) + " XSL/GH" : "—", s: "net of pool fee" }], w: "gh" },
    { lbl: "Work performed (hashes)", get: d => [
      { m: Number(d.solo.work_gh || 0).toFixed(3) + " GH", s: "" }, { m: Number(d.pool.work_gh || 0).toFixed(3) + " GH", s: "" }], w: null },
    { lbl: "Avg H/s while active", get: d => [
      { m: fmt(d.solo.avg_active_hps, 0) + " H/s", s: "" }, { m: fmt(d.pool.avg_active_hps, 0) + " H/s", s: "" }], w: null },
    { lbl: "Active time in span", get: d => [
      { m: fmtVsHrs(d.solo.active_secs), s: d.solo.active_share_pct + "% of span" },
      { m: fmtVsHrs(d.pool.active_secs), s: d.pool.active_share_pct + "% of span" }], w: null },
    { lbl: "Expected at current diff", get: d => [
      { m: d.solo.expected_xsl !== null ? "~" + d.solo.expected_xsl.toFixed(3) + " XSL" : "—", s: "from hashes done" },
      { m: d.pool.expected_xsl !== null ? "~" + d.pool.expected_xsl.toFixed(3) + " XSL" : "—", s: "net of fee" }], w: null },
    { lbl: "Payout luck (actual/exp)", get: d => [
      { m: d.solo.luck_pct !== null ? d.solo.luck_pct.toFixed(0) + "%" : "—", s: "high variance" },
      { m: d.pool.luck_pct !== null ? d.pool.luck_pct.toFixed(0) + "%" : "—", s: "smoothed by shares" }], w: null },
  ];

  clearEl(body);
  specs.forEach(sp => {
    const tr = document.createElement("tr");
    const tdL = document.createElement("td"); tdL.className = "vs-l"; tdL.textContent = sp.lbl;
    const tdS = document.createElement("td"); const tdP = document.createElement("td");
    tr.appendChild(tdL); tr.appendChild(tdS); tr.appendChild(tdP);
    body.appendChild(tr);
    vsRows.push({ sp, tdS, tdP });
  });

  // build 2 bar rows once
  const bars = $("vsBars");
  clearEl(bars);
  const barRows = [];
  [["Raw XSL earned", "raw"], ["Yield (XSL/GH)", "gh"]].forEach(([label, kind]) => {
    const row = document.createElement("div"); row.className = "vs-bar-row";
    const lbl = document.createElement("span"); lbl.textContent = label;
    row.appendChild(lbl);
    const tracks = [];
    for (let k = 0; k < 2; k++) {
      const trk = document.createElement("div"); trk.className = "vs-btrack";
      const fill = document.createElement("i"); fill.className = "vs-bfill" + (k === 1 ? " pool" : "");
      const txt = document.createElement("span"); txt.textContent = k === 0 ? "Solo —" : "Pool —";
      trk.appendChild(fill); trk.appendChild(txt);
      row.appendChild(trk);
      tracks.push({ fill, txt });
    }
    bars.appendChild(row);
    barRows.push({ kind, tracks });
  });

  const setCell = (td, obj) => {
    const key = obj.m + "|" + obj.s;
    if (td._vk === key) return;
    td._vk = key;
    clearEl(td);
    td.appendChild(document.createTextNode(obj.m));
    if (obj.s) { const sm = document.createElement("small"); sm.textContent = obj.s; td.appendChild(sm); }
  };

  window._renderVersus = () => {
    const d = vsData;
    if (!d || !d.ok || !d.solo || !d.pool) {
      $("vsHeadline").textContent = (d && d.error) ? ("Comparison unavailable: " + d.error) : "Collecting comparison data…";
      $("vsNote").textContent = "";
      return;
    }
    $("vsHeadline").textContent = d.verdict.headline || "—";
    $("vsNote").textContent = d.verdict.note || "";
    $("vsSpan").textContent = fmtDate(d.span_start) + " → " + fmtDate(d.span_end) + " · covering " + fmtVsHrs(d.span_secs) + " measured";
    vsRows.forEach(r => {
      const vals = r.sp.get(d);
      setCell(r.tdS, vals[0]); setCell(r.tdP, vals[1]);
      let ws = false, wp = false;
      if (r.sp.w === "higher") {
        const a = d.solo.earned_xsl ?? -1, b = d.pool.earned_xsl ?? -1;
        ws = a > b; wp = b > a;
      } else if (r.sp.w === "higherRate") {
        const a = d.solo.day_rate_active_xsl ?? -1, b = d.pool.day_rate_active_xsl ?? -1;
        ws = a > b; wp = b > a;
      } else if (r.sp.w === "gh") {
        const a = d.solo.xsl_per_gh ?? -1, b = d.pool.xsl_per_gh ?? -1;
        ws = a > b && a >= 0; wp = b > a && b >= 0;
      }
      r.tdS.classList.toggle("vs-good", ws);
      r.tdP.classList.toggle("vs-good", wp);
    });
    barRows.forEach(br => {
      const a = br.kind === "raw" ? (d.solo.earned_xsl || 0) : (d.solo.xsl_per_gh || 0);
      const b = br.kind === "raw" ? (d.pool.earned_xsl || 0) : (d.pool.xsl_per_gh || 0);
      const mx = Math.max(a, b, 1e-9);
      br.tracks[0].fill.style.width = Math.max(0, Math.min(100, (a / mx) * 100)) + "%";
      br.tracks[1].fill.style.width = Math.max(0, Math.min(100, (b / mx) * 100)) + "%";
      const unit = br.kind === "raw" ? " XSL" : " XSL/GH";
      br.tracks[0].txt.textContent = "Solo " + a.toFixed(br.kind === "raw" ? 4 : 2) + unit;
      br.tracks[1].txt.textContent = "Pool " + b.toFixed(br.kind === "raw" ? 4 : 2) + unit;
    });
    const p = d.pool, o = d.other_pool || {};
    const notes = [
      "Pool ledger lifetime (scruple.eu): paid " + (p.lifetime_paid_xsl !== null && p.lifetime_paid_xsl !== undefined ? Number(p.lifetime_paid_xsl).toFixed(4) : "—") + " XSL · unpaid " + (p.lifetime_pending_xsl !== null && p.lifetime_pending_xsl !== undefined ? Number(p.lifetime_pending_xsl).toFixed(4) : "—") + " XSL · pool fee " + ((p.fee_bps || 0) / 100) + "%."
    ];
    if (o.work_gh && o.work_gh > 0) notes.push("Other pools work measured: " + Number(o.work_gh).toFixed(3) + " GH over " + fmtVsHrs(o.active_secs) + " (pool API returns 0 paid/pending fields, so excluded from pool efficiency).");
    notes.push("Solo rewards counted from on-chain coinbase outputs paid to tracked wallets (excludes any early solo block paid to an exchange address). Gaps in logging never count as work.");
    $("vsFootnote").textContent = notes.join(" ");
  };

  document.querySelectorAll("#vsTabs button").forEach(btn => {
    btn.addEventListener("click", () => {
      const nh = btn.getAttribute("data-vh") || "168";
      if (nh === vsHours) return;
      vsHours = nh;
      document.querySelectorAll("#vsTabs button").forEach(x => x.classList.toggle("on", x === btn));
      $("vsHeadline").textContent = "Computing window…";
      fetchVersus();
    });
  });

  fetchVersus();
  setInterval(() => {
    if (!document.hidden && !$("pageMining").classList.contains("hidden")) fetchVersus();
  }, 60000);
}

async function fetchVersus() {
  if (vsInflight) return;
  vsInflight = true;
  const seq = ++vsSeq;
  try {
    const q = "api/v1/versus?hours=" + encodeURIComponent(vsHours);
    const r = await fetch(q, {credentials: "same-origin", cache: "no-store"});
    if (!r.ok || seq !== vsSeq) return;
    const j = await r.json();
    if (seq !== vsSeq) return;
    vsData = j;
    if (window._renderVersus) window._renderVersus();
  } catch (_) {} finally {
    vsInflight = false;
  }
}

async function boot() {
  try {
    const res = await fetch("api/v1/auth/status", {credentials: "same-origin"});
    authStatus = await res.json();
    updateKeyChip(authStatus);
    const tgt = authStatus.deploy_target || "local";
    $("footInfo").textContent = authStatus.auth_required
      ? ("Nostr auth · " + tgt + " · watch-only")
      : "Local · watch-only";
    $("loginTabs").classList.toggle("hidden", !authStatus.nip46_enabled);
    if (!authStatus.auth_required || authStatus.authenticated) {
      $("gate").classList.add("hidden");
      $("logoutBtn").classList.toggle("hidden", !authStatus.auth_required);
      startPolling();
  initVersusPanel();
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
