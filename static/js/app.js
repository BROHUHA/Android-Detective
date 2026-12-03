const tabs = document.querySelectorAll(".tab-btn");
const panels = document.querySelectorAll(".panel");
tabs.forEach(btn => {
  btn.addEventListener("click", () => {
    tabs.forEach(b => b.classList.remove("active"));
    panels.forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

document.getElementById("jump-scan").addEventListener("click", () => {
  tabs[0].click();
  document.getElementById("apk-input").click();
});

let allPermissions = [];
const selectedPermissions = new Set();

function animateNumberLock(el, finalText, durationMs = 750) {
  if (!el) return;
  if (el._lockTimer) cancelAnimationFrame(el._lockTimer);

  const chars = finalText.split("");
  const digitIndices = [];
  chars.forEach((ch, idx) => {
    if (/\d/.test(ch)) digitIndices.push(idx);
  });

  if (!digitIndices.length) {
    el.textContent = finalText;
    return;
  }

  const start = performance.now();
  function frame(now) {
    const elapsed = now - start;
    const progress = Math.min(1, elapsed / durationMs);

    const out = chars.map((ch, idx) => {
      if (!/\d/.test(ch)) return ch;
      const order = digitIndices.indexOf(idx);
      const lockAt = 0.45 + (order / Math.max(1, digitIndices.length)) * 0.55;
      if (progress >= lockAt) return ch;
      return String(Math.floor((elapsed / 42 + order * 3 + Math.random() * 10) % 10));
    });

    el.textContent = out.join("");
    if (progress < 1) {
      el._lockTimer = requestAnimationFrame(frame);
    } else {
      el.textContent = finalText;
      el._lockTimer = null;
    }
  }
  el._lockTimer = requestAnimationFrame(frame);
}

async function loadModelInfo() {
  const res = await fetch("/api/model-info");
  const data = await res.json();
  document.getElementById("model-status").innerHTML =
    `<span class="dot"></span><span>5-model ai stack ready · rf + xgb + lgbm + isolationforest + smali</span>`;
  animateNumberLock(document.getElementById("stat-acc"), (data.accuracy * 100).toFixed(1) + "%", 700);
  animateNumberLock(document.getElementById("stat-prec"), (data.precision * 100).toFixed(1) + "%", 820);
  animateNumberLock(document.getElementById("stat-rec"), (data.recall * 100).toFixed(1) + "%", 940);
  animateNumberLock(document.getElementById("stat-f1"), (data.f_measure * 100).toFixed(1) + "%", 1060);

  allPermissions = data.permissions;
  renderPermissionPicker("");
  renderBenchmarks(data.ensemble_benchmarks);
  renderInsights(data.top_features);
  runSimulation();
}

function renderBenchmarks(bm) {
  const srcEl = document.getElementById("benchmark-source");
  const gridEl = document.getElementById("benchmark-grid");
  if (!bm || !bm.models || !srcEl || !gridEl) return;
  srcEl.textContent = bm.source || "";
  gridEl.innerHTML = Object.entries(bm.models).map(([name, m]) => `
    <div class="ens-card">
      <div class="ens-name">${name}</div>
      <div class="ens-val">${(m.accuracy * 100).toFixed(1)}% Acc</div>
      <div class="ens-sub">F1: ${(m.f1 * 100).toFixed(1)}% · AUC: ${m.roc_auc.toFixed(3)}</div>
    </div>
  `).join("");
}

function renderInsights(features) {
  const maxW = features.length ? features[0].weight : 1;
  const container = document.getElementById("insights-list");
  container.innerHTML = features.map(f => {
    const pct = ((f.weight / maxW) * 100).toFixed(1);
    return `
      <div class="feature-row">
        <div class="feature-name" title="${f.name}">${f.name}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%; background: var(--red);"></div></div>
        <div style="text-align:right; color: var(--cream-dim); font-variant-numeric: tabular-nums;">${(f.weight * 100).toFixed(2)}%</div>
      </div>
    `;
  }).join("");
}

// APK Scanner
const dropzone = document.getElementById("dropzone");
const apkInput = document.getElementById("apk-input");
const scanBtn = document.getElementById("scan-btn");
const selectedFileEl = document.getElementById("selected-file");
const scanError = document.getElementById("scan-error");
let currentFile = null;

function showAppIcon(dataUrl) {
  const badge = document.getElementById("apk-badge");
  const iconImg = document.getElementById("apk-icon-img");
  const badgeText = document.getElementById("apk-badge-text");
  if (!iconImg || !badgeText) return;
  if (dataUrl) {
    iconImg.src = dataUrl;
    iconImg.classList.remove("hidden");
    badgeText.classList.add("hidden");
    if (badge) badge.classList.add("has-icon");
  } else {
    iconImg.classList.add("hidden");
    iconImg.removeAttribute("src");
    badgeText.classList.remove("hidden");
    if (badge) badge.classList.remove("has-icon");
  }
}

async function previewApkIcon(file) {
  const form = new FormData();
  form.append("file", file);
  try {
    const res = await fetch("/api/icon", { method: "POST", body: form });
    if (!res.ok) return;
    const data = await res.json();
    if (currentFile === file && data.app_icon) {
      showAppIcon(data.app_icon);
    }
  } catch (_) {
    // Ignore icon preview errors
  }
}

function setFile(file) {
  currentFile = file;
  showAppIcon(null);
  if (file) {
    selectedFileEl.textContent = `${file.name} (${(file.size / 1024 / 1024).toFixed(2)} MB)`;
    scanBtn.disabled = false;
    previewApkIcon(file);
  } else {
    selectedFileEl.textContent = "no file selected";
    scanBtn.disabled = true;
  }
  scanError.classList.add("hidden");
}

dropzone.addEventListener("click", () => apkInput.click());
apkInput.addEventListener("change", e => setFile(e.target.files[0]));
dropzone.addEventListener("dragover", e => { e.preventDefault(); dropzone.classList.add("dragover"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", e => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files.length) setFile(e.dataTransfer.files[0]);
});

scanBtn.addEventListener("click", async () => {
  if (!currentFile) return;
  scanBtn.disabled = true;
  scanBtn.textContent = "Analyzing...";
  dropzone.classList.add("scanning");
  scanError.classList.add("hidden");

  const form = new FormData();
  form.append("file", currentFile);
  try {
    const res = await fetch("/api/scan", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Scan failed");
    renderScanResult(data);
  } catch (err) {
    scanError.textContent = err.message;
    scanError.classList.remove("hidden");
  } finally {
    dropzone.classList.remove("scanning");
    scanBtn.disabled = false;
    scanBtn.textContent = "Analyze APK";
  }
});

let lastScanData = null;

function categorizePermissions(perms) {
  const groups = {
    "SMS & Telephony": [],
    "Location & Tracking": [],
    "Camera & Audio": [],
    "Storage & Media": [],
    "System & Persistence": [],
    "Network & Accounts": []
  };
  perms.forEach(p => {
    const u = p.toUpperCase();
    if (/SMS|MMS|CALL|PHONE|TELEPHONY|SIM/.test(u)) groups["SMS & Telephony"].push(p);
    else if (/LOCATION|GPS|COARSE|FINE|BLUETOOTH|WIFI_STATE/.test(u)) groups["Location & Tracking"].push(p);
    else if (/CAMERA|RECORD_AUDIO|MICROPHONE|CAPTURE/.test(u)) groups["Camera & Audio"].push(p);
    else if (/STORAGE|MEDIA|EXTERNAL|READ_CONTACTS|WRITE_CONTACTS/.test(u)) groups["Storage & Media"].push(p);
    else if (/BOOT|ALERT_WINDOW|DEVICE_ADMIN|ACCESSIBILITY|WAKE_LOCK|GET_TASKS|INSTALL|KILL|PACKAGE/.test(u)) groups["System & Persistence"].push(p);
    else if (/INTERNET|NETWORK|ACCOUNT|CREDENTIALS|NFC/.test(u)) groups["Network & Accounts"].push(p);
  });
  return groups;
}

document.getElementById("export-json-btn").addEventListener("click", () => {
  if (!lastScanData) return;
  const clone = { ...lastScanData };
  if (clone.static_analysis) {
    clone.static_analysis = { ...clone.static_analysis, app_icon: clone.static_analysis.app_icon ? "[embedded]" : null };
  }
  const blob = new Blob([JSON.stringify(clone, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${(lastScanData.filename || "apk_report").replace(/\.apk$/i, "")}_report.json`;
  a.click();
});

function renderScanResult(data) {
  lastScanData = data;
  const emptyState = document.getElementById("scanner-empty-state");
  if (emptyState) emptyState.classList.add("hidden");
  const card = document.getElementById("scan-result-card");
  card.classList.remove("hidden", "reveal-card");
  void card.offsetWidth;
  card.classList.add("reveal-card");

  const malPct = (data.malware_probability * 100).toFixed(1);
  const benPct = (data.benign_probability * 100).toFixed(1);
  const confPctText = (data.is_malware ? malPct : benPct) + "%";
  const verdictEl = document.getElementById("scan-verdict");
  verdictEl.className = "verdict " + (data.is_malware ? "danger" : "safe");
  verdictEl.innerHTML = `
    <div>
      <div class="verdict-title">${data.is_malware ? "Malware Detected" : "Benign Application"}</div>
      <div class="verdict-sub">${data.filename} · ${data.permissions_count} permissions analyzed</div>
    </div>
    <div class="prob-box">
      <div class="prob-row">
        <span>${data.is_malware ? "Malware Confidence" : "Benign Confidence"}</span>
        <span id="scan-conf-pct">0.0%</span>
      </div>
      <div class="bar-track">
        <div class="bar-fill" style="width:${data.is_malware ? malPct : benPct}%; background:${data.is_malware ? "var(--red-bright)" : "var(--safe)"};"></div>
      </div>
    </div>
  `;
  animateNumberLock(document.getElementById("scan-conf-pct"), confPctText, 780);

  const m = data.metadata || {};
  const metaItems = [
    ["Package", m.package || "—"],
    ["App Name", m.package_name || "—"],
    ["Version", m.android_version_name || m.android_version_code || "—"],
    ["SDK (Min / Target)", `${m.min_sdk_version || "—"} / ${m.target_sdk_version || "—"}`],
    ["Components (Act / Svc / Rcv)", `${m.activities_count ?? 0} / ${m.services_count ?? 0} / ${m.receivers_count ?? 0}`],
    ["Total Permissions", data.permissions_count]
  ];
  document.getElementById("scan-meta").innerHTML = metaItems.map(([k, v]) => `
    <div class="meta-item"><div class="meta-k">${k}</div><div class="meta-v">${v}</div></div>
  `).join("");

  const ens = data.ensemble || {};
  const ensCards = (ens.models || []).map(m => `
    <div class="ens-card">
      <div class="ens-name">${m.name}</div>
      <div class="ens-val" style="color:${m.is_malware ? "#fca5a5" : "#86efac"};">
        ${m.is_malware ? "Malware" : "Benign"} (${(m.malware_probability * 100).toFixed(1)}%)
      </div>
      <div class="ens-sub">Supervised Classifier</div>
    </div>
  `);
  if (ens.ensemble_probability !== undefined) {
    ensCards.push(`
      <div class="ens-card">
        <div class="ens-name">Soft Vote Ensemble</div>
        <div class="ens-val" style="color:${ens.ensemble_is_malware ? "#fca5a5" : "#86efac"};">
          ${(ens.ensemble_probability * 100).toFixed(1)}% Risk
        </div>
        <div class="ens-sub">Model Agreement: ${ens.agreement || "—"}</div>
      </div>
    `);
  }
  if (ens.anomaly) {
    ensCards.push(`
      <div class="ens-card">
        <div class="ens-name">IsolationForest (Zero-Day)</div>
        <div class="ens-val" style="color:${ens.anomaly.is_anomaly ? "#fcd34d" : "#86efac"};">
          ${ens.anomaly.is_anomaly ? "Outlier" : "Normal"}
        </div>
        <div class="ens-sub">${ens.anomaly.label}</div>
      </div>
    `);
  }
  document.getElementById("scan-ensemble").innerHTML = ensCards.join("");

  const xai = data.xai || {};
  document.getElementById("scan-xai-summary").textContent = xai.ai_summary || "";
  const renderDriverRows = (list, isRisk) => {
    if (!list || !list.length) {
      return `<span style="color:var(--cream-dim); font-size:0.8rem;">None</span>`;
    }
    const maxAbs = Math.max(...list.map(d => Math.abs(d.contribution)), 0.01);
    return list.map(d => {
      const pct = ((Math.abs(d.contribution) / maxAbs) * 100).toFixed(1);
      const valPct = (d.contribution * 100).toFixed(1);
      const sign = d.contribution > 0 ? "+" : "";
      const label = d.feature.replace("android.permission.", "");
      return `
        <div class="xai-row">
          <div class="xai-feat" title="${d.feature} (value: ${d.value})">${label}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%; background:${isRisk ? "var(--red-bright)" : "var(--safe)"};"></div></div>
          <div style="text-align:right; color:${isRisk ? "#fca5a5" : "#86efac"}; font-variant-numeric:tabular-nums;">${sign}${valPct}%</div>
        </div>
      `;
    }).join("");
  };
  document.getElementById("scan-xai-risk").innerHTML = renderDriverRows(xai.top_risk_drivers, true);
  document.getElementById("scan-xai-safe").innerHTML = renderDriverRows(xai.top_safe_drivers, false);

  const allPermNames = [
    ...(data.known_permissions || []).map(p => p.name),
    ...(data.custom_permissions || [])
  ];
  const groups = categorizePermissions(allPermNames);
  document.getElementById("perm-categories").innerHTML = Object.entries(groups).map(([cat, list]) => `
    <div class="cat-card">
      <div class="cat-head">
        <span>${cat}</span>
        <span class="cat-count">${list.length}</span>
      </div>
      <div style="font-size:0.76rem; color:var(--cream-dim);">
        ${list.length ? list.slice(0, 3).map(n => n.replace("android.permission.", "")).join(", ") + (list.length > 3 ? ` +${list.length - 3}` : "") : "None"}
      </div>
    </div>
  `).join("");

  document.getElementById("known-count").textContent = data.known_permissions.length;
  document.getElementById("known-perms").innerHTML = data.known_permissions.length
    ? data.known_permissions.map(p =>
        `<span class="perm-chip ${p.weight > 0.01 ? "weighted" : ""}" title="Importance: ${(p.weight * 100).toFixed(2)}%">${p.name}</span>`
      ).join("")
    : `<span style="color:var(--cream-dim); font-size:0.86rem;">None</span>`;

  document.getElementById("custom-count").textContent = data.custom_permissions.length;
  document.getElementById("custom-perms").innerHTML = data.custom_permissions.length
    ? data.custom_permissions.map(p => `<span class="perm-chip">${p}</span>`).join("")
    : `<span style="color:var(--cream-dim); font-size:0.86rem;">None</span>`;

  const st = data.static_analysis || {};
  const iconImg = document.getElementById("apk-icon-img");
  const badgeText = document.getElementById("apk-badge-text");
  if (iconImg && badgeText && st.app_icon) {
    iconImg.src = st.app_icon;
    iconImg.classList.remove("hidden");
    badgeText.classList.add("hidden");
  }
  const arch = st.archive_stats || {};
  const ratio = arch.uncompressed_bytes
    ? ((1 - (arch.compressed_bytes / arch.uncompressed_bytes)) * 100).toFixed(1) + "%"
    : "—";
  document.getElementById("hash-box").innerHTML = `
    <div><strong>SHA-256:</strong> ${st.sha256 || "—"}</div>
    <div><strong>MD5:</strong> ${st.md5 || "—"}</div>
    <div><strong>Archive:</strong> ${arch.total_entries ?? 0} entries · ${((arch.uncompressed_bytes || 0) / 1024 / 1024).toFixed(2)} MB uncompressed · ${ratio} compression · ${(st.native_arches || []).join(", ") || "no native ABI"}</div>
  `;

  const flags = data.security_flags || {};
  const staticMeta = [
    ["DEX Files / Strings", `${(st.dex_files || []).length} / ${(st.dex_strings_count || 0).toLocaleString()}`],
    ["Debuggable", flags.debuggable ? "True (Risk)" : "False"],
    ["Allow Backup", flags.allow_backup ? "True" : "False"],
    ["Cleartext Traffic", flags.uses_cleartext_traffic === null || flags.uses_cleartext_traffic === undefined ? "Default" : (flags.uses_cleartext_traffic ? "True (Risk)" : "False")],
    ["Signing Certs", (st.cert_files || []).length],
    ["Assets Files", arch.assets_count ?? 0]
  ];
  document.getElementById("static-meta").innerHTML = staticMeta.map(([k, v]) => `
    <div class="meta-item"><div class="meta-k">${k}</div><div class="meta-v">${v}</div></div>
  `).join("");

  const suspAssets = arch.suspicious_assets || [];
  const suspWrap = document.getElementById("suspicious-assets-wrap");
  if (suspAssets.length) {
    suspWrap.classList.remove("hidden");
    document.getElementById("assets-alert-count").textContent = suspAssets.length;
    document.getElementById("suspicious-assets").innerHTML = suspAssets.map(a => `<span class="perm-chip sev-high">${a}</span>`).join("");
  } else {
    suspWrap.classList.add("hidden");
  }

  const sm = data.smali_analysis || {};
  const smProb = ((sm.payload_probability || 0) * 100).toFixed(1);
  const topOps = (sm.opcode_distribution || []).slice(0, 4).map(o => `${o.opcode}: ${o.count}`).join(" · ") || "No opcodes decoded";
  document.getElementById("smali-summary-grid").innerHTML = `
    <div class="ens-card">
      <div class="ens-name">Smali Payload ML</div>
      <div class="ens-val" style="color:${sm.is_malicious_payload ? "#fca5a5" : "#86efac"};">
        ${sm.verdict || "Clean Bytecode"} (${smProb}%)
      </div>
      <div class="ens-sub">TF-IDF + RandomForest</div>
    </div>
    <div class="ens-card">
      <div class="ens-name">Dalvik Scope</div>
      <div class="ens-val">${(sm.total_classes || 0).toLocaleString()} Classes</div>
      <div class="ens-sub">${(sm.total_methods || 0).toLocaleString()} Methods · ${(sm.total_opcodes || 0).toLocaleString()} Opcodes</div>
    </div>
    <div class="ens-card">
      <div class="ens-name">Top Dalvik Opcodes</div>
      <div class="ens-val" style="font-size:0.86rem; font-weight:600; margin-top:6px;">${topOps}</div>
    </div>
  `;
  const smApis = sm.matched_smali_apis || [];
  document.getElementById("smali-apis-list").innerHTML = smApis.length
    ? smApis.map(a => `<span class="perm-chip sev-${a.severity}" title="${a.label}">${a.signature}</span>`).join("")
    : `<span style="color:var(--cream-dim); font-size:0.84rem;">No sensitive Smali method invocations detected.</span>`;

  const apis = st.suspicious_apis || [];
  document.getElementById("api-count").textContent = apis.length;
  document.getElementById("static-apis").innerHTML = apis.length
    ? apis.map(a => `
        <div class="api-card">
          <div class="api-card-head">
            <strong>${a.label}</strong>
            <span class="badge badge-${a.severity}">${a.severity}</span>
          </div>
          <div class="perm-list" style="margin-top:0;">
            ${a.matched_patterns.map(pat => `<span class="perm-chip sev-${a.severity}">${pat}</span>`).join("")}
          </div>
        </div>
      `).join("")
    : `<span style="color:var(--cream-dim); font-size:0.86rem;">No suspicious DEX API patterns detected.</span>`;

  const netItems = [...(st.urls || []), ...(st.ips || [])];
  document.getElementById("net-count").textContent = netItems.length;
  document.getElementById("static-net").innerHTML = netItems.length
    ? netItems.map(u => `<span class="perm-chip">${u}</span>`).join("")
    : `<span style="color:var(--cream-dim); font-size:0.86rem;">None detected</span>`;

  const nativeAndActions = [...(st.native_libs || []), ...(data.intent_actions || [])];
  document.getElementById("native-count").textContent = nativeAndActions.length;
  document.getElementById("static-native").innerHTML = nativeAndActions.length
    ? nativeAndActions.map(item => `<span class="perm-chip">${item}</span>`).join("")
    : `<span style="color:var(--cream-dim); font-size:0.86rem;">None detected</span>`;
}

// Permission Simulator
const permPicker = document.getElementById("perm-picker");
const permSearch = document.getElementById("perm-search");
const customPermInput = document.getElementById("custom-perm-input");

function renderPermissionPicker(filter) {
  const q = filter.trim().toLowerCase();
  const filtered = q ? allPermissions.filter(p => p.toLowerCase().includes(q)) : allPermissions;
  permPicker.innerHTML = filtered.map(p => `
    <label class="perm-option">
      <input type="checkbox" value="${p}" ${selectedPermissions.has(p) ? "checked" : ""} />
      <span>${p}</span>
    </label>
  `).join("");

  permPicker.querySelectorAll("input[type=checkbox]").forEach(cb => {
    cb.addEventListener("change", () => {
      if (cb.checked) selectedPermissions.add(cb.value);
      else selectedPermissions.delete(cb.value);
      runSimulation();
    });
  });
}

permSearch.addEventListener("input", e => renderPermissionPicker(e.target.value));
customPermInput.addEventListener("input", () => runSimulation());

document.getElementById("preset-benign").addEventListener("click", () => {
  selectedPermissions.clear();
  ["android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.ACCESS_FINE_LOCATION"]
    .forEach(p => { if (allPermissions.includes(p)) selectedPermissions.add(p); });
  customPermInput.value = "";
  renderPermissionPicker(permSearch.value);
  runSimulation();
});

document.getElementById("preset-malware").addEventListener("click", () => {
  selectedPermissions.clear();
  [
    "android.permission.WRITE_SMS",
    "android.permission.READ_SMS",
    "android.permission.INTERNET",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.GET_TASKS",
    "android.permission.WAKE_LOCK"
  ].forEach(p => { if (allPermissions.includes(p)) selectedPermissions.add(p); });
  customPermInput.value = "com.evil.C2_COMMAND, com.evil.STEAL_DATA";
  renderPermissionPicker(permSearch.value);
  runSimulation();
});

document.getElementById("preset-clear").addEventListener("click", () => {
  selectedPermissions.clear();
  customPermInput.value = "";
  renderPermissionPicker(permSearch.value);
  runSimulation();
});

async function runSimulation() {
  const custom = customPermInput.value.split(",").map(s => s.trim()).filter(Boolean);
  const combined = [...selectedPermissions, ...custom];
  const res = await fetch("/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ permissions: combined })
  });
  const data = await res.json();

  const malPct = (data.malware_probability * 100).toFixed(1);
  const verdict = document.getElementById("sim-verdict");
  verdict.className = "verdict " + (data.is_malware ? "danger" : "safe");
  document.getElementById("sim-title").textContent = data.is_malware ? "Malware" : "Benign";
  document.getElementById("sim-sub").textContent =
    `${data.num_of_permissions} permissions (${data.other_permission_count} custom/other)`;
  animateNumberLock(document.getElementById("sim-mal-pct"), malPct + "%", 520);
  const bar = document.getElementById("sim-mal-bar");
  bar.style.width = malPct + "%";
  bar.style.background = data.is_malware ? "var(--red-bright)" : "var(--safe)";

  document.getElementById("sim-active-count").textContent = combined.length;
  document.getElementById("sim-active-list").innerHTML = combined.length
    ? combined.map(p => `<span class="perm-chip">${p}</span>`).join("")
    : `<span style="color:var(--cream-dim); font-size:0.86rem;">None selected</span>`;
}

function fitWordmark() {
  const hero = document.querySelector(".hero");
  const wordmark = document.querySelector(".hero-wordmark");
  if (!hero || !wordmark) return;
  wordmark.style.fontSize = "100px";
  const targetWidth = hero.clientWidth;
  const currentWidth = wordmark.getBoundingClientRect().width;
  if (currentWidth > 0) {
    wordmark.style.fontSize = `${(100 * targetWidth) / currentWidth}px`;
  }
}

window.addEventListener("resize", fitWordmark);
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(fitWordmark);
}
fitWordmark();

loadModelInfo();
