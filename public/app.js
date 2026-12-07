let allIndicators = [];
let filteredIndicators = [];
let currentPage = 1;
const PAGE_SIZE = 50;
let sevChart = null;
let malwareChart = null;

async function loadData() {
  const tbody = document.getElementById("table-body");
  try {
    const res = await fetch("./data/indicators.json");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    allIndicators = Array.isArray(payload.indicators) ? payload.indicators : [];

    document.getElementById("meta").textContent =
      `Last Feed Sync (UTC): ${payload.updated_at || "unknown"} | Total Ingested: ${allIndicators.length.toLocaleString()}`;

    populateTypeDropdown();
    applyFilters();
  } catch (err) {
    document.getElementById("meta").textContent = "Feed load error";
    tbody.innerHTML = `<tr><td colspan="7" class="state-box" style="color:#fca5a5;">
      Failed to load <code>public/data/indicators.json</code> (${escapeHtml(err.message)}). Run <code>python collector/fetch_feeds.py</code> first.
    </td></tr>`;
  }
}

function populateTypeDropdown() {
  const select = document.getElementById("filter-type");
  const types = [...new Set(allIndicators.map((i) => i.type))].sort();
  types.forEach((t) => {
    const opt = document.createElement("option");
    opt.value = t;
    opt.textContent = t;
    select.appendChild(opt);
  });
}

function applyFilters() {
  const q = document.getElementById("search").value.trim().toLowerCase();
  const type = document.getElementById("filter-type").value;
  const src = document.getElementById("filter-source").value;
  const sev = document.getElementById("filter-severity").value;

  filteredIndicators = allIndicators.filter((item) => {
    const matchType = type === "all" || item.type === type;
    const matchSrc = src === "all" || item.source === src;
    const matchSev = sev === "all" || item.severity === sev;
    const haystack = `${item.defanged} ${item.value} ${item.type} ${item.malware} ${(item.tags || []).join(" ")}`.toLowerCase();
    const matchQ = !q || haystack.includes(q);
    return matchType && matchSrc && matchSev && matchQ;
  });

  currentPage = 1;
  renderKpis();
  renderCharts();
  renderTable();
}

function resetFilters() {
  document.getElementById("search").value = "";
  document.getElementById("filter-type").value = "all";
  document.getElementById("filter-source").value = "all";
  document.getElementById("filter-severity").value = "all";
  applyFilters();
}

function renderKpis() {
  document.getElementById("kpi-total").textContent = filteredIndicators.length.toLocaleString();
  document.getElementById("kpi-crit").textContent =
    filteredIndicators.filter((i) => i.severity === "critical").length.toLocaleString();
  document.getElementById("kpi-high").textContent =
    filteredIndicators.filter((i) => i.severity === "high").length.toLocaleString();

  const counts = {};
  filteredIndicators.forEach((i) => {
    const m = i.malware || "Unknown";
    if (!m.toLowerCase().startsWith("unknown")) counts[m] = (counts[m] || 0) + 1;
  });
  const top = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
  document.getElementById("kpi-top-malware").textContent = top ? `${top[0]} (${top[1]})` : "Mixed / Unclassified";
}

function renderCharts() {
  const crit = filteredIndicators.filter((i) => i.severity === "critical").length;
  const high = filteredIndicators.filter((i) => i.severity === "high").length;
  const med = filteredIndicators.filter((i) => i.severity === "medium").length;

  if (sevChart) sevChart.destroy();
  sevChart = new Chart(document.getElementById("sevChart"), {
    type: "doughnut",
    data: {
      labels: ["Critical", "High", "Medium"],
      datasets: [{
        data: [crit, high, med],
        backgroundColor: ["#ef4444", "#f97316", "#eab308"],
        borderWidth: 0
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "right", labels: { color: "#d1d5db" } } }
    }
  });

  const malwareCounts = {};
  filteredIndicators.forEach((i) => {
    const name = i.malware || "Unknown";
    if (!name.toLowerCase().startsWith("unknown")) {
      malwareCounts[name] = (malwareCounts[name] || 0) + 1;
    }
  });
  const topMalware = Object.entries(malwareCounts).sort((a, b) => b[1] - a[1]).slice(0, 6);

  if (malwareChart) malwareChart.destroy();
  malwareChart = new Chart(document.getElementById("malwareChart"), {
    type: "bar",
    data: {
      labels: topMalware.map((m) => m[0]),
      datasets: [{
        label: "Indicators",
        data: topMalware.map((m) => m[1]),
        backgroundColor: "#3b82f6",
        borderRadius: 6
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#9ca3af" }, grid: { display: false } },
        y: { ticks: { color: "#9ca3af" }, grid: { color: "#1f2937" } }
      }
    }
  });
}

function renderTable() {
  const tbody = document.getElementById("table-body");
  tbody.innerHTML = "";

  const total = filteredIndicators.length;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  if (currentPage > totalPages) currentPage = totalPages;

  const start = (currentPage - 1) * PAGE_SIZE;
  const slice = filteredIndicators.slice(start, start + PAGE_SIZE);

  document.getElementById("results-summary").textContent =
    total === 0
      ? "Showing 0 matching indicators"
      : `Showing ${start + 1}–${start + slice.length} of ${total.toLocaleString()} matching indicators`;

  document.getElementById("page-info").textContent = `Page ${currentPage} of ${totalPages}`;
  document.getElementById("prev-page").disabled = currentPage <= 1;
  document.getElementById("next-page").disabled = currentPage >= totalPages;

  if (slice.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="state-box">No indicators match your current filters. Click <strong>Reset Filters</strong> to restore all records.</td></tr>`;
    return;
  }

  slice.forEach((item) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><code>${escapeHtml(item.defanged)}</code></td>
      <td>${escapeHtml(item.type)}</td>
      <td>${escapeHtml(item.source)}</td>
      <td>${escapeHtml(item.malware)}</td>
      <td>${Number(item.confidence || 0)}%</td>
      <td><span class="badge sev-${escapeAttr(item.severity)}">${escapeHtml(item.severity)}</span></td>
      <td><button type="button" class="secondary copy-btn">Copy Safe</button></td>
    `;

    tr.querySelector(".copy-btn").addEventListener("click", async (e) => {
      e.stopPropagation();
      await navigator.clipboard.writeText(item.defanged);
      e.target.textContent = "Copied!";
      setTimeout(() => (e.target.textContent = "Copy Safe"), 1200);
    });

    tr.addEventListener("click", () => openDrawer(item));
    tbody.appendChild(tr);
  });
}

function openDrawer(item) {
  const tagsHtml = (item.tags && item.tags.length)
    ? item.tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")
    : `<span style="color:var(--muted); font-size:12px;">No tags reported</span>`;

  const siemRule = `index=proxy OR index=dns query="*${item.value}*" | stats count by src_ip, dest, user`;

  document.getElementById("drawer-content").innerHTML = `
    <div class="detail-block">
      <div class="detail-label">Defanged Indicator (Safe Default)</div>
      <code>${escapeHtml(item.defanged)}</code>
    </div>
    <div class="detail-block">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <div class="detail-label" style="margin:0;">Raw Active IoC</div>
        <button type="button" id="toggle-raw-btn" class="secondary" style="padding:4px 8px; font-size:11px;">Reveal Raw</button>
      </div>
      <code id="raw-ioc-display" style="display:none; margin-top:6px; color:#fca5a5;">${escapeHtml(item.value)}</code>
      <div class="warn-box">Hidden by default to prevent accidental navigation to active malware infrastructure.</div>
    </div>
    <div class="detail-block">
      <div class="detail-label">Malware & Classification</div>
      <div><strong>${escapeHtml(item.malware)}</strong> (${escapeHtml(item.type)})</div>
      <div style="margin-top:6px; font-size:13px; color:var(--muted);">
        Source: ${escapeHtml(item.source)} • Confidence: ${item.confidence}% • First Seen: ${escapeHtml(item.first_seen || "N/A")}
      </div>
    </div>
    <div class="detail-block">
      <div class="detail-label">Threat Tags</div>
      <div style="margin-top:4px;">${tagsHtml}</div>
    </div>
    <div class="detail-block">
      <div class="detail-label">SIEM Hunting Query (Splunk SPL)</div>
      <pre>${escapeHtml(siemRule)}</pre>
    </div>
    <button type="button" id="copy-raw-btn" style="width:100%; background:#dc2626;">Copy Raw Active IoC</button>
  `;

  document.getElementById("toggle-raw-btn").addEventListener("click", (e) => {
    const codeEl = document.getElementById("raw-ioc-display");
    const hidden = codeEl.style.display === "none";
    codeEl.style.display = hidden ? "block" : "none";
    e.target.textContent = hidden ? "Hide Raw" : "Reveal Raw";
  });

  document.getElementById("copy-raw-btn").addEventListener("click", async (e) => {
    await navigator.clipboard.writeText(item.value);
    e.target.textContent = "Raw IoC Copied to Clipboard";
  });

  document.getElementById("backdrop").style.display = "block";
  document.getElementById("drawer").classList.add("open");
}

function closeDrawer() {
  document.getElementById("backdrop").style.display = "none";
  document.getElementById("drawer").classList.remove("open");
}

function exportCsv() {
  const headers = ["id", "type", "defanged", "source", "malware", "severity", "confidence", "first_seen"];
  const lines = [headers.join(",")];
  filteredIndicators.forEach((row) => {
    const vals = headers.map((h) => `"${String(row[h] ?? "").replace(/"/g, '""')}"`);
    lines.push(vals.join(","));
  });
  downloadFile(lines.join("\n"), "threatpulse-indicators.csv", "text/csv;charset=utf-8;");
}

function exportStix() {
  const bundle = {
    type: "bundle",
    id: `bundle--${crypto.randomUUID()}`,
    objects: filteredIndicators.slice(0, 500).map((item) => ({
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${crypto.randomUUID()}`,
      created: new Date().toISOString(),
      modified: new Date().toISOString(),
      name: `${item.malware} (${item.type})`,
      pattern: `[${item.type}:value = '${item.value.replace(/'/g, "\\'")}']`,
      pattern_type: "stix",
      valid_from: new Date().toISOString(),
      confidence: item.confidence || 50,
      labels: item.tags || []
    }))
  };
  downloadFile(JSON.stringify(bundle, null, 2), "threatpulse-stix21.json", "application/json");
}

function downloadFile(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function escapeAttr(str) {
  return escapeHtml(str).replace(/'/g, "&#39;");
}

document.getElementById("search").addEventListener("input", applyFilters);
document.getElementById("filter-type").addEventListener("change", applyFilters);
document.getElementById("filter-source").addEventListener("change", applyFilters);
document.getElementById("filter-severity").addEventListener("change", applyFilters);
document.getElementById("reset-filters").addEventListener("click", resetFilters);
document.getElementById("export-csv").addEventListener("click", exportCsv);
document.getElementById("export-stix").addEventListener("click", exportStix);
document.getElementById("close-drawer").addEventListener("click", closeDrawer);
document.getElementById("backdrop").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeDrawer();
});
document.getElementById("prev-page").addEventListener("click", () => {
  if (currentPage > 1) {
    currentPage--;
    renderTable();
  }
});
document.getElementById("next-page").addEventListener("click", () => {
  const totalPages = Math.ceil(filteredIndicators.length / PAGE_SIZE);
  if (currentPage < totalPages) {
    currentPage++;
    renderTable();
  }
});

loadData();