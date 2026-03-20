/* ShieldGuard — Dashboard Logic */

import {
  getStats,
  getSettings,
  updateSettings,
  resetStats,
  getScanHistory,
  clearScanHistory,
  getBlockedSites,
  clearBlockedSites,
  getUserWhitelist,
  addToWhitelist,
  removeFromWhitelist,
  importWhitelist,
  getUserBlacklist,
  addToBlacklist,
  removeFromBlacklist,
  importBlacklist,
  getRecentActivity,
  exportAllData,
  clearAllData,
} from "../shared/storage.js";

// ===== Routing =====
const pages = [
  "dashboard",
  "history",
  "blocked",
  "whitelist",
  "blacklist",
  "settings",
  "about",
];

function navigateTo(page) {
  pages.forEach((p) => {
    const el = document.getElementById(`page-${p}`);
    if (el) el.classList.toggle("hidden", p !== page);
  });
  document.querySelectorAll(".nav-item").forEach((n) => {
    n.classList.toggle("active", n.dataset.page === page);
  });
}

function routeFromHash() {
  const hash = location.hash.replace("#", "") || "dashboard";
  const page = pages.includes(hash) ? hash : "dashboard";
  navigateTo(page);
  loadPageData(page);
}

window.addEventListener("hashchange", routeFromHash);

// ===== Data Loading =====
let scanHistory = [];
let blockedSites = [];
let whitelistDomains = [];
let blacklistDomains = [];
let stats = {};
let settings = {};
let activity = [];

async function loadAllData() {
  [
    stats,
    settings,
    scanHistory,
    blockedSites,
    whitelistDomains,
    blacklistDomains,
    activity,
  ] = await Promise.all([
    getStats(),
    getSettings(),
    getScanHistory(),
    getBlockedSites(),
    getUserWhitelist(),
    getUserBlacklist(),
    getRecentActivity(),
  ]);
}

async function loadPageData(page) {
  await loadAllData();
  switch (page) {
    case "dashboard":
      renderDashboard();
      break;
    case "history":
      renderHistoryTable();
      break;
    case "blocked":
      renderBlockedList();
      break;
    case "whitelist":
      renderWhitelistList();
      break;
    case "blacklist":
      renderBlacklistList();
      break;
    case "settings":
      renderSettings();
      break;
    case "about":
      break; // static
  }
}

// ===== DASHBOARD PAGE =====
let lineChart = null;
let pieChart = null;

function renderDashboard() {
  // Stats cards — match actual HTML IDs from dashboard.html
  setText("dash-scanned-total", formatNum(stats.sitesScannedTotal || 0));
  setText("dash-scanned-today", formatNum(stats.sitesScannedToday || 0));
  setText("dash-threats-total", formatNum(stats.threatsBlockedTotal || 0));
  setText("dash-threats-today", formatNum(stats.threatsBlockedToday || 0));
  setText("dash-downloads-total", formatNum(stats.downloadsBlockedTotal || 0));
  setText("dash-downloads-today", formatNum(stats.downloadsBlockedToday || 0));

  // Protection uptime
  if (stats.protectionStartDate) {
    const days = Math.floor(
      (Date.now() - stats.protectionStartDate) / 86400000,
    );
    setText("dash-uptime", days > 0 ? days + "d" : "<1d");
  }

  renderCharts();
  renderActivityFeed();
}

function renderCharts() {
  // dailyThreats is an array of { date, count }
  const dailyArr = (stats.dailyThreats || []).slice(-14);
  const labels = dailyArr.map((d) => {
    const dt = new Date(d.date);
    return dt.toLocaleDateString("en-US", { month: "short", day: "numeric" });
  });
  const threatsData = dailyArr.map((d) => d.count || 0);

  // Line chart
  const lineCtx = document.getElementById("chart-threats-line");
  if (lineCtx) {
    if (lineChart) lineChart.destroy();
    lineChart = new Chart(lineCtx, {
      type: "line",
      data: {
        labels,
        datasets: [
          {
            label: "Threats Detected",
            data: threatsData,
            borderColor: "#EF4444",
            backgroundColor: "rgba(239,68,68,0.08)",
            fill: true,
            tension: 0.4,
            pointRadius: 3,
            pointBackgroundColor: "#EF4444",
            borderWidth: 2,
          },
        ],
      },
      options: chartOptions(),
    });
  }

  // Pie chart — threat type distribution from stats.threatTypes
  const threatTypes = stats.threatTypes || {};
  const pieLabels = Object.keys(threatTypes).filter((k) => threatTypes[k] > 0);
  const pieData = pieLabels.map((k) => threatTypes[k]);
  const pieColors = [
    "#EF4444",
    "#F59E0B",
    "#3B82F6",
    "#8B5CF6",
    "#F97316",
    "#22C55E",
    "#EC4899",
  ];

  const pieCtx = document.getElementById("chart-threats-pie");
  if (pieCtx) {
    if (pieChart) pieChart.destroy();
    pieChart = new Chart(pieCtx, {
      type: "doughnut",
      data: {
        labels: pieLabels.length ? pieLabels.map(capitalize) : ["No Data"],
        datasets: [
          {
            data: pieData.length ? pieData : [1],
            backgroundColor: pieData.length
              ? pieColors.slice(0, pieLabels.length)
              : ["#334155"],
            borderColor: "#0F172A",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "60%",
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              color: "#94A3B8",
              font: { size: 11 },
              padding: 12,
              usePointStyle: true,
            },
          },
        },
      },
    });
  }
}

function chartOptions() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { intersect: false, mode: "index" },
    plugins: {
      legend: {
        labels: { color: "#94A3B8", font: { size: 11 }, usePointStyle: true },
      },
      tooltip: {
        backgroundColor: "#1E293B",
        titleColor: "#F1F5F9",
        bodyColor: "#94A3B8",
        borderColor: "rgba(255,255,255,0.06)",
        borderWidth: 1,
      },
    },
    scales: {
      x: {
        grid: { color: "rgba(255,255,255,0.04)", drawBorder: false },
        ticks: { color: "#64748B", font: { size: 10 } },
      },
      y: {
        grid: { color: "rgba(255,255,255,0.04)", drawBorder: false },
        ticks: { color: "#64748B", font: { size: 10 } },
        beginAtZero: true,
      },
    },
  };
}

function renderActivityFeed() {
  const container = document.getElementById("activity-list");
  if (!container) return;

  if (!activity.length) {
    container.innerHTML =
      '<div class="activity-empty">No recent activity</div>';
    return;
  }

  container.innerHTML = activity
    .slice(0, 30)
    .map((a) => {
      const severity =
        a.severity ||
        (a.action === "blocked"
          ? "critical"
          : a.action === "warned"
            ? "warning"
            : "safe");
      const actionCls = a.action || "allowed";
      const time = timeAgo(a.timestamp);
      return `
      <div class="activity-row">
        <div class="activity-dot ${severity}"></div>
        <div class="activity-info">
          <div class="activity-url">${escapeHtml(
            a.url || a.domain || "—",
          )}</div>
          <div class="activity-detail">${escapeHtml(
            a.detail || a.details || a.type || "",
          )}</div>
        </div>
        <span class="activity-time">${time}</span>
        <span class="activity-action ${actionCls}">${capitalize(
          actionCls,
        )}</span>
      </div>`;
    })
    .join("");
}

// ===== SCAN HISTORY =====
let historyPage = 1;
const PER_PAGE = 12;
let historySearch = "";
let historyFilter = "all";
let historyActionFilter = "all";

function renderHistoryTable() {
  let filtered = scanHistory.slice();

  if (historySearch) {
    const q = historySearch.toLowerCase();
    filtered = filtered.filter((e) => (e.url || "").toLowerCase().includes(q));
  }
  if (historyFilter !== "all") {
    filtered = filtered.filter(
      (e) => (e.type || e.threatType || "").toLowerCase() === historyFilter,
    );
  }
  if (historyActionFilter !== "all") {
    filtered = filtered.filter((e) => (e.action || "") === historyActionFilter);
  }

  // Sort by timestamp descending
  filtered.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0));

  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / PER_PAGE));
  historyPage = Math.min(historyPage, totalPages);
  const start = (historyPage - 1) * PER_PAGE;
  const pageItems = filtered.slice(start, start + PER_PAGE);

  const tbody = document.getElementById("history-tbody");
  if (!tbody) return;

  if (!pageItems.length) {
    tbody.innerHTML =
      '<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--text-muted)">No scan history found</td></tr>';
  } else {
    tbody.innerHTML = pageItems
      .map((e) => {
        const score = e.score ?? e.threatScore ?? 0;
        const type = e.type || e.threatType || "—";
        const scoreCls =
          score >= 65
            ? "dangerous"
            : score >= 40
              ? "suspicious"
              : score >= 20
                ? "caution"
                : "safe";
        const date = new Date(e.timestamp).toLocaleString("en-US", {
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
        });
        return `
        <tr>
          <td class="url-cell" title="${escapeHtml(e.url || "")}">${escapeHtml(
            e.url || "—",
          )}</td>
          <td><span class="score-badge ${scoreCls}">${score}</span></td>
          <td><span class="type-badge">${escapeHtml(type)}</span></td>
          <td><span class="action-badge ${e.action || ""}">${capitalize(
            e.action || "—",
          )}</span></td>
          <td>${date}</td>
        </tr>`;
      })
      .join("");
  }

  renderPagination(totalPages, historyPage, "history-pagination", (p) => {
    historyPage = p;
    renderHistoryTable();
  });
}

// ===== BLOCKED SITES =====
function renderBlockedList() {
  const container = document.getElementById("blocked-list");
  if (!container) return;

  if (!blockedSites.length) {
    container.innerHTML =
      '<div class="list-empty">No blocked sites yet. Your browsing is safe! 🛡️</div>';
    return;
  }

  container.innerHTML = blockedSites
    .map((s, i) => {
      const date = s.timestamp
        ? new Date(s.timestamp).toLocaleDateString()
        : "";
      const score = s.score ?? s.threatScore ?? "—";
      const type = s.type || s.threatType || s.reason || "";
      return `
      <div class="list-item" data-index="${i}">
        <div class="list-item-info">
          <div class="list-item-url">${escapeHtml(
            s.url || s.domain || "—",
          )}</div>
          <div class="list-item-meta">Score: ${score} · ${escapeHtml(
            type,
          )} · ${date}</div>
        </div>
        <button class="list-item-btn btn-remove-blocked" data-index="${i}">Remove</button>
      </div>`;
    })
    .join("");

  // Attach event listeners (no inline onclick for module scripts)
  container.querySelectorAll(".btn-remove-blocked").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.dataset.index);
      blockedSites.splice(idx, 1);
      await chrome.storage.local.set({ sg_blocked_sites: blockedSites });
      renderBlockedList();
    });
  });
}

// ===== WHITELIST =====
function renderWhitelistList() {
  const container = document.getElementById("whitelist-list");
  if (!container) return;

  if (!whitelistDomains.length) {
    container.innerHTML =
      '<div class="list-empty">No whitelisted domains. Add domains you trust.</div>';
    return;
  }

  container.innerHTML = whitelistDomains
    .map(
      (d, i) => `
    <div class="list-item">
      <div class="list-item-info">
        <div class="list-item-url">${escapeHtml(d)}</div>
      </div>
      <button class="list-item-btn danger btn-remove-whitelist" data-index="${i}">Remove</button>
    </div>`,
    )
    .join("");

  container.querySelectorAll(".btn-remove-whitelist").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.dataset.index);
      await removeFromWhitelist(whitelistDomains[idx]);
      await loadAllData();
      renderWhitelistList();
    });
  });
}

async function handleAddWhitelist() {
  const input = document.getElementById("whitelist-input");
  const domain = (input.value || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*/, "");
  if (!domain) return;
  await addToWhitelist(domain);
  input.value = "";
  await loadAllData();
  renderWhitelistList();
}

// ===== BLACKLIST =====
function renderBlacklistList() {
  const container = document.getElementById("blacklist-list");
  if (!container) return;

  if (!blacklistDomains.length) {
    container.innerHTML =
      '<div class="list-empty">No blacklisted domains. Add domains to always block.</div>';
    return;
  }

  container.innerHTML = blacklistDomains
    .map(
      (d, i) => `
    <div class="list-item">
      <div class="list-item-info">
        <div class="list-item-url">${escapeHtml(d)}</div>
      </div>
      <button class="list-item-btn danger btn-remove-blacklist" data-index="${i}">Remove</button>
    </div>`,
    )
    .join("");

  container.querySelectorAll(".btn-remove-blacklist").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.dataset.index);
      await removeFromBlacklist(blacklistDomains[idx]);
      // Sync declarativeNetRequest rules so the domain is unblocked immediately
      chrome.runtime.sendMessage({ type: "SYNC_BLACKLIST_RULES" });
      await loadAllData();
      renderBlacklistList();
    });
  });
}

async function handleAddBlacklist() {
  const input = document.getElementById("blacklist-input");
  const domain = (input.value || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*/, "");
  if (!domain) return;
  await addToBlacklist(domain);
  // Sync declarativeNetRequest rules so the domain is blocked immediately
  chrome.runtime.sendMessage({ type: "SYNC_BLACKLIST_RULES" });
  input.value = "";
  await loadAllData();
  renderBlacklistList();
}

// ===== SETTINGS =====
const protectionDescriptions = {
  0: "Minimal protection. Only blocks known dangerous sites from your blacklist. Suitable for advanced users who want minimal interference.",
  1: "Balanced protection. Blocks confirmed threats and warns about suspicious sites. Recommended for most users.",
  2: "Strict protection. Warns about borderline sites and blocks anything moderately suspicious. Good for users who handle sensitive data.",
  3: "Maximum protection. Flags any site with even minor risk indicators. May produce more warnings but ensures maximum safety.",
};

const protectionValues = ["low", "medium", "high", "paranoid"];

// Map HTML toggle IDs → storage setting keys
const toggleMap = {
  "set-url-checking": "enableUrlChecking",
  "set-phishing": "enablePhishingDetection",
  "set-download-blocking": "enableDownloadBlocking",
  "set-crypto-mining": "enableCryptoMinerBlocking",
  "set-script-analysis": "enableScriptAnalysis",
  "set-ssl-checking": "enableSslChecking",
  "set-warning-banners": "showWarningBanners",
  "set-notifications": "showNotifications",
  "set-sound": "playSoundOnBlock",
  "set-desktop-notif": "desktopNotifications",
  "set-notif-sound": "notificationSound",
};

function renderSettings() {
  // Protection level slider
  const slider = document.getElementById("protection-slider");
  const levelIdx = protectionValues.indexOf(
    settings.protectionLevel || "medium",
  );
  if (slider) {
    slider.value = levelIdx >= 0 ? levelIdx : 1;
    updateSliderUI(slider.value);
  }

  // Feature toggles
  Object.entries(toggleMap).forEach(([id, key]) => {
    const el = document.getElementById(id);
    if (el) el.checked = settings[key] !== false; // default true for most
  });
}

function updateSliderUI(val) {
  const labels = document.querySelectorAll(".slider-label");
  labels.forEach((l, i) => l.classList.toggle("active", i === Number(val)));
  const desc = document.getElementById("slider-description");
  if (desc) desc.textContent = protectionDescriptions[val] || "";
}

// ===== IMPORT HELPERS =====
function triggerFileInput(type) {
  const input = document.createElement("input");
  input.type = "file";
  input.accept = ".json";
  input.addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const data = JSON.parse(text);
      if (!Array.isArray(data)) throw new Error("Expected array");
      if (type === "whitelist") await importWhitelist(data);
      else await importBlacklist(data);
      // If blacklist was imported, sync DNR rules
      if (type === "blacklist") {
        chrome.runtime.sendMessage({ type: "SYNC_BLACKLIST_RULES" });
      }
      await loadAllData();
      if (type === "whitelist") renderWhitelistList();
      else renderBlacklistList();
    } catch (e) {
      alert(
        "Invalid import file. Please provide a JSON array of domain strings.",
      );
    }
  });
  input.click();
}

// ===== EVENT BINDINGS =====
document.addEventListener("DOMContentLoaded", async () => {
  // Nav items
  document.querySelectorAll(".nav-item").forEach((item) => {
    item.addEventListener("click", (e) => {
      e.preventDefault();
      location.hash = item.dataset.page;
    });
  });

  await loadAllData();
  routeFromHash();

  // History search & filters
  document.getElementById("history-search")?.addEventListener("input", (e) => {
    historySearch = e.target.value;
    historyPage = 1;
    renderHistoryTable();
  });
  document
    .getElementById("history-filter-type")
    ?.addEventListener("change", (e) => {
      historyFilter = e.target.value;
      historyPage = 1;
      renderHistoryTable();
    });
  document
    .getElementById("history-filter-action")
    ?.addEventListener("change", (e) => {
      historyActionFilter = e.target.value;
      historyPage = 1;
      renderHistoryTable();
    });

  // Protection slider
  const slider = document.getElementById("protection-slider");
  if (slider) {
    slider.addEventListener("input", (e) => updateSliderUI(e.target.value));
    slider.addEventListener("change", async (e) => {
      const level = protectionValues[e.target.value] || "medium";
      await updateSettings({ protectionLevel: level });
    });
  }

  // Feature toggles
  document
    .querySelectorAll('.settings-toggles input[type="checkbox"]')
    .forEach((toggle) => {
      toggle.addEventListener("change", async () => {
        const key = toggleMap[toggle.id];
        if (key) await updateSettings({ [key]: toggle.checked });
      });
    });

  // Whitelist add
  document
    .getElementById("btn-add-whitelist")
    ?.addEventListener("click", handleAddWhitelist);
  document
    .getElementById("whitelist-input")
    ?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") handleAddWhitelist();
    });

  // Blacklist add
  document
    .getElementById("btn-add-blacklist")
    ?.addEventListener("click", handleAddBlacklist);
  document
    .getElementById("blacklist-input")
    ?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") handleAddBlacklist();
    });

  // Import / Export whitelist
  document
    .getElementById("btn-import-whitelist")
    ?.addEventListener("click", () => triggerFileInput("whitelist"));
  document
    .getElementById("btn-export-whitelist")
    ?.addEventListener("click", () => {
      downloadJSON(whitelistDomains, "shieldguard-whitelist.json");
    });

  // Import / Export blacklist
  document
    .getElementById("btn-import-blacklist")
    ?.addEventListener("click", () => triggerFileInput("blacklist"));
  document
    .getElementById("btn-export-blacklist")
    ?.addEventListener("click", () => {
      downloadJSON(blacklistDomains, "shieldguard-blacklist.json");
    });

  // Settings action buttons
  document
    .getElementById("btn-clear-history")
    ?.addEventListener("click", async () => {
      if (!confirm("Clear all scan history?")) return;
      await clearScanHistory();
      await loadAllData();
      renderHistoryTable();
    });

  document
    .getElementById("btn-export-data")
    ?.addEventListener("click", async () => {
      const data = await exportAllData();
      downloadJSON(
        typeof data === "string" ? JSON.parse(data) : data,
        "shieldguard-backup.json",
      );
    });

  document
    .getElementById("btn-clear-all-data")
    ?.addEventListener("click", async () => {
      if (
        !confirm(
          "⚠️ This will erase ALL ShieldGuard data including settings, history, and lists. Are you sure?",
        )
      )
        return;
      await clearAllData();
      await loadAllData();
      location.hash = "#dashboard";
      routeFromHash();
    });

  // Blocked - clear all
  document
    .getElementById("btn-clear-blocked")
    ?.addEventListener("click", async () => {
      if (!confirm("Remove all blocked sites from the list?")) return;
      await clearBlockedSites();
      blockedSites = [];
      renderBlockedList();
    });
});

// ===== HELPERS =====
function setText(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

function formatNum(n) {
  if (n >= 1000000) return (n / 1000000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "K";
  return String(n);
}

function escapeHtml(s) {
  const div = document.createElement("div");
  div.textContent = s;
  return div.innerHTML;
}

function capitalize(s) {
  if (!s) return "";
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function timeAgo(ts) {
  if (!ts) return "";
  const diff = Date.now() - ts;
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "Just now";
  if (mins < 60) return mins + "m ago";
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs + "h ago";
  const days = Math.floor(hrs / 24);
  return days + "d ago";
}

function downloadJSON(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function renderPagination(totalPages, current, containerId, onPage) {
  const container = document.getElementById(containerId);
  if (!container) return;

  if (totalPages <= 1) {
    container.innerHTML = "";
    return;
  }

  let buttons = [];

  if (current > 1) {
    buttons.push(
      `<button class="page-btn" data-p="${current - 1}">← Prev</button>`,
    );
  }

  const range = getPageRange(current, totalPages);
  range.forEach((p) => {
    if (p === "...")
      buttons.push(
        '<span style="padding:6px;color:var(--text-muted)">…</span>',
      );
    else
      buttons.push(
        `<button class="page-btn ${
          p === current ? "active" : ""
        }" data-p="${p}">${p}</button>`,
      );
  });

  if (current < totalPages) {
    buttons.push(
      `<button class="page-btn" data-p="${current + 1}">Next →</button>`,
    );
  }

  container.innerHTML = buttons.join("");
  container.querySelectorAll(".page-btn").forEach((btn) => {
    btn.addEventListener("click", () => onPage(Number(btn.dataset.p)));
  });
}

function getPageRange(current, total) {
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
  if (current <= 3) return [1, 2, 3, 4, "...", total];
  if (current >= total - 2)
    return [1, "...", total - 3, total - 2, total - 1, total];
  return [1, "...", current - 1, current, current + 1, "...", total];
}
