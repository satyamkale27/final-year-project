// ShieldGuard — Popup Logic
// Communicates with background service worker, updates UI

document.addEventListener("DOMContentLoaded", async () => {
  // ========== Elements ==========
  const protectionToggle = document.getElementById("protection-toggle");
  const toggleLabel = document.getElementById("toggle-label");
  const statusDot = document.getElementById("status-dot");
  const statusBarText = document.getElementById("status-bar-text");
  const scoreValue = document.getElementById("score-value");
  const scoreLabel = document.getElementById("score-label");
  const scoreIcon = document.getElementById("score-icon");
  const scoreRing = document.getElementById("score-ring-progress");
  const currentUrl = document.getElementById("current-url");
  const threatBadge = document.getElementById("threat-level-badge");
  const threatBadgeText = document.getElementById("threat-level-text");
  const container = document.querySelector(".popup-container");

  // Stats
  const statThreats = document.getElementById("stat-threats");
  const statScanned = document.getElementById("stat-scanned");
  const statDownloads = document.getElementById("stat-downloads");

  // Accordion items
  const accUrlIcon = document.getElementById("acc-url-icon");
  const accUrlBadge = document.getElementById("acc-url-badge");
  const accUrlDetail = document.getElementById("acc-url-detail");
  const accDomainIcon = document.getElementById("acc-domain-icon");
  const accDomainBadge = document.getElementById("acc-domain-badge");
  const accDomainDetail = document.getElementById("acc-domain-detail");
  const accContentIcon = document.getElementById("acc-content-icon");
  const accContentBadge = document.getElementById("acc-content-badge");
  const accContentDetail = document.getElementById("acc-content-detail");
  const accScriptsIcon = document.getElementById("acc-scripts-icon");
  const accScriptsBadge = document.getElementById("acc-scripts-badge");
  const accScriptsDetail = document.getElementById("acc-scripts-detail");
  const accSslIcon = document.getElementById("acc-ssl-icon");
  const accSslBadge = document.getElementById("acc-ssl-badge");
  const accSslDetail = document.getElementById("acc-ssl-detail");

  // ========== Protection Toggle ==========
  const protectionState = await chrome.storage.local.get(
    "sg_protection_enabled",
  );
  const isEnabled = protectionState.sg_protection_enabled !== false;
  protectionToggle.checked = isEnabled;
  toggleLabel.textContent = isEnabled ? "ON" : "OFF";
  toggleLabel.classList.toggle("off", !isEnabled);
  container.classList.toggle("disabled", !isEnabled);

  protectionToggle.addEventListener("change", async () => {
    const enabled = protectionToggle.checked;
    await chrome.storage.local.set({ sg_protection_enabled: enabled });
    toggleLabel.textContent = enabled ? "ON" : "OFF";
    toggleLabel.classList.toggle("off", !enabled);
    container.classList.toggle("disabled", !enabled);
    if (enabled) loadCurrentTabAnalysis();
  });

  // ========== Accordion Toggle ==========
  document.querySelectorAll(".accordion-header").forEach((header) => {
    header.addEventListener("click", () => {
      const item = header.parentElement;
      item.classList.toggle("open");
    });
  });

  // ========== Score Ring Update ==========
  const RING_CIRCUMFERENCE = 2 * Math.PI * 52; // ~326.73

  function updateScoreRing(score) {
    const offset = RING_CIRCUMFERENCE - (score / 100) * RING_CIRCUMFERENCE;
    scoreRing.style.strokeDashoffset = offset;

    // Remove all classes
    scoreRing.classList.remove("safe", "caution", "suspicious", "dangerous");
    threatBadge.classList.remove("caution", "suspicious", "dangerous");
    statusDot.classList.remove("safe", "caution", "suspicious", "dangerous");

    if (score <= 20) {
      scoreRing.classList.add("safe");
      statusDot.classList.add("safe");
      scoreLabel.textContent = "Safe";
      scoreIcon.textContent = "✅";
      threatBadgeText.textContent = "Safe";
      statusBarText.textContent = "This site is safe";
    } else if (score <= 50) {
      scoreRing.classList.add("caution");
      statusDot.classList.add("caution");
      threatBadge.classList.add("caution");
      scoreLabel.textContent = "Caution";
      scoreIcon.textContent = "⚠️";
      threatBadgeText.textContent = "Caution";
      statusBarText.textContent = "Minor concerns detected";
    } else if (score <= 75) {
      scoreRing.classList.add("suspicious");
      statusDot.classList.add("suspicious");
      threatBadge.classList.add("suspicious");
      scoreLabel.textContent = "Suspicious";
      scoreIcon.textContent = "🚨";
      threatBadgeText.textContent = "Suspicious";
      statusBarText.textContent = "Suspicious activity detected";
    } else {
      scoreRing.classList.add("dangerous");
      statusDot.classList.add("dangerous");
      threatBadge.classList.add("dangerous");
      scoreLabel.textContent = "Dangerous";
      scoreIcon.textContent = "☠️";
      threatBadgeText.textContent = "Dangerous";
      statusBarText.textContent = "This site is dangerous!";
    }

    scoreValue.textContent = score;
  }

  // ========== Update Accordion ==========
  function updateAccordion(signals) {
    // Reset all to safe by default
    const items = [
      {
        icon: accUrlIcon,
        badge: accUrlBadge,
        detail: accUrlDetail,
        types: ["user_whitelist", "user_blacklist"],
        defaultMsg: "No threats found in URL databases",
      },
      {
        icon: accDomainIcon,
        badge: accDomainBadge,
        detail: accDomainDetail,
        types: [
          "whitelist",
          "typosquat",
          "suspicious_tld",
          "punycode",
          "ip_address",
          "long_domain",
          "excessive_subdomains",
          "keyword_squat",
        ],
        defaultMsg: "Domain appears legitimate",
      },
      {
        icon: accContentIcon,
        badge: accContentBadge,
        detail: accContentDetail,
        types: [
          "password_field",
          "card_fields_suspicious",
          "ad_heavy_suspicious",
          "form_external_action",
          "form_ip_action",
          "form_obfuscated_action",
          "brand_impersonation",
          "brand_in_title_mismatch",
          "urgency_language",
          "broken_navigation",
          "hidden_iframe",
          "hidden_sensitive_field",
          "right_click_disabled",
        ],
        defaultMsg: "No phishing indicators found",
      },
      {
        icon: accScriptsIcon,
        badge: accScriptsBadge,
        detail: accScriptsDetail,
        types: ["crypto_miner"],
        defaultMsg: "No malicious scripts detected",
      },
      {
        icon: accSslIcon,
        badge: accSslBadge,
        detail: accSslDetail,
        types: ["ssl_invalid", "ssl_missing"],
        defaultMsg: "Connection appears secure",
      },
    ];

    for (const item of items) {
      const relatedSignals = signals.filter((s) => item.types.includes(s.type));
      if (relatedSignals.length > 0) {
        const hasDanger = relatedSignals.some((s) => s.dangerous);
        const hasSafe = relatedSignals.some((s) => s.safe);
        if (hasSafe) {
          item.icon.textContent = "✅";
          item.badge.textContent = "Safe";
          item.badge.className = "acc-badge safe";
        } else if (hasDanger) {
          item.icon.textContent = "❌";
          item.badge.textContent = "Flagged";
          item.badge.className = "acc-badge danger";
        } else {
          item.icon.textContent = "⚠️";
          item.badge.textContent = "Warning";
          item.badge.className = "acc-badge warning";
        }
        item.detail.textContent = relatedSignals
          .map((s) => s.message)
          .join("\n");
      } else {
        item.icon.textContent = "✅";
        item.badge.textContent = "Safe";
        item.badge.className = "acc-badge safe";
        item.detail.textContent = item.defaultMsg;
      }
    }
  }

  // ========== Load Current Tab Analysis ==========
  async function loadCurrentTabAnalysis() {
    try {
      const [tab] = await chrome.tabs.query({
        active: true,
        currentWindow: true,
      });
      if (!tab || !tab.url) {
        currentUrl.textContent = "No active page";
        scoreValue.textContent = "--";
        return;
      }

      // Display URL (truncated)
      const urlStr = tab.url;
      try {
        const urlObj = new URL(urlStr);
        currentUrl.textContent =
          urlObj.hostname + urlObj.pathname.substring(0, 40);
      } catch {
        currentUrl.textContent = urlStr.substring(0, 50);
      }

      // Skip analysis for chrome:// and extension pages
      if (
        urlStr.startsWith("chrome://") ||
        urlStr.startsWith("chrome-extension://") ||
        urlStr.startsWith("about:")
      ) {
        updateScoreRing(0);
        updateAccordion([
          { type: "whitelist", message: "Internal browser page", safe: true },
        ]);
        return;
      }

      // Ask background for analysis
      chrome.runtime.sendMessage(
        {
          type: "GET_SITE_ANALYSIS",
          url: urlStr,
          tabId: tab.id,
        },
        (response) => {
          if (chrome.runtime.lastError || !response) {
            updateScoreRing(0);
            return;
          }
          updateScoreRing(response.score || 0);
          updateAccordion(response.signals || []);
        },
      );
    } catch (e) {
      console.error("[ShieldGuard Popup] Error:", e);
    }
  }

  // ========== Load Stats ==========
  async function loadStats() {
    try {
      const data = await chrome.storage.local.get("sg_stats");
      const stats = data.sg_stats || {};
      statThreats.textContent = stats.threatsBlockedToday || 0;
      statScanned.textContent = stats.sitesScannedToday || 0;
      statDownloads.textContent = stats.downloadsBlockedToday || 0;
    } catch (e) {
      console.error("[ShieldGuard Popup] Stats error:", e);
    }
  }

  // ========== Action Buttons ==========
  document.getElementById("btn-report").addEventListener("click", async () => {
    const [tab] = await chrome.tabs.query({
      active: true,
      currentWindow: true,
    });
    if (tab) {
      chrome.runtime.sendMessage({
        type: "REPORT_SITE",
        url: tab.url,
        reason: "User reported from popup",
      });
      showBtnFeedback(document.getElementById("btn-report"), "Reported!");
    }
  });

  document
    .getElementById("btn-whitelist")
    .addEventListener("click", async () => {
      const [tab] = await chrome.tabs.query({
        active: true,
        currentWindow: true,
      });
      if (tab) {
        try {
          const hostname = new URL(tab.url).hostname;
          chrome.runtime.sendMessage({
            type: "WHITELIST_SITE",
            domain: hostname,
          });
          showBtnFeedback(
            document.getElementById("btn-whitelist"),
            "Whitelisted!",
          );
          // Refresh analysis
          setTimeout(loadCurrentTabAnalysis, 500);
        } catch (e) {
          /* invalid URL */
        }
      }
    });

  document.getElementById("btn-full-report").addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "OPEN_DASHBOARD" });
  });

  document.getElementById("btn-settings").addEventListener("click", () => {
    chrome.tabs.create({
      url: chrome.runtime.getURL("src/dashboard/dashboard.html#settings"),
    });
  });

  document.getElementById("link-dashboard").addEventListener("click", (e) => {
    e.preventDefault();
    chrome.runtime.sendMessage({ type: "OPEN_DASHBOARD" });
  });

  document.getElementById("link-settings").addEventListener("click", (e) => {
    e.preventDefault();
    chrome.tabs.create({
      url: chrome.runtime.getURL("src/dashboard/dashboard.html#settings"),
    });
  });

  function showBtnFeedback(btn, text) {
    const original = btn.innerHTML;
    btn.textContent = text;
    btn.style.color = "var(--success)";
    setTimeout(() => {
      btn.innerHTML = original;
      btn.style.color = "";
    }, 1500);
  }

  // ========== Initialize ==========
  loadCurrentTabAnalysis();
  loadStats();
});
