// ShieldGuard — Background Service Worker
// Central intelligence hub: receives signals from content scripts,
// runs domain analysis, decides actions (allow/warn/block).

import {
  isProtectionEnabled,
  getSettings,
  recordSiteScan,
  recordThreatBlocked,
  recordDownloadBlocked,
  addScanRecord,
  addBlockedSite,
  addActivity,
  isUserWhitelisted,
  isUserBlacklisted,
  getUserBlacklist,
} from "../shared/storage.js";
import {
  extractDomain,
  getRegistrableDomain,
  isTrustedDomain,
  analyzeDomain,
} from "../shared/domain-utils.js";

// ========== Declarative Net Request — instant blacklist blocking ==========

/**
 * Syncs the user's blacklist into declarativeNetRequest dynamic rules.
 * Each blacklisted domain gets a redirect rule that fires at the network level,
 * BEFORE any bytes are fetched — zero page flash.
 * Rule IDs start at 10000 to avoid collision with any static rules.
 */
async function syncBlacklistRules() {
  const blacklist = await getUserBlacklist();

  // Remove all existing dynamic rules first
  const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
  const existingIds = existingRules.map((r) => r.id);

  // Build redirect URL template (blocked page)
  const blockedBase = chrome.runtime.getURL("src/blocked/blocked.html");

  // Create one rule per blacklisted domain
  const addRules = blacklist.map((domain, index) => {
    const ruleId = 10000 + index;
    const redirectUrl =
      blockedBase +
      `?url=${encodeURIComponent(domain)}` +
      `&score=100` +
      `&type=${encodeURIComponent("malware")}` +
      `&reasons=${encodeURIComponent(
        JSON.stringify(["User-blacklisted domain"]),
      )}`;

    return {
      id: ruleId,
      priority: 1,
      action: {
        type: "redirect",
        redirect: { url: redirectUrl },
      },
      condition: {
        urlFilter: `||${domain}`,
        resourceTypes: ["main_frame"],
      },
    };
  });

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existingIds,
    addRules,
  });

  console.log(
    `[ShieldGuard] Synced ${addRules.length} blacklist rules to declarativeNetRequest`,
  );
}

// ========== Installation & Startup ==========

chrome.runtime.onInstalled.addListener(async (details) => {
  console.log("[ShieldGuard] Extension installed:", details.reason);

  // On fresh install, ensure clean storage with real data only
  if (details.reason === "install") {
    await chrome.storage.local.clear();
    await chrome.storage.local.set({ sg_protection_enabled: true });
    console.log("[ShieldGuard] Clean install — starting with real data only");
  }

  // Sync blacklist rules (will be empty on fresh install, populated on update)
  await syncBlacklistRules();

  // Set default badge
  chrome.action.setBadgeBackgroundColor({ color: "#22C55E" });
  chrome.action.setBadgeText({ text: "" });
});

chrome.runtime.onStartup.addListener(async () => {
  console.log("[ShieldGuard] Service worker started");
  chrome.action.setBadgeBackgroundColor({ color: "#22C55E" });
  // Re-sync blacklist rules on every startup
  await syncBlacklistRules();
});

// ========== Scoring thresholds by protection level ==========

const THRESHOLDS = {
  low: { warn: 80, block: 95 },
  medium: { warn: 55, block: 80 },
  high: { warn: 35, block: 65 },
  paranoid: { warn: 20, block: 45 },
};

const PHISHING_CONTENT_SIGNAL_TYPES = new Set([
  "password_field",
  "card_fields_suspicious",
  "ad_heavy_suspicious",
  "form_external_action",
  "form_ip_action",
  "form_obfuscated_action",
  "form_http_downgrade",
  "insecure_form_http",
  "brand_impersonation",
  "brand_in_title_mismatch",
  "urgency_language",
  "broken_navigation",
  "hidden_iframe",
  "hidden_sensitive_field",
  "right_click_disabled",
]);

const CRYPTO_CONTENT_SIGNAL_TYPES = new Set(["crypto_miner"]);

// Cache the last computed verdict so the popup can show accurate results.
// (Service worker memory can be lost; this is a best-effort UX improvement.)
const lastAnalysisByUrl = new Map();
const LAST_ANALYSIS_TTL_MS = 5 * 60 * 1000;

function filterContentSignalsBySettings(contentSignals, settings) {
  if (!Array.isArray(contentSignals) || contentSignals.length === 0) return [];

  const phishingEnabled = settings.enablePhishingDetection !== false;
  const cryptoEnabled =
    settings.enableCryptoMinerBlocking !== false &&
    settings.enableScriptAnalysis !== false;

  return contentSignals.filter((s) => {
    if (!s || !s.type) return false;
    if (CRYPTO_CONTENT_SIGNAL_TYPES.has(s.type)) return cryptoEnabled;
    if (PHISHING_CONTENT_SIGNAL_TYPES.has(s.type)) return phishingEnabled;
    // Keep unknown signals by default (future-proofing).
    return true;
  });
}

function cacheAnalysis(url, verdict) {
  if (!url) return;
  lastAnalysisByUrl.set(url, { ...verdict, cachedAt: Date.now() });
}

function getCachedAnalysis(url) {
  const entry = lastAnalysisByUrl.get(url);
  if (!entry) return null;
  if (Date.now() - entry.cachedAt > LAST_ANALYSIS_TTL_MS) return null;
  return entry;
}

// ========== Main Analysis Pipeline ==========

/**
 * Full analysis pipeline for a URL.
 * Returns { score, action, signals, threatType }
 */
async function analyzeUrl(url, tabId) {
  const hostname = extractDomain(url);
  if (!hostname)
    return { score: 0, action: "allow", signals: [], threatType: "safe" };

  const settings = await getSettings();
  const protectionEnabled = await isProtectionEnabled();
  if (!protectionEnabled)
    return { score: 0, action: "allow", signals: [], threatType: "safe" };

  // Get thresholds for current protection level
  const thresholds = THRESHOLDS[settings.protectionLevel] || THRESHOLDS.medium;

  // === Stage 1: User lists (whitelist has priority, then blacklist) ===
  if (await isUserWhitelisted(hostname)) {
    return {
      score: 0,
      action: "allow",
      signals: [
        {
          type: "user_whitelist",
          message: "User-whitelisted domain",
          safe: true,
        },
      ],
      threatType: "safe",
    };
  }

  if (await isUserBlacklisted(hostname)) {
    return {
      score: 100,
      action: "block",
      signals: [
        {
          type: "user_blacklist",
          message: "User-blacklisted domain",
          dangerous: true,
        },
      ],
      threatType: "malware",
    };
  }

  // === Stage 2: Trusted domain whitelist (skip everything) ===
  const scheme = url.startsWith("http://") ? "http" : "https";
  const domainAnalysis = analyzeDomain(hostname, scheme);
  if (domainAnalysis.trusted) {
    return {
      score: 0,
      action: "allow",
      signals: domainAnalysis.signals,
      threatType: "safe",
    };
  }

  // Domain-level hard block (e.g. raw IP address)
  if (domainAnalysis.block) {
    return {
      score: 100,
      action: "block",
      signals: domainAnalysis.signals,
      threatType: "suspicious",
    };
  }

  // === Stage 3: Domain-level heuristics ===
  let totalScore = domainAnalysis.score;
  let allSignals = [...domainAnalysis.signals];

  // Respect URL checking toggle for non-hard-block signals.
  if (settings.enableUrlChecking === false) {
    totalScore = 0;
    allSignals = [];
  }

  // Respect URL checking toggle for non-hard-block signals.
  if (settings.enableUrlChecking === false) {
    totalScore = 0;
    allSignals = [];
  }

  // === Stage 4: Content analysis (only if domain is suspicious) ===
  // This happens asynchronously via content script messages
  // The content script will send back its findings

  // Determine action
  let action = "allow";
  let threatType = "safe";

  if (totalScore >= thresholds.block) {
    action = "block";
    threatType = determineThreatType(allSignals);
  } else if (totalScore >= thresholds.warn) {
    action = "warn";
    threatType = "suspicious";
  }

  // Update badge
  updateBadge(tabId, totalScore, action);

  return { score: totalScore, action, signals: allSignals, threatType };
}

/**
 * Process content analysis results and combine with domain analysis.
 */
async function processContentAnalysis(tabId, url, contentSignals) {
  const hostname = extractDomain(url);
  const settings = await getSettings();
  const thresholds = THRESHOLDS[settings.protectionLevel] || THRESHOLDS.medium;

  // If we already hard-blocked this URL recently (domain-only fallback),
  // avoid duplicate redirects/records when the content script replies later.
  const cached = getCachedAnalysis(url);
  if (cached && cached.action === "block") {
    updateBadge(tabId, cached.score, "block");
    return cached;
  }

  const filteredContentSignals = filterContentSignalsBySettings(
    contentSignals,
    settings,
  );

  // === User lists have HIGHEST priority ===
  if (await isUserWhitelisted(hostname)) {
    updateBadge(tabId, 0, "allow");
    const result = {
      score: 0,
      action: "allow",
      signals: [
        { type: "user_whitelist", message: "User-whitelisted", safe: true },
      ],
      threatType: "safe",
    };
    await recordSiteScan();
    await addScanRecord({
      url,
      threatScore: 0,
      threatType: "safe",
      action: "allowed",
    });
    await addActivity({
      url,
      action: "allowed",
      severity: "safe",
      details: "User-whitelisted domain",
    });
    cacheAnalysis(url, result);
    return result;
  }

  if (await isUserBlacklisted(hostname)) {
    const result = {
      score: 100,
      action: "block",
      signals: [
        {
          type: "user_blacklist",
          message: "User-blacklisted",
          dangerous: true,
        },
      ],
      threatType: "malware",
    };
    await handleBlockAction(tabId, url, result);
    cacheAnalysis(url, result);
    return result;
  }

  // Trusted domain check (AFTER user lists so blacklist always wins)
  const scheme = url.startsWith("http://") ? "http" : "https";
  const domainAnalysis = analyzeDomain(hostname, scheme);
  if (domainAnalysis.trusted) {
    updateBadge(tabId, 0, "allow");
    const result = {
      score: 0,
      action: "allow",
      signals: domainAnalysis.signals,
      threatType: "safe",
    };
    await recordSiteScan();
    await addScanRecord({
      url,
      threatScore: 0,
      threatType: "safe",
      action: "allowed",
    });
    await addActivity({
      url,
      action: "allowed",
      severity: "safe",
      details: domainAnalysis.signals.map((s) => s.message).join("; "),
    });
    cacheAnalysis(url, result);
    return result;
  }

  // Domain-level hard block (e.g. raw IP address)
  if (domainAnalysis.block) {
    const result = {
      score: 100,
      action: "block",
      signals: domainAnalysis.signals,
      threatType: "suspicious",
    };
    await recordSiteScan();
    await addScanRecord({
      url,
      threatScore: 100,
      threatType: "blocked",
      action: "blocked",
    });
    await addActivity({
      url,
      action: "blocked",
      severity: "critical",
      details: domainAnalysis.signals.map((s) => s.message).join("; "),
    });
    await recordThreatBlocked("suspicious");
    await handleBlockAction(tabId, url, result);
    cacheAnalysis(url, result);
    return result;
  }

  let totalScore = domainAnalysis.score;
  let allSignals = [...domainAnalysis.signals];

  // ========== Content Signal Processing ==========
  // Strategy:
  // - If domain already has a non-zero score (suspicious TLD, typosquat, HTTP, etc.),
  //   ALL content signals are counted — they compound the risk.
  // - If domain score is 0 (looks clean), we still check for phishing clusters:
  //   dangerous signals (brand impersonation, external form, card fields, urgency)
  //   are counted if there's a meaningful cluster (1+ high-confidence or 3+ any dangerous).
  //   This catches phishing on clean-looking random domains while not flagging
  //   legitimate login pages that only have a password field.

  if (filteredContentSignals && filteredContentSignals.length > 0) {
    if (domainAnalysis.score > 0) {
      // Domain is already suspicious — count ALL content signals
      for (const signal of filteredContentSignals) {
        totalScore += signal.weight || 0;
        allSignals.push(signal);
      }
    } else {
      // Domain looks clean — apply smarter filtering
      const highConfidence = filteredContentSignals.filter(
        (s) =>
          s.type === "brand_impersonation" ||
          s.type === "form_external_action" ||
          s.type === "brand_in_title_mismatch" ||
          s.type === "card_fields_suspicious" ||
          s.type === "ad_heavy_suspicious" ||
          s.type === "crypto_miner" ||
          s.type === "form_obfuscated_action" ||
          s.type === "form_ip_action" ||
          s.type === "hidden_sensitive_field",
      );
      const dangerousSignals = filteredContentSignals.filter(
        (s) => s.dangerous,
      );
      const suspiciousSignals = filteredContentSignals.filter(
        (s) => s.suspicious,
      );

      // Be more permissive for localhost/test domains
      const isLocalhost =
        hostname === "localhost" ||
        hostname.startsWith("127.") ||
        hostname === "0.0.0.0";

      if (highConfidence.length >= 1) {
        // At least one high-confidence phishing indicator — count all dangerous + high-confidence
        for (const signal of filteredContentSignals.filter(
          (s) => s.dangerous || highConfidence.includes(s),
        )) {
          totalScore += signal.weight || 0;
          allSignals.push(signal);
        }
      } else if (isLocalhost && filteredContentSignals.length >= 2) {
        // Localhost with 2+ signals (any type) — more permissive for testing
        for (const signal of filteredContentSignals) {
          totalScore += signal.weight || 0;
          allSignals.push(signal);
        }
      } else if (
        !isLocalhost &&
        dangerousSignals.length + suspiciousSignals.length >= 3
      ) {
        // Cluster of lesser signals — still suspicious enough
        for (const signal of dangerousSignals) {
          totalScore += signal.weight || 0;
          allSignals.push(signal);
        }
        for (const signal of suspiciousSignals) {
          totalScore += signal.weight || 0;
          allSignals.push(signal);
        }
      }
      // If just 1 password field or 1 suspicious signal on a clean domain → IGNORE (prevents false positives)
    }
  }

  // Cap at 100
  totalScore = Math.min(totalScore, 100);

  // Determine action
  let action = "allow";
  let threatType = "safe";

  if (totalScore >= thresholds.block) {
    action = "block";
    threatType = determineThreatType(allSignals);
  } else if (totalScore >= thresholds.warn) {
    action = "warn";
    threatType = "suspicious";
  } else if (totalScore > 15) {
    threatType = "caution";
  }

  // Update badge
  updateBadge(tabId, totalScore, action);

  // Record scan history for every navigation result (professional UX).
  // (We intentionally do NOT record anything here in onCompleted to avoid duplicates.)
  await recordSiteScan();
  const scanAction =
    action === "block" ? "blocked" : action === "warn" ? "warned" : "allowed";
  await addScanRecord({
    url,
    threatScore: totalScore,
    threatType,
    action: scanAction,
  });

  if (allSignals.length > 0) {
    await addActivity({
      url,
      action:
        action === "block"
          ? "blocked"
          : action === "warn"
            ? "warned"
            : "allowed",
      severity:
        action === "block"
          ? "critical"
          : action === "warn"
            ? "warning"
            : "safe",
      details: allSignals.map((s) => s.message).join("; "),
    });
  }

  // Take action
  if (action === "block") {
    await recordThreatBlocked(threatType);
    await handleBlockAction(tabId, url, {
      score: totalScore,
      action,
      signals: allSignals,
      threatType,
    });
  } else if (action === "warn") {
    // Tell content script to show warning banner
    if (settings.showWarningBanners !== false) {
      try {
        await chrome.tabs.sendMessage(tabId, {
          type: "SHOW_WARNING_BANNER",
          data: { score: totalScore, signals: allSignals, threatType },
        });
      } catch (e) {
        // Content script might not be ready
      }
    }
  } else if (totalScore > 0 && allSignals.length > 0) {
    // Not enough to warn/block, but has some risk signals — show a toast notification
    if (settings.showNotifications !== false) {
      const topSignal = allSignals.find((s) => s.dangerous || s.suspicious);
      if (topSignal) {
        try {
          await chrome.tabs.sendMessage(tabId, {
            type: "SHOW_NOTIFICATION",
            data: {
              icon: "warning",
              message: topSignal.message,
            },
          });
        } catch (e) {
          // Content script might not be ready
        }
      }
    }
  }

  const result = { score: totalScore, action, signals: allSignals, threatType };
  cacheAnalysis(url, result);
  return result;
}

function determineThreatType(signals) {
  for (const s of signals) {
    if (
      s.type === "brand_impersonation" ||
      s.type === "brand_in_title_mismatch" ||
      s.type === "typosquat"
    )
      return "phishing";
    if (s.type === "crypto_miner") return "cryptominer";
    if (s.type === "malware_download") return "malware";
  }
  // Check for phishing indicators
  if (
    signals.some((s) => s.message && s.message.toLowerCase().includes("phish"))
  )
    return "phishing";
  if (
    signals.some((s) => s.message && s.message.toLowerCase().includes("scam"))
  )
    return "scam";
  return "suspicious";
}

// ========== Block Action ==========

async function handleBlockAction(tabId, url, analysis) {
  await addBlockedSite({
    url,
    reason: analysis.signals.map((s) => s.message).join("; "),
    threatScore: analysis.score,
    threatType: analysis.threatType,
  });

  // Redirect to blocked page
  const blockedPageUrl =
    chrome.runtime.getURL("src/blocked/blocked.html") +
    `?url=${encodeURIComponent(url)}` +
    `&score=${analysis.score}` +
    `&type=${encodeURIComponent(analysis.threatType)}` +
    `&reasons=${encodeURIComponent(
      JSON.stringify(analysis.signals.map((s) => s.message)),
    )}`;

  try {
    await chrome.tabs.update(tabId, { url: blockedPageUrl });
  } catch (e) {
    console.error("[ShieldGuard] Failed to redirect to blocked page:", e);
  }
}

// ========== Badge Updates ==========

function updateBadge(tabId, score, action) {
  if (!tabId) return;

  let color, text;
  if (action === "block") {
    color = "#EF4444";
    text = "✗";
  } else if (action === "warn") {
    color = "#F59E0B";
    text = "!";
  } else if (score <= 20) {
    color = "#22C55E";
    text = "✓";
  } else if (score <= 50) {
    color = "#F59E0B";
    text = score.toString();
  } else {
    color = "#EF4444";
    text = score.toString();
  }

  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeText({ text, tabId });
}

// ========== Message Handling ==========

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab?.id;

  switch (message.type) {
    case "CONTENT_ANALYSIS_RESULT":
      // Content script finished analyzing the page
      processContentAnalysis(tabId, message.url, message.signals)
        .then((result) => sendResponse(result))
        .catch((err) => {
          console.error("[ShieldGuard] Analysis error:", err);
          sendResponse({
            score: 0,
            action: "allow",
            signals: [],
            threatType: "safe",
          });
        });
      return true; // Async response

    case "GET_SITE_ANALYSIS":
      // Popup requesting current analysis for a URL
      const cached = getCachedAnalysis(message.url);
      if (cached) {
        sendResponse(cached);
        return true;
      }

      analyzeUrl(message.url, tabId)
        .then((result) => sendResponse(result))
        .catch((err) =>
          sendResponse({
            score: 0,
            action: "allow",
            signals: [],
            threatType: "safe",
          }),
        );
      return true;

    case "GET_TAB_ANALYSIS":
      // Popup requesting analysis for a tab
      if (message.url) {
        processContentAnalysis(
          message.tabId || tabId,
          message.url,
          message.signals || [],
        )
          .then((result) => sendResponse(result))
          .catch((err) =>
            sendResponse({
              score: 0,
              action: "allow",
              signals: [],
              threatType: "safe",
            }),
          );
      } else {
        sendResponse({
          score: 0,
          action: "allow",
          signals: [],
          threatType: "safe",
        });
      }
      return true;

    case "NOTIFICATION":
      // Show a notification toast
      if (message.notification) {
        try {
          chrome.tabs.sendMessage(tabId, {
            type: "SHOW_NOTIFICATION",
            data: message.notification,
          });
        } catch (e) {
          /* ignore */
        }
      }
      sendResponse({ ok: true });
      return false;

    case "WHITELIST_SITE":
      import("../shared/storage.js")
        .then(async (storage) => {
          try {
            await storage.addToWhitelist(message.domain);
            updateBadge(tabId, 0, "allow");
            console.log("[ShieldGuard] Whitelisted domain:", message.domain);
            sendResponse({ ok: true });
          } catch (err) {
            console.error("[ShieldGuard] Error whitelisting domain:", err);
            sendResponse({ ok: false, error: err.message });
          }
        })
        .catch((err) => {
          console.error("[ShieldGuard] Failed to import storage module:", err);
          sendResponse({ ok: false, error: "Failed to import storage" });
        });
      return true;

    case "REPORT_SITE":
      // In a real extension, this would send to a backend
      addActivity({
        url: message.url,
        action: "reported",
        severity: "info",
        details: `User reported: ${message.reason || "No reason given"}`,
      }).then(() => sendResponse({ ok: true }));
      return true;

    case "OPEN_DASHBOARD":
      chrome.tabs.create({
        url: chrome.runtime.getURL("src/dashboard/dashboard.html"),
      });
      sendResponse({ ok: true });
      return false;

    case "SYNC_BLACKLIST_RULES":
      // Dashboard or popup changed the blacklist — re-sync declarativeNetRequest rules
      syncBlacklistRules()
        .then(() => sendResponse({ ok: true }))
        .catch((err) => {
          console.error("[ShieldGuard] Failed to sync blacklist rules:", err);
          sendResponse({ error: err.message });
        });
      return true; // async response

    default:
      sendResponse({ error: "Unknown message type" });
      return false;
  }
});

// ========== Web Navigation Listeners ==========

// When declarativeNetRequest redirects to blocked.html, record the block stats
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;

  // Check if this is our blocked page being loaded (from a DNR redirect)
  if (details.url.includes("src/blocked/blocked.html")) {
    try {
      const urlObj = new URL(details.url);
      const originalUrl = urlObj.searchParams.get("url");
      if (originalUrl) {
        await recordSiteScan();
        await addScanRecord({
          url: originalUrl,
          threatScore: 100,
          threatType: "blocked",
          action: "blocked",
        });
        await addActivity({
          url: originalUrl,
          action: "blocked",
          severity: "critical",
          details: "User-blacklisted domain",
        });
        await recordThreatBlocked("malware");
      }
    } catch (e) {
      console.error("[ShieldGuard] Error recording blacklist block:", e);
    }
    return;
  }

  // For non-blocked navigations, skip non-http(s) URLs
  const protectionEnabled = await isProtectionEnabled();
  if (!protectionEnabled) return;

  const hostname = extractDomain(details.url);
  if (
    !hostname ||
    hostname === "" ||
    details.url.startsWith("chrome://") ||
    details.url.startsWith("chrome-extension://")
  )
    return;

  // If somehow a blacklisted domain slips past DNR (shouldn't happen),
  // catch it here as a fallback
  if (await isUserBlacklisted(hostname)) {
    await recordSiteScan();
    await addScanRecord({
      url: details.url,
      threatScore: 100,
      threatType: "blocked",
      action: "blocked",
    });
    await addActivity({
      url: details.url,
      action: "blocked",
      severity: "critical",
      details: "User-blacklisted domain",
    });
    await recordThreatBlocked("malware");
    await handleBlockAction(details.tabId, details.url, {
      score: 100,
      action: "block",
      signals: [{ type: "user_blacklist", message: "User-blacklisted domain" }],
      threatType: "malware",
    });
  }
});

// After page loads: set a quick "safe" badge.
// Domain-only fallback keeps basic alerts/blocks working even if content scanning
// does not report (e.g. module/script load issues).
chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return;

  const protectionEnabled = await isProtectionEnabled();
  if (!protectionEnabled) return;

  const hostname = extractDomain(details.url);
  if (
    !hostname ||
    hostname === "" ||
    details.url.startsWith("chrome://") ||
    details.url.startsWith("chrome-extension://")
  )
    return;

  // Blacklist is handled by onBeforeNavigate (DNR redirect), so skip here.
  if (await isUserBlacklisted(hostname)) return;

  const settings = await getSettings();
  const thresholds = THRESHOLDS[settings.protectionLevel] || THRESHOLDS.medium;

  const schemeCompleted = details.url.startsWith("http://") ? "http" : "https";
  const domainResult = analyzeDomain(hostname, schemeCompleted);

  if (domainResult.trusted) {
    updateBadge(details.tabId, 0, "allow");
    return;
  }

  if (domainResult.block) {
    const result = {
      score: 100,
      action: "block",
      signals: domainResult.signals,
      threatType: "suspicious",
    };
    cacheAnalysis(details.url, result);

    await recordSiteScan();
    await addScanRecord({
      url: details.url,
      threatScore: 100,
      threatType: "blocked",
      action: "blocked",
    });
    await addActivity({
      url: details.url,
      action: "blocked",
      severity: "critical",
      details: domainResult.signals.map((s) => s.message).join("; "),
    });
    await recordThreatBlocked("suspicious");

    await handleBlockAction(details.tabId, details.url, result);
    return;
  }

  // No hard block: show domain-only alerts.
  const shouldWarnByScore = domainResult.score >= thresholds.warn;
  const action = shouldWarnByScore ? "warn" : "allow";
  updateBadge(details.tabId, domainResult.score, action);

  const signalTypes = new Set((domainResult.signals || []).map((s) => s.type));

  const wantsBanner = settings.showWarningBanners !== false;
  const wantsToast = settings.showNotifications !== false;

  const showInsecureHttp = signalTypes.has("insecure_http");
  const showSuspiciousTld = signalTypes.has("suspicious_tld");
  const showPunycode = signalTypes.has("punycode");
  const showMissingTld = signalTypes.has("missing_tld");

  // If it's missing a valid TLD, block even with only domain-level signals.
  if (showMissingTld) {
    const result = {
      score: 100,
      action: "block",
      signals: domainResult.signals,
      threatType: "suspicious",
    };
    cacheAnalysis(details.url, result);

    await recordSiteScan();
    await addScanRecord({
      url: details.url,
      threatScore: 100,
      threatType: "blocked",
      action: "blocked",
    });
    await addActivity({
      url: details.url,
      action: "blocked",
      severity: "critical",
      details: domainResult.signals.map((s) => s.message).join("; "),
    });
    await recordThreatBlocked("suspicious");
    await handleBlockAction(details.tabId, details.url, result);
    return;
  }

  // In maximum protection, block suspicious-TLD lookalikes aggressively.
  if (showSuspiciousTld && settings.protectionLevel === "paranoid") {
    const result = {
      score: 90,
      action: "block",
      signals: domainResult.signals,
      threatType: "suspicious",
    };
    cacheAnalysis(details.url, result);

    await recordSiteScan();
    await addScanRecord({
      url: details.url,
      threatScore: 90,
      threatType: "blocked",
      action: "blocked",
    });
    await addActivity({
      url: details.url,
      action: "blocked",
      severity: "critical",
      details: domainResult.signals.map((s) => s.message).join("; "),
    });
    await recordThreatBlocked("suspicious");
    await handleBlockAction(details.tabId, details.url, result);
    return;
  }

  if (
    wantsBanner &&
    (shouldWarnByScore ||
      showInsecureHttp ||
      showSuspiciousTld ||
      showPunycode ||
      showMissingTld)
  ) {
    try {
      await chrome.tabs.sendMessage(details.tabId, {
        type: "SHOW_WARNING_BANNER",
        data: {
          score: domainResult.score,
          signals: domainResult.signals || [],
          threatType: "suspicious",
        },
      });
    } catch {
      // Content script might not be ready.
    }
  } else if (
    wantsToast &&
    (showInsecureHttp || showSuspiciousTld || showPunycode)
  ) {
    const top = (domainResult.signals || []).find(
      (s) =>
        s.type === "insecure_http" ||
        s.type === "suspicious_tld" ||
        s.type === "punycode",
    );
    if (top) {
      try {
        await chrome.tabs.sendMessage(details.tabId, {
          type: "SHOW_NOTIFICATION",
          data: { icon: "warning", message: top.message },
        });
      } catch {
        // ignore
      }
    }
  }
});

console.log("[ShieldGuard] Service worker loaded");
