// ShieldGuard — Chrome Storage Wrapper
// Provides clean async API for chrome.storage.local operations

const STORAGE_KEYS = {
  SETTINGS: "sg_settings",
  STATS: "sg_stats",
  SCAN_HISTORY: "sg_scan_history",
  BLOCKED_SITES: "sg_blocked_sites",
  USER_WHITELIST: "sg_user_whitelist",
  USER_BLACKLIST: "sg_user_blacklist",
  PROTECTION_ENABLED: "sg_protection_enabled",
  RECENT_ACTIVITY: "sg_recent_activity",
};

// Default settings
const DEFAULT_SETTINGS = {
  protectionLevel: "medium", // low, medium, high, paranoid
  enableUrlChecking: true,
  enablePhishingDetection: true,
  enableDownloadBlocking: true,
  enableCryptoMinerBlocking: true,
  enableScriptAnalysis: true,
  enableSslChecking: true,
  showWarningBanners: true,
  showNotifications: true,
  playSoundOnBlock: false,
  desktopNotifications: true,
  notificationSound: false,
};

const DEFAULT_STATS = {
  sitesScannedTotal: 0,
  sitesScannedToday: 0,
  threatsBlockedTotal: 0,
  threatsBlockedToday: 0,
  downloadsBlockedTotal: 0,
  downloadsBlockedToday: 0,
  protectionStartDate: Date.now(),
  lastResetDate: new Date().toDateString(),
  dailyThreats: [], // last 30 days: [{ date, count }]
  threatTypes: {
    // distribution
    phishing: 0,
    malware: 0,
    scam: 0,
    cryptominer: 0,
    suspicious: 0,
  },
};

// ========== Generic Storage Helpers ==========

async function get(key, defaultValue = null) {
  try {
    const result = await chrome.storage.local.get(key);
    return result[key] !== undefined ? result[key] : defaultValue;
  } catch (e) {
    console.error("[ShieldGuard] Storage get error:", e);
    return defaultValue;
  }
}

async function set(key, value) {
  try {
    await chrome.storage.local.set({ [key]: value });
  } catch (e) {
    console.error("[ShieldGuard] Storage set error:", e);
  }
}

// ========== Settings ==========

export async function getSettings() {
  const settings = await get(STORAGE_KEYS.SETTINGS, {});
  return { ...DEFAULT_SETTINGS, ...settings };
}

export async function updateSettings(partial) {
  const current = await getSettings();
  const updated = { ...current, ...partial };
  await set(STORAGE_KEYS.SETTINGS, updated);
  return updated;
}

// ========== Protection Toggle ==========

export async function isProtectionEnabled() {
  return await get(STORAGE_KEYS.PROTECTION_ENABLED, true);
}

export async function setProtectionEnabled(enabled) {
  await set(STORAGE_KEYS.PROTECTION_ENABLED, enabled);
}

// ========== Stats ==========

export async function getStats() {
  const stats = await get(STORAGE_KEYS.STATS, { ...DEFAULT_STATS });
  // Reset daily counters if new day
  const today = new Date().toDateString();
  if (stats.lastResetDate !== today) {
    stats.sitesScannedToday = 0;
    stats.threatsBlockedToday = 0;
    stats.downloadsBlockedToday = 0;
    stats.lastResetDate = today;
    await set(STORAGE_KEYS.STATS, stats);
  }
  return stats;
}

export async function incrementStat(statName, amount = 1) {
  const stats = await getStats();
  if (stats[statName] !== undefined) {
    stats[statName] += amount;
  }
  await set(STORAGE_KEYS.STATS, stats);
  return stats;
}

export async function recordThreatBlocked(threatType) {
  const stats = await getStats();
  stats.threatsBlockedTotal += 1;
  stats.threatsBlockedToday += 1;
  if (stats.threatTypes[threatType] !== undefined) {
    stats.threatTypes[threatType] += 1;
  }
  // Update daily chart data
  const today = new Date().toISOString().split("T")[0];
  const dayEntry = stats.dailyThreats.find((d) => d.date === today);
  if (dayEntry) {
    dayEntry.count += 1;
  } else {
    stats.dailyThreats.push({ date: today, count: 1 });
    // Keep only last 30 days
    if (stats.dailyThreats.length > 30) {
      stats.dailyThreats = stats.dailyThreats.slice(-30);
    }
  }
  await set(STORAGE_KEYS.STATS, stats);
  return stats;
}

export async function recordSiteScan() {
  const stats = await getStats();
  stats.sitesScannedTotal += 1;
  stats.sitesScannedToday += 1;
  await set(STORAGE_KEYS.STATS, stats);
}

export async function recordDownloadBlocked() {
  const stats = await getStats();
  stats.downloadsBlockedTotal += 1;
  stats.downloadsBlockedToday += 1;
  await set(STORAGE_KEYS.STATS, stats);
}

// ========== Scan History ==========

export async function getScanHistory() {
  return await get(STORAGE_KEYS.SCAN_HISTORY, []);
}

export async function addScanRecord(record) {
  const history = await getScanHistory();
  history.unshift({
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
    timestamp: Date.now(),
    ...record,
  });
  // Keep last 1000 records
  if (history.length > 1000) {
    history.length = 1000;
  }
  await set(STORAGE_KEYS.SCAN_HISTORY, history);
}

export async function clearScanHistory() {
  await set(STORAGE_KEYS.SCAN_HISTORY, []);
}

// ========== Blocked Sites ==========

export async function getBlockedSites() {
  return await get(STORAGE_KEYS.BLOCKED_SITES, []);
}

export async function addBlockedSite(siteRecord) {
  const sites = await getBlockedSites();
  sites.unshift({
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
    timestamp: Date.now(),
    ...siteRecord,
  });
  if (sites.length > 500) {
    sites.length = 500;
  }
  await set(STORAGE_KEYS.BLOCKED_SITES, sites);
}

export async function removeBlockedSite(id) {
  const sites = await getBlockedSites();
  const filtered = sites.filter((s) => s.id !== id);
  await set(STORAGE_KEYS.BLOCKED_SITES, filtered);
}

export async function clearBlockedSites() {
  await set(STORAGE_KEYS.BLOCKED_SITES, []);
}

// ========== User Whitelist ==========

export async function getUserWhitelist() {
  return await get(STORAGE_KEYS.USER_WHITELIST, []);
}

export async function addToWhitelist(domain) {
  const list = await getUserWhitelist();
  const normalized = domain.toLowerCase().trim();
  if (!list.includes(normalized)) {
    list.push(normalized);
    await set(STORAGE_KEYS.USER_WHITELIST, list);
  }
  return list;
}

export async function removeFromWhitelist(domain) {
  const list = await getUserWhitelist();
  const filtered = list.filter((d) => d !== domain.toLowerCase().trim());
  await set(STORAGE_KEYS.USER_WHITELIST, filtered);
  return filtered;
}

export async function isUserWhitelisted(domain) {
  const list = await getUserWhitelist();
  const normalized = domain.toLowerCase().trim();
  return list.some((d) => normalized === d || normalized.endsWith("." + d));
}

export async function importWhitelist(domains) {
  const list = await getUserWhitelist();
  const unique = [
    ...new Set([...list, ...domains.map((d) => d.toLowerCase().trim())]),
  ];
  await set(STORAGE_KEYS.USER_WHITELIST, unique);
  return unique;
}

// ========== User Blacklist ==========

export async function getUserBlacklist() {
  return await get(STORAGE_KEYS.USER_BLACKLIST, []);
}

export async function addToBlacklist(domain) {
  const list = await getUserBlacklist();
  const normalized = domain.toLowerCase().trim();
  if (!list.includes(normalized)) {
    list.push(normalized);
    await set(STORAGE_KEYS.USER_BLACKLIST, list);
  }
  return list;
}

export async function removeFromBlacklist(domain) {
  const list = await getUserBlacklist();
  const filtered = list.filter((d) => d !== domain.toLowerCase().trim());
  await set(STORAGE_KEYS.USER_BLACKLIST, filtered);
  return filtered;
}

export async function isUserBlacklisted(domain) {
  const list = await getUserBlacklist();
  const normalized = domain.toLowerCase().trim();
  return list.some((d) => normalized === d || normalized.endsWith("." + d));
}

export async function importBlacklist(domains) {
  const list = await getUserBlacklist();
  const unique = [
    ...new Set([...list, ...domains.map((d) => d.toLowerCase().trim())]),
  ];
  await set(STORAGE_KEYS.USER_BLACKLIST, unique);
  return unique;
}

// ========== Recent Activity ==========

export async function getRecentActivity(limit = 50) {
  const activity = await get(STORAGE_KEYS.RECENT_ACTIVITY, []);
  return activity.slice(0, limit);
}

export async function addActivity(activity) {
  const list = await get(STORAGE_KEYS.RECENT_ACTIVITY, []);
  list.unshift({
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
    timestamp: Date.now(),
    ...activity,
  });
  if (list.length > 200) {
    list.length = 200;
  }
  await set(STORAGE_KEYS.RECENT_ACTIVITY, list);
}

// ========== Export / Clear All ==========

export async function exportAllData() {
  const data = await chrome.storage.local.get(null);
  return JSON.stringify(data, null, 2);
}

export async function clearAllData() {
  await chrome.storage.local.clear();
}

export async function resetStats() {
  await set(STORAGE_KEYS.STATS, { ...DEFAULT_STATS });
}

export { STORAGE_KEYS, DEFAULT_SETTINGS, DEFAULT_STATS };
