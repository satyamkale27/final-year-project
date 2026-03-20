// ShieldGuard — Domain Utilities
// Handles domain extraction, matching, and typosquat detection

import TRUSTED_DOMAINS from "../data/trusted-domains.js";
import BRAND_DOMAINS from "../data/brand-domains.js";
import SUSPICIOUS_TLDS from "../data/suspicious-tlds.js";

/**
 * Extract the registrable domain (eTLD+1) from a URL.
 * e.g. "https://login.chase.com/auth" → "chase.com"
 * e.g. "https://paypal.com.evil.com/steal" → "evil.com"
 */
export function extractDomain(url) {
  try {
    const urlObj = new URL(url);
    return urlObj.hostname.toLowerCase();
  } catch {
    return "";
  }
}

/**
 * Get the registrable domain (eTLD+1) — simplified version.
 * For proper implementation, use the Public Suffix List.
 */
export function getRegistrableDomain(hostname) {
  if (!hostname) return "";
  const parts = hostname.split(".");
  // Handle co.uk, co.in, com.au etc.
  const ccSLDs = [
    "co.uk",
    "co.in",
    "com.au",
    "co.jp",
    "com.br",
    "co.nz",
    "co.za",
    "org.uk",
    "net.au",
    "org.au",
    "ac.uk",
    "gov.uk",
    "com.sg",
    "com.hk",
    "co.kr",
    "com.tw",
    "com.mx",
    "com.ar",
    "co.id",
    "com.my",
  ];
  const lastTwo = parts.slice(-2).join(".");
  if (ccSLDs.includes(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  if (parts.length >= 2) {
    return parts.slice(-2).join(".");
  }
  return hostname;
}

/**
 * Check if a domain is in the trusted whitelist.
 */
export function isTrustedDomain(hostname) {
  if (!hostname) return false;
  const regDomain = getRegistrableDomain(hostname);
  // Check exact hostname first, then registrable domain
  return !!(TRUSTED_DOMAINS[hostname] || TRUSTED_DOMAINS[regDomain]);
}

/**
 * Calculate Levenshtein distance between two strings.
 */
export function levenshteinDistance(a, b) {
  const matrix = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) =>
      i === 0 ? j : j === 0 ? i : 0
    )
  );
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost
      );
    }
  }
  return matrix[a.length][b.length];
}

// Common homoglyph substitutions
const HOMOGLYPHS = {
  a: ["а", "ą", "à", "á", "â", "ã", "ä", "å", "@"], // Cyrillic 'а' etc.
  e: ["е", "ё", "è", "é", "ê", "ë", "3"],
  o: ["о", "ö", "ó", "ô", "õ", "0"],
  i: ["і", "ì", "í", "î", "ï", "1", "l", "!"],
  l: ["1", "i", "I", "|", "ℓ"],
  c: ["с", "ç"], // Cyrillic 'с'
  p: ["р"], // Cyrillic 'р'
  s: ["ѕ", "$", "5"],
  u: ["υ", "ü", "ú", "ù", "û"],
  n: ["п", "ñ"],
  g: ["ɡ", "9"],
  y: ["у", "ý", "ÿ"],
  d: ["ԁ"],
  b: ["Ь", "6"],
  w: ["ω", "ш"],
  k: ["κ"],
  t: ["τ", "+"],
  r: ["г"],
  x: ["х"], // Cyrillic 'х'
};

/**
 * Normalize a domain by replacing homoglyphs with ASCII equivalents.
 */
export function normalizeHomoglyphs(domain) {
  let normalized = domain.toLowerCase();
  for (const [ascii, glyphs] of Object.entries(HOMOGLYPHS)) {
    for (const glyph of glyphs) {
      normalized = normalized.replaceAll(glyph, ascii);
    }
  }
  // Also normalize common number-for-letter substitutions
  normalized = normalized
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s");
  return normalized;
}

/**
 * Check if a domain is a typosquat of any known brand.
 * Returns { isTyposquat: true, brand: 'paypal', originalDomain: 'paypal.com', type: 'levenshtein' }
 */
export function detectTyposquat(hostname) {
  if (!hostname) return { isTyposquat: false };

  const regDomain = getRegistrableDomain(hostname);
  const domainName = regDomain.split(".")[0]; // e.g., "paypa1" from "paypa1.com"
  const normalizedDomain = normalizeHomoglyphs(domainName);

  for (const [brand, info] of Object.entries(BRAND_DOMAINS)) {
    for (const legDomain of info.domains) {
      const legName = legDomain.split(".")[0]; // e.g., "paypal" from "paypal.com"

      // Skip if it's actually the legitimate domain
      if (
        regDomain === legDomain ||
        hostname === legDomain ||
        hostname.endsWith("." + legDomain)
      ) {
        return { isTyposquat: false };
      }

      // 1. Homoglyph check
      if (normalizedDomain === legName && domainName !== legName) {
        return {
          isTyposquat: true,
          brand,
          originalDomain: legDomain,
          type: "homoglyph",
          confidence: "high",
        };
      }

      // 2. Levenshtein distance check (edit distance 1-2)
      const distance = levenshteinDistance(domainName, legName);
      if (distance > 0 && distance <= 2 && legName.length >= 4) {
        return {
          isTyposquat: true,
          brand,
          originalDomain: legDomain,
          type: "levenshtein",
          distance,
          confidence: distance === 1 ? "high" : "medium",
        };
      }

      // 3. Combo-squatting: brand name + extra keywords
      const comboKeywords = [
        "login",
        "secure",
        "verify",
        "account",
        "update",
        "confirm",
        "signin",
        "signup",
        "auth",
        "alert",
        "support",
        "help",
        "recovery",
        "reset",
        "billing",
        "payment",
        "security",
        "center",
      ];
      for (const kw of comboKeywords) {
        if (
          domainName.includes(legName) &&
          domainName.includes(kw) &&
          domainName !== legName
        ) {
          return {
            isTyposquat: true,
            brand,
            originalDomain: legDomain,
            type: "combo-squat",
            keyword: kw,
            confidence: "high",
          };
        }
      }
    }

    // 4. Check brand keywords in subdomain pattern: brand.something.com
    for (const keyword of info.keywords) {
      const kwNorm = keyword.replace(/\s+/g, "");
      if (
        domainName.includes(kwNorm) &&
        !info.domains.some((d) => regDomain === d)
      ) {
        // Only flag if it's not a legitimate domain for this brand
        if (kwNorm.length >= 5) {
          // Avoid short keyword false positives
          return {
            isTyposquat: true,
            brand,
            originalDomain: info.domains[0],
            type: "keyword-squat",
            keyword,
            confidence: "medium",
          };
        }
      }
    }
  }

  return { isTyposquat: false };
}

/**
 * Check if a domain has a suspicious TLD.
 */
export function hasSuspiciousTLD(hostname) {
  const lower = hostname.toLowerCase();
  for (const tld of SUSPICIOUS_TLDS) {
    if (lower.endsWith(tld)) {
      return { suspicious: true, tld };
    }
  }
  return { suspicious: false };
}

/**
 * Check if a URL uses Punycode (IDN homograph attack indicator).
 */
export function isPunycode(hostname) {
  return hostname.startsWith("xn--") || hostname.includes(".xn--");
}

/**
 * Get all domain-level risk signals for a hostname.
 * @param {string} hostname
 * @param {string} [scheme] - 'http' or 'https' (pass the protocol to detect insecure connections)
 */
export function analyzeDomain(hostname, scheme) {
  const signals = [];
  let score = 0;

  // 1. Whitelist check — if trusted, return immediately with zero score
  if (isTrustedDomain(hostname)) {
    return {
      trusted: true,
      score: 0,
      signals: [{ type: "whitelist", message: "Trusted domain", safe: true }],
    };
  }

  // 1b. HTTP (non-HTTPS) detection — insecure connection
  if (scheme === "http") {
    score += 20;
    signals.push({
      type: "insecure_http",
      message: "Site uses insecure HTTP connection (no encryption)",
      weight: 20,
      dangerous: true,
    });
  }

  // 2. Typosquat detection
  const typo = detectTyposquat(hostname);
  if (typo.isTyposquat) {
    const weight = typo.confidence === "high" ? 40 : 25;
    score += weight;
    signals.push({
      type: "typosquat",
      message: `Looks like ${typo.originalDomain} (${typo.type})`,
      brand: typo.brand,
      weight,
      dangerous: true,
    });
  }

  // 3. Suspicious TLD
  const tld = hasSuspiciousTLD(hostname);
  if (tld.suspicious) {
    score += 15;
    signals.push({
      type: "suspicious_tld",
      message: `Uses suspicious TLD: ${tld.tld}`,
      weight: 15,
      dangerous: true,
    });
  }

  // 4. Punycode / IDN
  if (isPunycode(hostname)) {
    score += 20;
    signals.push({
      type: "punycode",
      message: "Uses Punycode (possible IDN homograph attack)",
      weight: 20,
      dangerous: true,
    });
  }

  // 5. IP address as hostname — immediate block
  // Legitimate sites always use domain names. Raw IP addresses are a strong
  // indicator of phishing, C2 servers, or malicious infrastructure.
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6Regex = /^([0-9a-f:]+:+)+[0-9a-f]+$/i;
  if (ipv4Regex.test(hostname) || ipv6Regex.test(hostname)) {
    return {
      trusted: false,
      score: 100,
      block: true,
      signals: [
        {
          type: "ip_address",
          message: "Site uses raw IP address instead of domain name — blocked",
          weight: 100,
          dangerous: true,
        },
      ],
    };
  }

  // 6. Very long domain (often used for deception)
  if (hostname.length > 50) {
    score += 10;
    signals.push({
      type: "long_domain",
      message: "Unusually long domain name",
      weight: 10,
      suspicious: true,
    });
  }

  // 7. Excessive subdomains
  const parts = hostname.split(".");
  if (parts.length > 4) {
    score += 10;
    signals.push({
      type: "excessive_subdomains",
      message: `Has ${parts.length} levels of subdomains`,
      weight: 10,
      suspicious: true,
    });
  }

  // 8. Missing/invalid TLD-like structure (common in deceptive or lookalike hosts)
  // This is intentionally conservative: only flags hostnames with no dots or a too-short last segment.
  const hostParts = hostname.split(".");
  const lastSeg = hostParts[hostParts.length - 1] || "";
  if (hostParts.length < 2 || lastSeg.length < 2) {
    score += 20;
    signals.push({
      type: "missing_tld",
      message: "Hostname structure appears to be missing a valid top-level domain",
      weight: 20,
      suspicious: true,
    });
  }

  return { trusted: false, score, signals };
}
