// ShieldGuard — Content Main (injected into every page)
// Orchestrates page analysis and UI injection (banner, notifications)

(function () {
  "use strict";

  // Prevent double injection
  if (window.__shieldguard_injected) return;
  window.__shieldguard_injected = true;

  // Skip chrome:// and extension pages
  const url = window.location.href;
  if (
    url.startsWith("chrome://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("about:")
  )
    return;

  // ========== Page Analyzer ==========

  const URGENCY_PATTERNS = [
    /your\s+account\s+(has been|is|was)\s+(suspended|locked|compromised|limited|restricted|disabled)/i,
    /verify\s+your\s+(identity|account|information|email|phone)\s*(immediately|now|within|today)?/i,
    /unauthorized\s+(access|activity|transaction|login|sign[- ]?in)/i,
    /\b(act\s+now|immediate\s+action|urgent|expires?\s+in|time\s+sensitive)\b/i,
    /failure\s+to\s+(verify|respond|act|confirm|update)\s+will\s+result/i,
    /your\s+(card|account|access)\s+(will\s+be|has\s+been)\s+(closed|deactivated|blocked|suspended)/i,
    /confirm\s+your\s+(payment|billing|identity|card)\s+information/i,
    /within\s+\d+\s+(hours?|days?|minutes?)/i,
    /click\s+(here|below)\s+to\s+(verify|confirm|restore|unlock|update|secure)/i,
    /unusual\s+(activity|sign[- ]?in|login)\s+(detected|noticed|found)/i,
    /security\s+alert[:\s]/i,
    /we\s+(detected|noticed|found)\s+(suspicious|unusual)/i,
    /your\s+password\s+(has\s+been|was)\s+(compromised|leaked|exposed)/i,
  ];

  // Brand domains mapping (inline for content script isolation)
  const BRAND_INFO = {
    paypal: { domains: ["paypal.com", "paypal.me"], names: ["PayPal"] },
    amazon: {
      domains: [
        "amazon.com",
        "amazon.co.uk",
        "amazon.de",
        "amazon.in",
        "amazon.co.jp",
        "amazon.fr",
        "amazon.ca",
        "amazon.com.au",
      ],
      names: ["Amazon"],
    },
    apple: {
      domains: ["apple.com", "icloud.com"],
      names: ["Apple ID", "iCloud", "Apple"],
    },
    google: {
      domains: ["google.com", "accounts.google.com", "gmail.com"],
      names: ["Google", "Gmail"],
    },
    microsoft: {
      domains: [
        "microsoft.com",
        "live.com",
        "outlook.com",
        "office.com",
        "office365.com",
      ],
      names: ["Microsoft", "Outlook", "Office 365", "OneDrive"],
    },
    netflix: { domains: ["netflix.com"], names: ["Netflix"] },
    chase: { domains: ["chase.com"], names: ["Chase", "JPMorgan"] },
    bankofamerica: {
      domains: ["bankofamerica.com"],
      names: ["Bank of America"],
    },
    wellsfargo: { domains: ["wellsfargo.com"], names: ["Wells Fargo"] },
    instagram: { domains: ["instagram.com"], names: ["Instagram"] },
    facebook: {
      domains: ["facebook.com", "fb.com"],
      names: ["Facebook", "Meta"],
    },
    twitter: { domains: ["twitter.com", "x.com"], names: ["Twitter"] },
    linkedin: { domains: ["linkedin.com"], names: ["LinkedIn"] },
    ebay: { domains: ["ebay.com", "ebay.co.uk"], names: ["eBay"] },
    walmart: { domains: ["walmart.com"], names: ["Walmart"] },
    coinbase: { domains: ["coinbase.com"], names: ["Coinbase"] },
    binance: { domains: ["binance.com"], names: ["Binance"] },
    discord: { domains: ["discord.com", "discord.gg"], names: ["Discord"] },
    spotify: { domains: ["spotify.com"], names: ["Spotify"] },
    dropbox: { domains: ["dropbox.com"], names: ["Dropbox"] },
    github: { domains: ["github.com"], names: ["GitHub"] },
    stripe: { domains: ["stripe.com"], names: ["Stripe"] },
    zoom: { domains: ["zoom.us", "zoom.com"], names: ["Zoom"] },
    hdfc: { domains: ["hdfcbank.com"], names: ["HDFC Bank", "HDFC"] },
    icici: { domains: ["icicibank.com"], names: ["ICICI Bank", "ICICI"] },
    sbi: {
      domains: ["sbi.co.in", "onlinesbi.com"],
      names: ["SBI", "State Bank of India"],
    },
    flipkart: { domains: ["flipkart.com"], names: ["Flipkart"] },
    paytm: { domains: ["paytm.com"], names: ["Paytm"] },
  };

  // Known payment domains (card forms are legitimate here)
  const KNOWN_PAYMENT_DOMAINS_SET = new Set([
    "paypal.com",
    "stripe.com",
    "js.stripe.com",
    "checkout.stripe.com",
    "square.com",
    "squareup.com",
    "braintreepayments.com",
    "adyen.com",
    "checkout.com",
    "worldpay.com",
    "authorize.net",
    "razorpay.com",
    "payu.com",
    "ccavenue.com",
    "instamojo.com",
    "billdesk.com",
    "paytm.com",
    "phonepe.com",
    "klarna.com",
    "afterpay.com",
    "affirm.com",
    "amazon.com",
    "amazon.co.uk",
    "amazon.de",
    "amazon.in",
    "amazon.co.jp",
    "amazon.fr",
    "amazon.ca",
    "ebay.com",
    "walmart.com",
    "target.com",
    "bestbuy.com",
    "costco.com",
    "newegg.com",
    "etsy.com",
    "shopify.com",
    "myshopify.com",
    "flipkart.com",
    "myntra.com",
    "ajio.com",
    "nykaa.com",
    "netflix.com",
    "spotify.com",
    "hulu.com",
    "disneyplus.com",
    "apple.com",
    "youtube.com",
    "booking.com",
    "airbnb.com",
    "expedia.com",
    "hotels.com",
    "doordash.com",
    "ubereats.com",
    "grubhub.com",
    "swiggy.com",
    "zomato.com",
    "steampowered.com",
    "store.steampowered.com",
    "epicgames.com",
    "adobe.com",
    "aws.amazon.com",
    "cloud.google.com",
    "azure.com",
    "digitalocean.com",
    "vercel.com",
    "netlify.com",
  ]);

  function getRegistrableDomain(hostname) {
    if (!hostname) return "";
    const parts = hostname.split(".");
    const ccSLDs = [
      "co.uk",
      "co.in",
      "com.au",
      "co.jp",
      "com.br",
      "co.nz",
      "co.za",
      "org.uk",
      "com.sg",
    ];
    const lastTwo = parts.slice(-2).join(".");
    if (ccSLDs.includes(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    if (parts.length >= 2) return parts.slice(-2).join(".");
    return hostname;
  }

  function isKnownPaymentDomain(hostname) {
    const regDomain = getRegistrableDomain(hostname);
    return (
      KNOWN_PAYMENT_DOMAINS_SET.has(hostname) ||
      KNOWN_PAYMENT_DOMAINS_SET.has(regDomain)
    );
  }

  function isLegitDomainForBrand(brandKey, hostname) {
    const brand = BRAND_INFO[brandKey];
    if (!brand) return false;
    const regDomain = getRegistrableDomain(hostname);
    return brand.domains.some(
      (d) => hostname === d || regDomain === d || hostname.endsWith("." + d),
    );
  }

  // ========== Analysis Functions ==========

  function analyzePasswordFields() {
    const pwFields = document.querySelectorAll('input[type="password"]');
    if (pwFields.length === 0) return null;
    // Password field exists — but this is only suspicious on non-trusted domains
    // The service worker decides whether to count this based on domain score
    return {
      type: "password_field",
      message: `Password input field detected (${pwFields.length} field${
        pwFields.length > 1 ? "s" : ""
      })`,
      weight: 15,
      count: pwFields.length,
    };
  }

  function analyzeCardFields() {
    const hostname = window.location.hostname;
    if (isKnownPaymentDomain(hostname)) return null; // Legitimate — don't flag

    const selectors = [
      'input[autocomplete="cc-number"]',
      'input[autocomplete="cc-exp"]',
      'input[autocomplete="cc-csc"]',
      'input[name*="card" i]',
      'input[name*="credit" i]',
      'input[name*="ccnum" i]',
      'input[name*="cardnumber" i]',
      'input[id*="card-number" i]',
      'input[placeholder*="card number" i]',
      'input[placeholder*="credit card" i]',
      'input[data-checkout*="card" i]',
    ];

    let cardFieldCount = 0;
    for (const sel of selectors) {
      cardFieldCount += document.querySelectorAll(sel).length;
    }

    // Also check for groups of 4-digit inputs (common card number pattern)
    const shortInputs = document.querySelectorAll(
      'input[maxlength="4"][type="text"], input[maxlength="4"][type="tel"]',
    );
    if (shortInputs.length >= 4) {
      // Check if they're grouped together (siblings or near each other)
      cardFieldCount += 1;
    }

    if (cardFieldCount === 0) return null;

    return {
      type: "card_fields_suspicious",
      message: `Card payment fields detected on non-merchant domain`,
      weight: 25,
      count: cardFieldCount,
      dangerous: true,
    };
  }

  function analyzeFormActions() {
    const signals = [];
    const forms = document.querySelectorAll("form");
    const currentOrigin = window.location.origin;
    const currentHostname = window.location.hostname;

    for (const form of forms) {
      const action = form.getAttribute("action") || "";
      const onsubmit = form.getAttribute("onsubmit") || "";

      // 1. Form submits to absolute URL (http/https)
      if (action.startsWith("http")) {
        try {
          const actionUrl = new URL(action);
          if (
            actionUrl.hostname !== currentHostname &&
            !actionUrl.hostname.endsWith(
              "." + getRegistrableDomain(currentHostname),
            )
          ) {
            signals.push({
              type: "form_external_action",
              message: `Form submits data to external domain: ${actionUrl.hostname}`,
              weight: 30,
              target: actionUrl.hostname,
              dangerous: true,
            });
          }
        } catch (e) {
          /* invalid URL */
        }
      }

      // 2. Form submits to IP address
      if (/^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(action)) {
        signals.push({
          type: "form_ip_action",
          message: "Form submits data to raw IP address",
          weight: 30,
          dangerous: true,
        });
      }

      // 3. Form submits to data: or javascript: URI
      if (/^(data:|javascript:)/i.test(action)) {
        signals.push({
          type: "form_obfuscated_action",
          message: "Form uses obfuscated submission target",
          weight: 35,
          dangerous: true,
        });
      }

      // 4. Form on HTTPS page submits to HTTP (downgrade attack)
      if (
        window.location.protocol === "https:" &&
        action.startsWith("http://")
      ) {
        signals.push({
          type: "form_http_downgrade",
          message: "Form submits sensitive data over insecure HTTP connection",
          weight: 30,
          dangerous: true,
        });
      }

      // 5. Form with onsubmit handler that includes external requests (fetch/XMLHttpRequest)
      if (
        onsubmit &&
        (onsubmit.includes("fetch(") ||
          onsubmit.includes("XMLHttpRequest") ||
          onsubmit.includes("$.ajax") ||
          onsubmit.includes("navigator.sendBeacon"))
      ) {
        signals.push({
          type: "form_external_action",
          message: "Form uses JavaScript handler to submit data externally",
          weight: 25,
          dangerous: true,
        });
      }

      // 6. Form with no action + onsubmit sending data (suspicious)
      if (
        !action &&
        onsubmit &&
        (onsubmit.includes("fetch(") || onsubmit.includes("XMLHttpRequest"))
      ) {
        signals.push({
          type: "form_external_action",
          message: "Form has hidden data submission via JavaScript",
          weight: 25,
          dangerous: true,
        });
      }
    }

    // Also detect if current page is HTTP and has password/card fields
    if (window.location.protocol === "http:") {
      const hasPw =
        document.querySelectorAll('input[type="password"]').length > 0;
      const hasCardField =
        document.querySelectorAll(
          'input[autocomplete="cc-number"], input[name*="card" i], input[name*="credit" i], input[placeholder*="card number" i]',
        ).length > 0;

      if (hasPw || hasCardField) {
        signals.push({
          type: "insecure_form_http",
          message: `${
            hasPw ? "Password" : "Payment"
          } form on unencrypted HTTP page — data can be intercepted`,
          weight: 30,
          dangerous: true,
        });
      }
    }

    return signals;
  }

  function analyzeBrandImpersonation() {
    const signals = [];
    const hostname = window.location.hostname;
    const pageTitle = document.title || "";
    const bodyText = (document.body?.innerText || "").substring(0, 5000); // First 5000 chars

    for (const [brandKey, brand] of Object.entries(BRAND_INFO)) {
      if (isLegitDomainForBrand(brandKey, hostname)) continue; // This IS the real site

      for (const brandName of brand.names) {
        // Check title
        if (pageTitle.toLowerCase().includes(brandName.toLowerCase())) {
          signals.push({
            type: "brand_in_title_mismatch",
            message: `Page title mentions "${brandName}" but domain is not ${brand.domains[0]}`,
            weight: 35,
            brand: brandKey,
            dangerous: true,
          });
          break; // One signal per brand is enough
        }

        // Check for login/verify + brand in body (more specific than just brand mention)
        const loginBrandRegex = new RegExp(
          `(sign\\s*in|log\\s*in|verify|confirm|update|secure)\\s+(to\\s+|your\\s+)?${brandName.replace(
            /[.*+?^${}()|[\]\\]/g,
            "\\$&",
          )}`,
          "i",
        );
        if (loginBrandRegex.test(bodyText)) {
          signals.push({
            type: "brand_impersonation",
            message: `Page asks to sign in to "${brandName}" but domain is not ${brand.domains[0]}`,
            weight: 35,
            brand: brandKey,
            dangerous: true,
          });
          break;
        }
      }
    }

    return signals;
  }

  function analyzeUrgencyLanguage() {
    const bodyText = (document.body?.innerText || "").substring(0, 8000);
    let matchCount = 0;
    const matchedPatterns = [];

    for (const pattern of URGENCY_PATTERNS) {
      if (pattern.test(bodyText)) {
        matchCount++;
        matchedPatterns.push(pattern.source.substring(0, 40));
      }
    }

    if (matchCount === 0) return null;

    return {
      type: "urgency_language",
      message: `Urgency/scare language detected (${matchCount} pattern${
        matchCount > 1 ? "s" : ""
      })`,
      weight: Math.min(matchCount * 8, 20),
      count: matchCount,
      suspicious: true,
    };
  }

  function analyzeBrokenNavigation() {
    const links = document.querySelectorAll("a[href]");
    if (links.length < 5) return null; // Too few links to judge

    let brokenCount = 0;
    for (const link of links) {
      const href = link.getAttribute("href") || "";
      if (
        href === "#" ||
        href === "" ||
        href === "javascript:void(0)" ||
        href === "javascript:void(0);" ||
        href === "javascript:;"
      ) {
        brokenCount++;
      }
    }

    const ratio = brokenCount / links.length;
    if (ratio > 0.6 && brokenCount > 5) {
      return {
        type: "broken_navigation",
        message: `${Math.round(
          ratio * 100,
        )}% of links are non-functional (${brokenCount}/${links.length})`,
        weight: 15,
        suspicious: true,
      };
    }

    return null;
  }

  function analyzeHiddenElements() {
    const signals = [];

    // Hidden iframes with login forms
    const iframes = document.querySelectorAll("iframe");
    for (const iframe of iframes) {
      const style = window.getComputedStyle(iframe);
      const width = parseInt(style.width);
      const height = parseInt(style.height);
      if (
        width <= 1 ||
        height <= 1 ||
        style.display === "none" ||
        style.visibility === "hidden"
      ) {
        // Check if it's from a different origin
        const src = iframe.getAttribute("src") || "";
        if (src.startsWith("http") && !src.includes(window.location.hostname)) {
          signals.push({
            type: "hidden_iframe",
            message: "Hidden iframe from external domain detected",
            weight: 20,
            suspicious: true,
          });
        }
      }
    }

    // Hidden inputs with sensitive names (hidden fields collecting data)
    const hiddenInputs = document.querySelectorAll('input[type="hidden"]');
    const sensitiveNames = [
      "password",
      "passwd",
      "pass",
      "pwd",
      "ssn",
      "social_security",
      "cc",
      "credit_card",
      "card_number",
      "cvv",
      "cvc",
      "pin",
      "bankAccount",
      "account_number",
    ];
    for (const input of hiddenInputs) {
      const name = (input.name || "").toLowerCase();
      const id = (input.id || "").toLowerCase();
      if (sensitiveNames.some((sn) => name.includes(sn) || id.includes(sn))) {
        signals.push({
          type: "hidden_sensitive_field",
          message: `Hidden input field with sensitive name: "${
            input.name || input.id
          }"`,
          weight: 20,
          dangerous: true,
        });
      }
    }

    // Also detect password/card fields that are visually hidden (display:none, visibility:hidden, opacity:0)
    const allPasswordFields = document.querySelectorAll(
      'input[type="password"]',
    );
    const allCardFields = document.querySelectorAll(
      'input[autocomplete="cc-number"], input[name*="card" i], input[name*="credit" i]',
    );

    for (const field of [...allPasswordFields, ...allCardFields]) {
      const style = window.getComputedStyle(field);
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        parseFloat(style.opacity) === 0
      ) {
        signals.push({
          type: "hidden_sensitive_field",
          message: "Hidden password/card field detected",
          weight: 20,
          dangerous: true,
        });
      }
    }

    return signals;
  }

  function analyzeRightClickDisabled() {
    const signals = [];
    const html = document.documentElement.outerHTML.substring(0, 20000);

    // Right-click disabled
    if (/oncontextmenu\s*=\s*["']?\s*return\s+false/i.test(html)) {
      signals.push({
        type: "right_click_disabled",
        message: "Right-click is disabled (common in phishing pages)",
        weight: 12,
        suspicious: true,
      });
    }

    // Text selection disabled (user-select: none)
    if (/user-select\s*:\s*none/i.test(html)) {
      signals.push({
        type: "text_selection_disabled",
        message: "Text selection is disabled (obfuscation tactic)",
        weight: 10,
        suspicious: true,
      });
    }

    // Inline event handlers (onclick, onload, etc. that might hide behavior)
    if (
      /on(click|load|beforeunload|unload|error)\s*=\s*["'][^"']*fetch|XMLHttpRequest|sendBeacon/i.test(
        html,
      )
    ) {
      signals.push({
        type: "hidden_event_handlers",
        message: "Page has hidden event handlers for suspicious behavior",
        weight: 18,
        dangerous: true,
      });
    }

    // eval() usage (indicates dynamic code execution)
    if (/\beval\s*\(/i.test(html)) {
      signals.push({
        type: "dynamic_code_eval",
        message: "Page uses eval() for dynamic code execution (obfuscation)",
        weight: 15,
        dangerous: true,
      });
    }

    // Base64-encoded script content (often obfuscated)
    if (/atob\s*\(|btoa\s*\(|"([A-Za-z0-9+\/]{50,}={0,2})"/i.test(html)) {
      signals.push({
        type: "encoded_script",
        message: "Page contains Base64-encoded scripts (possible obfuscation)",
        weight: 15,
        suspicious: true,
      });
    }

    return signals.length > 0 ? signals : null;
  }

  function analyzeCryptoMining() {
    const scripts = document.querySelectorAll("script[src]");
    const minerPatterns = [
      /coinhive/i,
      /crypto-?loot/i,
      /coin-?imp/i,
      /webmine/i,
      /deepminer/i,
      /coinimp/i,
      /authedmine/i,
      /crypto-?notifier/i,
      /minero/i,
      /jsecoin/i,
      /mineralt/i,
    ];

    // Check external script sources for miner keywords
    for (const script of scripts) {
      const src = script.getAttribute("src") || "";
      for (const pattern of minerPatterns) {
        if (pattern.test(src)) {
          return {
            type: "crypto_miner",
            message: `Cryptocurrency mining script detected: ${src.substring(
              0,
              60,
            )}`,
            weight: 40,
            dangerous: true,
          };
        }
      }
    }

    // Check inline scripts for miner patterns
    const inlineScripts = document.querySelectorAll("script:not([src])");
    for (const script of inlineScripts) {
      const content = script.textContent || "";

      // Check for miner keywords
      if (content.length > 500) {
        for (const pattern of minerPatterns) {
          if (pattern.test(content)) {
            return {
              type: "crypto_miner",
              message: "Inline cryptocurrency mining script detected",
              weight: 40,
              dangerous: true,
            };
          }
        }
      }

      // Check for obfuscated miner patterns (common obfuscation tactics)
      if (content.length > 100) {
        // Look for Worker creation (many miners use Web Workers to hide CPU usage)
        if (/new\s+Worker|ew\s+Worker\s*\(/i.test(content)) {
          // But only flag if there's also suspicious activity
          if (/\bpost|Message|setInterval.*1000|while.*true/i.test(content)) {
            return {
              type: "crypto_miner",
              message:
                "Suspicious Web Worker activity detected (possible mining)",
              weight: 30,
              suspicious: true,
            };
          }
        }

        // Look for SHA256/Scrypt hash operations (mining algorithms)
        if (/(sha-?256|scrypt|keccak|blake2|yescrypt)/i.test(content)) {
          return {
            type: "crypto_miner",
            message: "Cryptographic hashing detected (used in mining)",
            weight: 25,
            suspicious: true,
          };
        }

        // Look for heavy CPU-bound operations (e.g., tight loops with complex math)
        if (
          /while\s*\(\s*true\s*\)|for\s*\([^)]*;[^;]*[^\s];[^)]*\)\s*\{[^}]{500,}\}/i.test(
            content,
          )
        ) {
          return {
            type: "crypto_miner",
            message: "Heavy CPU-bound loop detected (possible mining)",
            weight: 20,
            suspicious: true,
          };
        }
      }
    }

    return null;
  }

  function analyzeAds() {
    const adIFramePatterns = [
      /doubleclick/i,
      /googlesyndication/i,
      /adservice/i,
      /googletagmanager/i,
      /taboola/i,
      /outbrain/i,
      /criteo/i,
      /revcontent/i,
      /mgid/i,
      /scorecardresearch/i,
      /amazon-ads/i,
      /adzerk/i,
      /propellerads/i,
    ];

    function isVisibleEnough(el) {
      try {
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden")
          return false;
        const rect = el.getBoundingClientRect();
        return rect.width * rect.height >= 150; // ignore tiny pixels
      } catch {
        return false;
      }
    }

    const bodyText = (document.body?.innerText || "").toLowerCase();
    const hasScamWords =
      /(verify|confirm|secure|login|account|password|suspended)/i.test(
        bodyText,
      );

    // Count obvious ad iframes.
    let adIframes = 0;
    const iframes = document.querySelectorAll("iframe[src]");
    for (const iframe of iframes) {
      const src = iframe.getAttribute("src") || "";
      if (!adIFramePatterns.some((p) => p.test(src))) continue;
      if (isVisibleEnough(iframe)) adIframes++;
      if (adIframes >= 10) break; // early stop
    }

    // Count scripts that look like ad tags.
    let adScripts = 0;
    const scripts = document.querySelectorAll("script[src]");
    for (const script of scripts) {
      const src = script.getAttribute("src") || "";
      if (
        /(googleads|googlesyndication|doubleclick|taboola|outbrain|criteo|gpt|adservice)/i.test(
          src,
        )
      ) {
        adScripts++;
        if (adScripts >= 20) break;
      }
    }

    // Count ad-like DOM nodes (heuristic).
    let adLikeElements = 0;
    const candidates = document.querySelectorAll(
      '[class*="ad" i],[id*="ad" i],[data-ad],[data-ad-slot],[data-ad-unit],[aria-label*="advert" i]',
    );
    const max = Math.min(candidates.length, 120);
    for (let i = 0; i < max; i++) {
      const el = candidates[i];
      if (isVisibleEnough(el)) adLikeElements++;
      if (adLikeElements >= 60) break;
    }

    // Extremely ad-heavy pages are often part of phishing/scam UX.
    const extreme = adIframes >= 5 || adLikeElements >= 25 || adScripts >= 15;
    if (!extreme) return null;

    const score = hasScamWords ? 75 : 60;
    return {
      type: "ad_heavy_suspicious",
      message: `High ad density detected (${adIframes} ad iframes, ${adLikeElements} ad-like elements)`,
      weight: score,
      dangerous: true,
      suspicious: true,
      meta: { adIframes, adScripts, adLikeElements, hasScamWords },
    };
  }

  // ========== Run All Analysis ==========

  function runPageAnalysis() {
    const signals = [];

    // Run all analyzers
    const pw = analyzePasswordFields();
    if (pw) signals.push(pw);

    const card = analyzeCardFields();
    if (card) signals.push(card);

    const formSignals = analyzeFormActions();
    signals.push(...formSignals);

    const brandSignals = analyzeBrandImpersonation();
    signals.push(...brandSignals);

    const urgency = analyzeUrgencyLanguage();
    if (urgency) signals.push(urgency);

    const nav = analyzeBrokenNavigation();
    if (nav) signals.push(nav);

    const hiddenSignals = analyzeHiddenElements();
    signals.push(...hiddenSignals);

    const rightClickSignals = analyzeRightClickDisabled();
    if (rightClickSignals) signals.push(...rightClickSignals);

    const mining = analyzeCryptoMining();
    if (mining) signals.push(mining);

    const ads = analyzeAds();
    if (ads) signals.push(ads);

    return signals;
  }

  // ========== Send Results to Service Worker ==========

  function sendAnalysisResults() {
    try {
      const signals = runPageAnalysis();
      chrome.runtime.sendMessage(
        {
          type: "CONTENT_ANALYSIS_RESULT",
          url: window.location.href,
          signals,
        },
        (response) => {
          if (chrome.runtime.lastError) {
            // Extension context invalidated
            return;
          }
          // Response contains the final verdict
          if (response && response.action === "block") {
            // The service worker will handle the redirect
          }
        },
      );
    } catch (e) {
      // Silently fail — don't break the page
    }
  }

  // ========== Warning Banner ==========

  function showWarningBanner(data) {
    // Remove existing banner
    const existing = document.getElementById("shieldguard-warning-banner");
    if (existing) existing.remove();

    const banner = document.createElement("div");
    banner.id = "shieldguard-warning-banner";

    const mainText =
      data.signals && data.signals.length > 0
        ? data.signals[0].message
        : "This site looks suspicious";

    banner.innerHTML = `
      <div class="sg-banner-inner">
        <div class="sg-banner-left">
          <svg class="sg-banner-icon" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M12 2L2 7l10 5 10-5-10-5z"/>
            <path d="M2 17l10 5 10-5"/>
            <path d="M2 12l10 5 10-5"/>
            <line x1="12" y1="9" x2="12" y2="13"/>
            <circle cx="12" cy="16" r="0.5"/>
          </svg>
          <span class="sg-banner-text">⚠️ <strong>ShieldGuard:</strong> ${escapeHtml(
            mainText,
          )}</span>
        </div>
        <div class="sg-banner-right">
          <button class="sg-banner-btn sg-banner-details" id="sg-banner-details">Details</button>
          <button class="sg-banner-btn sg-banner-trust" id="sg-banner-trust">Trust This Site</button>
          <button class="sg-banner-close" id="sg-banner-close" aria-label="Dismiss">✕</button>
        </div>
      </div>
    `;

    document.body.prepend(banner);
    document.body.style.marginTop = "44px";

    // Event listeners
    document.getElementById("sg-banner-close").addEventListener("click", () => {
      banner.remove();
      document.body.style.marginTop = "";
    });

    document.getElementById("sg-banner-trust").addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "WHITELIST_SITE",
        domain: window.location.hostname,
      });
      banner.remove();
      document.body.style.marginTop = "";
    });

    document
      .getElementById("sg-banner-details")
      .addEventListener("click", () => {
        // Open extension popup (or show inline details)
        chrome.runtime.sendMessage({ type: "OPEN_POPUP" });
      });
  }

  // ========== Toast Notifications ==========

  let notificationStack = [];

  function showNotification(data) {
    const container = getOrCreateNotificationContainer();
    const toast = document.createElement("div");
    toast.className = "sg-toast sg-toast-enter";

    const icons = {
      blocked: "🚫",
      mining: "🛡️",
      warning: "⚠️",
      download: "🚫",
      info: "ℹ️",
    };

    const icon = icons[data.icon] || icons.info;
    const time = new Date().toLocaleTimeString();

    toast.innerHTML = `
      <div class="sg-toast-icon">${icon}</div>
      <div class="sg-toast-body">
        <div class="sg-toast-message">${escapeHtml(data.message)}</div>
        <div class="sg-toast-time">${time}</div>
      </div>
      <button class="sg-toast-close" aria-label="Dismiss">✕</button>
    `;

    container.appendChild(toast);
    notificationStack.push(toast);

    // Animate in
    requestAnimationFrame(() => {
      toast.classList.remove("sg-toast-enter");
      toast.classList.add("sg-toast-visible");
    });

    // Auto dismiss after 6s
    const timer = setTimeout(() => dismissToast(toast), 6000);

    toast.querySelector(".sg-toast-close").addEventListener("click", () => {
      clearTimeout(timer);
      dismissToast(toast);
    });
  }

  function dismissToast(toast) {
    toast.classList.remove("sg-toast-visible");
    toast.classList.add("sg-toast-exit");
    setTimeout(() => {
      toast.remove();
      notificationStack = notificationStack.filter((t) => t !== toast);
      // Remove container if empty
      const container = document.getElementById("shieldguard-notifications");
      if (container && container.children.length === 0) {
        container.remove();
      }
    }, 300);
  }

  function getOrCreateNotificationContainer() {
    let container = document.getElementById("shieldguard-notifications");
    if (!container) {
      container = document.createElement("div");
      container.id = "shieldguard-notifications";
      document.body.appendChild(container);
    }
    return container;
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  // ========== Message Listener ==========

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    switch (message.type) {
      case "SHOW_WARNING_BANNER":
        showWarningBanner(message.data);
        sendResponse({ ok: true });
        break;
      case "SHOW_NOTIFICATION":
        showNotification(message.data);
        sendResponse({ ok: true });
        break;
      case "REMOVE_BANNER":
        const banner = document.getElementById("shieldguard-warning-banner");
        if (banner) {
          banner.remove();
          document.body.style.marginTop = "";
        }
        sendResponse({ ok: true });
        break;
    }
    return false;
  });

  // ========== Initialize ==========

  // Run analysis after a short delay to let the page fully load
  setTimeout(sendAnalysisResults, 800);
})();
