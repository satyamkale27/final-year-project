// ShieldGuard — Blocked Page Logic
// Reads URL params to display threat details

document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);

  const blockedUrl = params.get("url") || "Unknown URL";
  const score = parseInt(params.get("score") || "0", 10);
  const threatType = params.get("type") || "suspicious";
  let reasons = [];
  try {
    reasons = JSON.parse(params.get("reasons") || "[]");
  } catch {
    reasons = ["Suspicious activity detected"];
  }

  // ===== Populate UI =====

  // Blocked URL
  document.getElementById("blocked-url").textContent = blockedUrl;

  // Threat type badge
  const typeEl = document.getElementById("threat-type");
  const typeLabels = {
    phishing: "Phishing",
    malware: "Malware",
    scam: "Scam",
    cryptominer: "Crypto Miner",
    suspicious: "Suspicious",
  };
  typeEl.textContent = typeLabels[threatType] || "Suspicious";
  typeEl.classList.add(threatType);

  // Risk score
  const fillEl = document.getElementById("risk-score-fill");
  const scoreText = document.getElementById("risk-score-text");
  scoreText.textContent = `${score}/100`;
  setTimeout(() => {
    fillEl.style.width = `${score}%`;
  }, 100);

  // Reasons list
  const reasonsList = document.getElementById("reasons-list");
  if (reasons.length > 0) {
    reasonsList.innerHTML = reasons
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");
  } else {
    reasonsList.innerHTML =
      "<li>This site was flagged as potentially dangerous</li>";
  }

  // Domain info
  const domainDetails = document.getElementById("domain-details");
  try {
    const urlObj = new URL(blockedUrl);
    const hostname = urlObj.hostname;
    const parts = hostname.split(".");
    const tld = "." + parts[parts.length - 1];
    domainDetails.innerHTML = `
      <div class="domain-detail-item">
        <span class="label">Hostname</span>
        <span class="value">${escapeHtml(hostname)}</span>
      </div>
      <div class="domain-detail-item">
        <span class="label">TLD</span>
        <span class="value">${escapeHtml(tld)}</span>
      </div>
      <div class="domain-detail-item">
        <span class="label">Protocol</span>
        <span class="value">${escapeHtml(
          urlObj.protocol.replace(":", ""),
        )}</span>
      </div>
      <div class="domain-detail-item">
        <span class="label">Path</span>
        <span class="value">${escapeHtml(urlObj.pathname || "/")}</span>
      </div>
    `;
  } catch {
    domainDetails.innerHTML =
      '<p style="color: var(--text-muted);">Unable to parse URL</p>';
  }

  // ===== Event Handlers =====

  // Go back to safety
  document.getElementById("btn-go-back").addEventListener("click", () => {
    // Always navigate away to a safe destination.
    // Using `history.back()` can return the user back to the blocked (harmful) site.
    window.location.replace("https://www.google.com");
  });

  // Proceed anyway — show confirmation dialog
  document.getElementById("btn-proceed").addEventListener("click", () => {
    document.getElementById("confirm-dialog").style.display = "flex";
  });

  // Cancel confirmation
  document.getElementById("btn-cancel").addEventListener("click", () => {
    document.getElementById("confirm-dialog").style.display = "none";
  });

  document.getElementById("confirm-overlay").addEventListener("click", () => {
    document.getElementById("confirm-dialog").style.display = "none";
  });

  // Proceed for real
  document.getElementById("btn-understand").addEventListener("click", () => {
    // Whitelist temporarily and navigate
    console.log("[ShieldGuard] Button clicked, blockedUrl:", blockedUrl);
    try {
      const hostname = new URL(blockedUrl).hostname;
      console.log("[ShieldGuard] Attempting to whitelist:", hostname);
      chrome.runtime.sendMessage(
        {
          type: "WHITELIST_SITE",
          domain: hostname,
        },
        (response) => {
          console.log("[ShieldGuard] WHITELIST_SITE response:", response);
          window.location.href = blockedUrl;
        },
      );
      // Fallback redirect in case message doesn't get response
      setTimeout(() => {
        if (window.location.href === window.location.href) {
          // Still on blocked page, force redirect
          console.log("[ShieldGuard] Forcing redirect to:", blockedUrl);
          window.location.href = blockedUrl;
        }
      }, 1000);
    } catch (err) {
      console.error("[ShieldGuard] Error in btn-understand handler:", err);
      window.location.href = blockedUrl;
    }
  });

  // Report false positive
  document.getElementById("link-report-fp").addEventListener("click", (e) => {
    e.preventDefault();
    try {
      chrome.runtime.sendMessage({
        type: "REPORT_SITE",
        url: blockedUrl,
        reason: "False positive reported from blocked page",
      });
    } catch {
      /* ignore */
    }
    const link = e.target;
    link.textContent = "Report submitted — thank you!";
    link.style.color = "#22C55E";
  });

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }
});
