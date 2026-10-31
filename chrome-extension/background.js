// Sheild-X — Background Service Worker & Real-Time Navigation Monitor (Manifest V3)

const BACKEND_URL = "http://127.0.0.1:5000";
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes cache

// In-memory LRU cache of evaluated URLs (url -> { data, timestamp })
const _urlCache = new Map();
// URLs bypassed by user in the current browser session
const _sessionBypassUrls = new Set();

function isInternalOrLocal(urlStr) {
  try {
    const u = new URL(urlStr);
    const host = u.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host.endsWith(".local") ||
      host.startsWith("192.168.") ||
      host.startsWith("10.")
    ) {
      return true;
    }
    // Also ignore extension or browser schemes
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return true;
    }
    return false;
  } catch {
    return true;
  }
}

function getCachedVerdict(url) {
  const item = _urlCache.get(url);
  if (!item) return null;
  if (Date.now() - item.timestamp > CACHE_TTL_MS) {
    _urlCache.delete(url);
    return null;
  }
  return item.data;
}

function setCachedVerdict(url, data) {
  if (_urlCache.size > 500) {
    // Purge oldest key
    const firstKey = _urlCache.keys().next().value;
    _urlCache.delete(firstKey);
  }
  _urlCache.set(url, { data, timestamp: Date.now() });
}

function redirectToWarning(tabId, url, data) {
  const flagsStr = JSON.stringify(data.risk_flags || []);
  const warningUrl = chrome.runtime.getURL(
    `warning.html?url=${encodeURIComponent(url)}&score=${encodeURIComponent(
      data.risk_score || 0
    )}&verdict=${encodeURIComponent(
      data.verdict || "Phishing Website Blocked"
    )}&flags=${encodeURIComponent(flagsStr)}`
  );
  chrome.tabs.update(tabId, { url: warningUrl });
}

// ── Navigation Interception ──
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only monitor top-level frame navigation
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!url || isInternalOrLocal(url)) return;

  // Retrieve user settings
  const settings = await chrome.storage.local.get({
    realtimeProtectionEnabled: true,
    riskThreshold: 60,
  });

  if (!settings.realtimeProtectionEnabled) return;

  // Check if bypassed by user in this session
  if (_sessionBypassUrls.has(url)) return;

  // Check memory cache
  const cached = getCachedVerdict(url);
  if (cached) {
    const shouldBlock =
      cached.blocked ||
      (!cached.is_safe && cached.risk_score >= settings.riskThreshold);
    if (shouldBlock) {
      redirectToWarning(details.tabId, url, cached);
    }
    return;
  }

  // Pre-flight check via local Sheild-X backend
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 1200); // 1.2s timeout to avoid navigation hang

    const resp = await fetch(`${BACKEND_URL}/api/browser-check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url }),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!resp.ok) return;
    const data = await resp.json();
    setCachedVerdict(url, data);

    const shouldBlock =
      data.blocked ||
      (!data.is_safe && data.risk_score >= settings.riskThreshold);
    if (shouldBlock) {
      redirectToWarning(details.tabId, url, data);
    }
  } catch (err) {
    // Backend offline or timed out — do not block navigation, fail open for user convenience
    console.debug("[Sheild-X] Browser check skipped (backend offline/timeout).");
  }
});

// ── Extension Message Handler ──
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "GET_ACTIVE_TAB_URL") {
    chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
      if (chrome.runtime.lastError || !tabs || tabs.length === 0) {
        sendResponse({ url: "", title: "" });
      } else {
        const tab = tabs[0];
        sendResponse({ url: tab.url || "", title: tab.title || "" });
      }
    });
    return true;
  }

  if (message.type === "BYPASS_URL") {
    if (message.url) {
      _sessionBypassUrls.add(message.url);
    }
    sendResponse({ success: true });
    return false;
  }

  if (message.type === "GET_PROTECTION_STATUS") {
    chrome.storage.local.get(
      { realtimeProtectionEnabled: true, riskThreshold: 60 },
      async (stored) => {
        let backendOnline = false;
        try {
          const res = await fetch(`${BACKEND_URL}/api/status`, {
            method: "GET",
          });
          backendOnline = res.ok;
        } catch {
          backendOnline = false;
        }
        sendResponse({
          enabled: stored.realtimeProtectionEnabled,
          riskThreshold: stored.riskThreshold,
          backendOnline,
          cachedCount: _urlCache.size,
        });
      }
    );
    return true;
  }

  if (message.type === "TOGGLE_PROTECTION") {
    chrome.storage.local.get(
      { realtimeProtectionEnabled: true },
      (stored) => {
        const nextState = !stored.realtimeProtectionEnabled;
        chrome.storage.local.set(
          { realtimeProtectionEnabled: nextState },
          () => {
            sendResponse({ enabled: nextState });
          }
        );
      }
    );
    return true;
  }
});
