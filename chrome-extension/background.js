// Sheild-X — Background Service Worker & Real-Time Navigation Monitor (Manifest V3)

importScripts("config.js");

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

function getCachedVerdict(url, backendUrl) {
  const key = `${backendUrl}::${url}`;
  const item = _urlCache.get(key);
  if (!item) return null;
  if (Date.now() - item.timestamp > CACHE_TTL_MS) {
    _urlCache.delete(key);
    return null;
  }
  return item.data;
}

function setCachedVerdict(url, backendUrl, data) {
  if (_urlCache.size > 500) {
    // Purge oldest key
    const firstKey = _urlCache.keys().next().value;
    _urlCache.delete(firstKey);
  }
  _urlCache.set(`${backendUrl}::${url}`, { data, timestamp: Date.now() });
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

  // Retrieve user settings and active backend configuration
  const [settings, cfg] = await Promise.all([
    chrome.storage.local.get({
      realtimeProtectionEnabled: true,
      riskThreshold: 60,
    }),
    self.SHEILDX_CONFIG.getBackendSettings(),
  ]);

  if (!settings.realtimeProtectionEnabled) return;

  // Skip intercepting navigations to the Sheild-X backend dashboard itself
  if (url.startsWith(cfg.backendUrl)) return;

  // Check if bypassed by user in this session
  if (_sessionBypassUrls.has(url)) return;

  // Check memory cache
  const cached = getCachedVerdict(url, cfg.backendUrl);
  if (cached) {
    const shouldBlock =
      cached.blocked ||
      (!cached.is_safe && cached.risk_score >= settings.riskThreshold);
    if (shouldBlock) {
      redirectToWarning(details.tabId, url, cached);
    }
    return;
  }

  // Pre-flight check via configured Sheild-X backend (local dev or Render HTTPS)
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(
      () => controller.abort(),
      cfg.browserCheckTimeoutMs || 2500
    );

    const resp = await fetch(`${cfg.backendUrl}/api/browser-check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url }),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!resp.ok) return;
    const data = await resp.json();
    setCachedVerdict(url, cfg.backendUrl, data);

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

  if (message.type === "CLEAR_URL_CACHE") {
    _urlCache.clear();
    sendResponse({ success: true });
    return false;
  }

  if (message.type === "GET_PROTECTION_STATUS") {
    Promise.all([
      chrome.storage.local.get({ realtimeProtectionEnabled: true, riskThreshold: 60 }),
      self.SHEILDX_CONFIG.getBackendSettings(),
    ]).then(async ([stored, cfg]) => {
      let backendOnline = false;
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), cfg.statusTimeoutMs || 5000);
        const res = await fetch(`${cfg.backendUrl}/api/status`, {
          method: "GET",
          signal: controller.signal,
        });
        clearTimeout(timer);
        backendOnline = res.ok;
      } catch {
        backendOnline = false;
      }
      sendResponse({
        enabled: stored.realtimeProtectionEnabled,
        riskThreshold: stored.riskThreshold,
        backendOnline,
        backendUrl: cfg.backendUrl,
        environment: cfg.environment,
        cachedCount: _urlCache.size,
      });
    });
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
