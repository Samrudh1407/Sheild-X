/**
 * PhishGuard AI — Extension Popup Logic (popup.js)
 *
 * SECURITY RULES:
 * - Never use innerHTML with untrusted data (URLs, flags, AI text, email content)
 * - Always use textContent or safe DOM construction for API response data
 * - Never navigate to any scanned URL
 * - Only scan on explicit user button click — never auto-scan
 * - Reject javascript:, file:, data:, chrome:// URLs before sending to backend
 */

'use strict';

const SCAN_TIMEOUT_MS = 120000; // 120s — handles Render cold start or local Ollama on CPU
let _activeBackendUrl = 'https://sheild-x.onrender.com';
let _activeEnv = 'production';

async function resolveBackendConfig() {
  if (window.SHEILDX_CONFIG && typeof window.SHEILDX_CONFIG.getBackendSettings === 'function') {
    const cfg = await window.SHEILDX_CONFIG.getBackendSettings();
    _activeBackendUrl = cfg.backendUrl;
    _activeEnv = cfg.environment;
    return cfg;
  }
  return {
    environment: 'production',
    backendUrl: 'https://sheild-x.onrender.com',
    browserCheckTimeoutMs: 3500,
    statusTimeoutMs: 8000,
  };
}

// ══════════════════════════════════════════════════════════════
// HELPERS
// ══════════════════════════════════════════════════════════════

/** Safe text setter — never sets innerHTML */
function setText(el, text) {
  if (el) el.textContent = String(text ?? '');
}

function show(el) { if (el) el.classList.remove('hidden'); }
function hide(el) { if (el) el.classList.add('hidden'); }

function showError(el, msg) {
  if (!el) return;
  el.textContent = msg;
  show(el);
}

function clearError(el) {
  if (!el) return;
  el.textContent = '';
  hide(el);
}

/** Validate URL before sending to backend */
function validateUrl(url) {
  if (!url || !url.trim()) return 'Please enter a URL to scan.';
  if (url.length > 2048) return 'URL too long (max 2048 characters).';
  const lower = url.toLowerCase().trim();
  const blocked = ['javascript:', 'file:', 'data:', 'vbscript:', 'blob:', 'chrome://', 'chrome-extension://', 'about:'];
  for (const b of blocked) {
    if (lower.startsWith(b)) return `Unsupported URL scheme: ${b}`;
  }
  return null; // null = valid
}

/** Risk score → CSS class */
function riskClass(score) {
  if (score < 35) return 'safe';
  if (score < 60) return 'caution';
  return 'danger';
}

/** Risk score → meter fill color */
function meterColor(score) {
  if (score < 35) return '#00f59b';
  if (score < 60) return '#ffb703';
  return '#ff2a54';
}

/** Truncate a string safely */
function trunc(str, max) {
  const s = String(str ?? '');
  return s.length > max ? s.slice(0, max) + '…' : s;
}

/** Fetch with timeout */
async function fetchWithTimeout(url, options, ms) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    return res;
  } finally {
    clearTimeout(timer);
  }
}

// ══════════════════════════════════════════════════════════════
// STATUS CHECKS & REAL-TIME PROTECTION
// ══════════════════════════════════════════════════════════════

let _isBackendOnline = false;

function updateProtectionUI(enabled, backendOnline) {
  const indicator = document.getElementById('psc-indicator');
  const subtitle  = document.getElementById('psc-subtitle');
  if (!indicator || !subtitle) return;

  if (!backendOnline) {
    indicator.className = 'psc-indicator offline';
    subtitle.textContent = 'Backend Offline — Pre-flight protection paused';
  } else if (enabled) {
    indicator.className = 'psc-indicator active';
    subtitle.textContent = 'Active — Pre-flight interceptor ON';
  } else {
    indicator.className = 'psc-indicator paused';
    subtitle.textContent = 'Paused — Navigation protection disabled';
  }
}

function initRealtimeProtectionToggle() {
  const toggle = document.getElementById('realtime-toggle');
  if (!toggle) return;

  chrome.storage.local.get({ realtimeProtectionEnabled: true }, (stored) => {
    toggle.checked = stored.realtimeProtectionEnabled;
    updateProtectionUI(stored.realtimeProtectionEnabled, _isBackendOnline);
  });

  toggle.addEventListener('change', () => {
    const enabled = toggle.checked;
    chrome.storage.local.set({ realtimeProtectionEnabled: enabled }, () => {
      updateProtectionUI(enabled, _isBackendOnline);
    });
  });
}

async function checkBackendStatus() {
  const backendDot  = document.getElementById('backend-dot');
  const aiDot       = document.getElementById('ai-dot');
  const offlineBanner = document.getElementById('offline-banner');
  const offlineBannerText = document.getElementById('offline-banner-text');

  const cfg = await resolveBackendConfig();
  const backendBase = cfg.backendUrl;
  _activeBackendUrl = backendBase;
  _activeEnv = cfg.environment;

  try {
    const res = await fetchWithTimeout(
      `${backendBase}/api/status`,
      { method: 'GET' },
      cfg.statusTimeoutMs || 5000
    );
    if (res.ok) {
      _isBackendOnline = true;
      backendDot.className = 'status-dot online';
      backendDot.title = `Backend Online (${backendBase})`;
      hide(offlineBanner);

      chrome.storage.local.get({ realtimeProtectionEnabled: true }, (stored) => {
        updateProtectionUI(stored.realtimeProtectionEnabled, true);
      });

      // Check AI status separately
      try {
        const aiRes = await fetchWithTimeout(
          `${backendBase}/api/ai-status`,
          { method: 'GET' },
          cfg.statusTimeoutMs || 5000
        );
        if (aiRes.ok) {
          const aiData = await aiRes.json();
          aiDot.className = aiData.available ? 'status-dot online' : 'status-dot partial';
          aiDot.title = aiData.message || 'AI Status';
        }
      } catch {
        aiDot.className = 'status-dot partial';
        aiDot.title = 'AI service optional (rule-based + SHAP active)';
      }
    } else {
      throw new Error('Backend returned non-OK');
    }
  } catch {
    _isBackendOnline = false;
    backendDot.className = 'status-dot offline';
    aiDot.className      = 'status-dot offline';
    if (offlineBannerText) {
      offlineBannerText.textContent = cfg.environment === 'production'
        ? `⚠ Render backend unreachable or waking up (${backendBase})`
        : '⚠ Local backend offline — run: python app.py';
    }
    show(offlineBanner);

    chrome.storage.local.get({ realtimeProtectionEnabled: true }, (stored) => {
      updateProtectionUI(stored.realtimeProtectionEnabled, false);
    });
  }
}

function initEnvironmentSwitcher() {
  const envSelect = document.getElementById('env-select');
  const editBtn = document.getElementById('env-edit-btn');
  const drawer = document.getElementById('prod-url-drawer');
  const prodInput = document.getElementById('prod-url-input');
  const prodSave = document.getElementById('prod-url-save');
  if (!envSelect) return;

  const syncDrawerVisibility = (envKey) => {
    if (editBtn) {
      if (envKey === 'production') show(editBtn);
      else hide(editBtn);
    }
    if (drawer && envKey !== 'production') hide(drawer);
  };

  chrome.storage.local.get(
    {
      apiEnvironment: window.SHEILDX_CONFIG?.DEFAULT_ENVIRONMENT || 'production',
      prodBackendUrl: window.SHEILDX_CONFIG?.ENVIRONMENTS?.production?.baseUrl || 'https://sheild-x.onrender.com',
    },
    (stored) => {
      envSelect.value = stored.apiEnvironment === 'production' ? 'production' : 'development';
      if (prodInput) prodInput.value = stored.prodBackendUrl || '';
      syncDrawerVisibility(envSelect.value);
    }
  );

  envSelect.addEventListener('change', () => {
    const nextEnv = envSelect.value === 'production' ? 'production' : 'development';
    syncDrawerVisibility(nextEnv);
    chrome.storage.local.set({ apiEnvironment: nextEnv }, () => {
      chrome.runtime.sendMessage({ type: 'CLEAR_URL_CACHE' });
      checkBackendStatus();
    });
  });

  if (editBtn && drawer) {
    editBtn.addEventListener('click', () => {
      drawer.classList.toggle('hidden');
    });
  }

  if (prodSave && prodInput) {
    prodSave.addEventListener('click', () => {
      const normalized = window.SHEILDX_CONFIG?.normalizeBackendUrl(prodInput.value);
      if (!normalized) {
        prodInput.style.borderColor = '#ff2a54';
        return;
      }
      prodInput.style.borderColor = '';
      prodInput.value = normalized;
      chrome.storage.local.set(
        { apiEnvironment: 'production', prodBackendUrl: normalized },
        () => {
          hide(drawer);
          chrome.runtime.sendMessage({ type: 'CLEAR_URL_CACHE' });
          checkBackendStatus();
        }
      );
    });
  }
}

// ══════════════════════════════════════════════════════════════
// ACTIVE TAB DETECTION
// ══════════════════════════════════════════════════════════════

function loadActiveTab() {
  const ctbHost  = document.getElementById('ctb-host');
  const scanBtn  = document.getElementById('btn-scan-tab');

  chrome.runtime.sendMessage({ type: 'GET_ACTIVE_TAB_URL' }, (response) => {
    if (chrome.runtime.lastError || !response) {
      setText(ctbHost, 'Unable to detect page');
      return;
    }
    const { url } = response;
    if (!url) {
      setText(ctbHost, 'No active page');
      return;
    }

    // Store URL on the button for later retrieval
    scanBtn.dataset.url = url;

    // Only allow scanning http/https pages
    if (url.startsWith('http://') || url.startsWith('https://')) {
      try {
        const hostname = new URL(url).hostname;
        setText(ctbHost, hostname);
      } catch {
        setText(ctbHost, url.slice(0, 50));
      }
      scanBtn.disabled = false;
    } else {
      setText(ctbHost, 'chrome:// and extension pages cannot be scanned');
      scanBtn.disabled = true;
    }
  });
}

// ══════════════════════════════════════════════════════════════
// SCANNING
// ══════════════════════════════════════════════════════════════

function showLoading(msg) {
  const overlay = document.getElementById('loading-overlay');
  const label   = document.getElementById('loading-text');
  setText(label, msg || 'Scanning…');
  show(overlay);
}

function hideLoading() {
  hide(document.getElementById('loading-overlay'));
}

async function scanUrl(url) {
  const errEl      = document.getElementById('url-error');
  const resultArea = document.getElementById('url-result-area');
  const resultCard = document.getElementById('url-result-card');

  clearError(errEl);
  hide(resultArea);
  resultCard.textContent = '';

  const validErr = validateUrl(url);
  if (validErr) { showError(errEl, validErr); return; }

  showLoading('Scanning URL…');
  let activeBackend = _activeBackendUrl;
  try {
    const cfg = await resolveBackendConfig();
    activeBackend = cfg.backendUrl;
    const res = await fetchWithTimeout(
      `${activeBackend}/scan-url`,
      {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ url: url.trim() }),
      },
      SCAN_TIMEOUT_MS
    );
    const data = await res.json();
    hideLoading();

    if (!res.ok || data.error) {
      showError(errEl, data.error || `Server error (${res.status})`);
      return;
    }
    renderResult(resultCard, data);
    show(resultArea);
  } catch (err) {
    hideLoading();
    showError(errEl, err.name === 'AbortError'
      ? 'Scan timed out. The backend may be waking up or offline.'
      : `Cannot reach backend (${activeBackend}).`);
  }
}

async function scanEmail(sender, subject, body) {
  const errEl      = document.getElementById('email-error');
  const resultArea = document.getElementById('email-result-area');
  const resultCard = document.getElementById('email-result-card');

  clearError(errEl);
  hide(resultArea);
  resultCard.textContent = '';

  if (!sender.trim() && !subject.trim() && !body.trim()) {
    showError(errEl, 'Please enter at least a sender, subject, or email body.');
    return;
  }

  showLoading('Analyzing email…');
  let activeBackend = _activeBackendUrl;
  try {
    const cfg = await resolveBackendConfig();
    activeBackend = cfg.backendUrl;
    const res = await fetchWithTimeout(
      `${activeBackend}/scan-email`,
      {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ sender, subject, body }),
      },
      SCAN_TIMEOUT_MS
    );
    const data = await res.json();
    hideLoading();

    if (!res.ok || data.error) {
      showError(errEl, data.error || `Server error (${res.status})`);
      return;
    }
    renderResult(resultCard, data);
    show(resultArea);
  } catch (err) {
    hideLoading();
    showError(errEl, err.name === 'AbortError'
      ? 'Analysis timed out.'
      : `Cannot reach backend (${activeBackend}).`);
  }
}

// ══════════════════════════════════════════════════════════════
// RENDER RESULT CARD (safe DOM — no innerHTML for untrusted data)
// ══════════════════════════════════════════════════════════════

function renderResult(container, data) {
  container.textContent = ''; // clear previous
  const score   = Number(data.risk_score ?? 0);
  const isSafe  = Boolean(data.is_safe);
  const cls     = isSafe ? 'safe' : riskClass(score);
  const verdict = String(data.verdict ?? 'Unknown');
  const target  = String(data.target ?? '');
  const rFlags  = Array.isArray(data.risk_flags)  ? data.risk_flags  : [];
  const sFlags  = Array.isArray(data.safe_flags)  ? data.safe_flags  : [];
  const aiText  = String(data.ai_explanation ?? '');
  const aiAvail = Boolean(data.ai_available);
  const aiSrc   = String(data.ai_source ?? 'rule_based_fallback');
  const aiDisc  = String(data.ai_disclaimer ?? '');

  // ── Verdict Banner ──
  const banner = document.createElement('div');
  banner.className = `verdict-banner ${cls}`;

  const vText = document.createElement('div');
  vText.className = 'verdict-text';
  const vTitle = document.createElement('div');
  vTitle.className = 'verdict-title';
  setText(vTitle, verdict);
  const vTarget = document.createElement('div');
  vTarget.className = 'verdict-target';
  setText(vTarget, trunc(target, 65));
  vText.appendChild(vTitle);
  vText.appendChild(vTarget);

  const rBadge = document.createElement('div');
  rBadge.className = 'risk-badge';
  const rNum = document.createElement('span');
  rNum.className = 'risk-num';
  setText(rNum, `${score}%`);
  const rUnit = document.createElement('span');
  rUnit.className = 'risk-unit';
  setText(rUnit, 'Risk');
  rBadge.appendChild(rNum);
  rBadge.appendChild(rUnit);

  banner.appendChild(vText);
  banner.appendChild(rBadge);
  container.appendChild(banner);

  // ── Risk Meter ──
  const meterWrap = document.createElement('div');
  meterWrap.className = 'risk-meter';
  const mLabels = document.createElement('div');
  mLabels.className = 'meter-labels';
  const mLeft = document.createElement('span');
  setText(mLeft, 'Safe');
  const mRight = document.createElement('span');
  setText(mRight, 'Dangerous');
  mLabels.appendChild(mLeft);
  mLabels.appendChild(mRight);
  const mTrack = document.createElement('div');
  mTrack.className = 'meter-track';
  const mFill = document.createElement('div');
  mFill.className = 'meter-fill';
  mFill.style.width = '0%';
  mFill.style.background = meterColor(score);
  mTrack.appendChild(mFill);
  meterWrap.appendChild(mLabels);
  meterWrap.appendChild(mTrack);
  container.appendChild(meterWrap);
  // Animate after DOM insert
  requestAnimationFrame(() => { mFill.style.width = `${Math.min(score, 100)}%`; });

  // ── Risk Flags ──
  if (rFlags.length > 0) {
    const sec = document.createElement('div');
    sec.className = 'flags-section';
    const lbl = document.createElement('div');
    lbl.className = 'flags-label risk';
    setText(lbl, `⚠ Risk Indicators (${rFlags.length})`);
    sec.appendChild(lbl);
    const ul = document.createElement('ul');
    ul.className = 'flag-list';
    rFlags.slice(0, 8).forEach(flag => {
      const li = document.createElement('li');
      li.className = 'flag-item risk';
      const icon = document.createElement('span');
      icon.className = 'flag-icon';
      setText(icon, '⚠');
      const txt = document.createElement('span');
      setText(txt, String(flag));
      li.appendChild(icon);
      li.appendChild(txt);
      ul.appendChild(li);
    });
    sec.appendChild(ul);
    container.appendChild(sec);
  }

  // ── Safe Signals ──
  if (sFlags.length > 0) {
    const sec = document.createElement('div');
    sec.className = 'flags-section';
    const lbl = document.createElement('div');
    lbl.className = 'flags-label safe';
    setText(lbl, `✓ Positive Signals (${sFlags.length})`);
    sec.appendChild(lbl);
    const ul = document.createElement('ul');
    ul.className = 'flag-list';
    sFlags.slice(0, 4).forEach(flag => {
      const li = document.createElement('li');
      li.className = 'flag-item safe';
      const icon = document.createElement('span');
      icon.className = 'flag-icon';
      setText(icon, '✓');
      const txt = document.createElement('span');
      setText(txt, String(flag));
      li.appendChild(icon);
      li.appendChild(txt);
      ul.appendChild(li);
    });
    sec.appendChild(ul);
    container.appendChild(sec);
  }

  // ── Scanned Links (email mode) ──
  const links = Array.isArray(data.scanned_links) ? data.scanned_links : [];
  if (links.length > 0) {
    const sec = document.createElement('div');
    sec.className = 'links-section';
    const lbl = document.createElement('div');
    lbl.className = 'links-label';
    setText(lbl, `🔗 Embedded Links (${links.length} scanned)`);
    sec.appendChild(lbl);
    links.slice(0, 4).forEach(link => {
      const row = document.createElement('div');
      row.className = 'link-row';
      const urlSpan = document.createElement('span');
      urlSpan.className = 'link-url';
      setText(urlSpan, trunc(String(link.url ?? ''), 50));
      const badge = document.createElement('span');
      badge.className = link.is_safe ? 'link-badge safe' : 'link-badge danger';
      setText(badge, link.is_safe ? 'Safe' : `${link.risk_percent ?? '?'}% Risk`);
      row.appendChild(urlSpan);
      row.appendChild(badge);
      sec.appendChild(row);
    });
    container.appendChild(sec);
  }

  // ── AI Explanation ──
  if (aiText) {
    const aiBox = document.createElement('div');
    aiBox.className = 'ai-box';

    const header = document.createElement('div');
    header.className = 'ai-box-header';

    const titleWrap = document.createElement('div');
    titleWrap.style.display = 'flex';
    titleWrap.style.alignItems = 'center';
    titleWrap.style.gap = '7px';
    const titleEl = document.createElement('span');
    titleEl.className = 'ai-box-title';
    setText(titleEl, '🤖 AI Explanation');
    const srcBadge = document.createElement('span');
    srcBadge.className = aiAvail ? 'ai-source-badge ollama' : 'ai-source-badge fallback';
    const providerMap = {
      gemini: 'Gemini AI',
      groq: 'Groq AI',
      ollama: 'Ollama',
    };
    const providerKey = String(data.ai_provider || '').toLowerCase();
    const providerLabel = aiAvail
      ? (providerMap[providerKey] || (aiSrc === 'gemini_api' ? 'Gemini AI' : 'AI Active'))
      : 'Rule-based';
    setText(srcBadge, providerLabel);
    titleWrap.appendChild(titleEl);
    titleWrap.appendChild(srcBadge);

    const toggle = document.createElement('span');
    toggle.className = 'ai-toggle';
    setText(toggle, '▼');

    header.appendChild(titleWrap);
    header.appendChild(toggle);

    const body = document.createElement('div');
    body.className = 'ai-body';
    setText(body, aiText); // textContent — safe for AI text

    const disc = document.createElement('div');
    disc.className = 'ai-disclaimer';
    setText(disc, aiDisc);

    // Toggle open/close
    header.addEventListener('click', () => {
      const open = body.classList.toggle('open');
      toggle.className = open ? 'ai-toggle open' : 'ai-toggle';
    });

    aiBox.appendChild(header);
    aiBox.appendChild(body);
    if (aiDisc) aiBox.appendChild(disc);
    container.appendChild(aiBox);
  }

  // Action row: Open Full AI Dashboard & Threat Intelligence Dossier
  const actionRow = document.createElement('div');
  actionRow.style.cssText = 'display:flex; gap:8px; margin-top:12px;';
  
  const openDashBtn = document.createElement('button');
  openDashBtn.type = 'button';
  openDashBtn.style.cssText = 'width:100%; padding:8px 12px; font-size:11px; font-weight:700; background:#0c0919; border:1.5px solid #9d4edd; border-radius:4px; color:#c77dff; cursor:pointer; transition:all 0.2s;';
  setText(openDashBtn, '⚡ Open Full AI Command Center & Dossier');
  openDashBtn.addEventListener('click', async () => {
    const cfg = await resolveBackendConfig();
    const dashUrl = `${cfg.backendUrl}/`;
    if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create) {
      chrome.tabs.create({ url: dashUrl });
    } else {
      window.open(dashUrl, '_blank');
    }
  });

  actionRow.appendChild(openDashBtn);
  container.appendChild(actionRow);
}

// ══════════════════════════════════════════════════════════════
// TAB SWITCHING
// ══════════════════════════════════════════════════════════════

function initTabs() {
  const buttons = document.querySelectorAll('.tab-btn');
  const panels  = document.querySelectorAll('.tab-panel');

  buttons.forEach(btn => {
    btn.addEventListener('click', () => {
      buttons.forEach(b => b.classList.remove('active'));
      panels.forEach(p => p.classList.add('hidden'));
      btn.classList.add('active');
      const target = document.getElementById(btn.dataset.tab);
      if (target) target.classList.remove('hidden');
    });
  });
}

// ══════════════════════════════════════════════════════════════
// EVENT LISTENERS
// ══════════════════════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', () => {
  initTabs();
  initRealtimeProtectionToggle();
  initEnvironmentSwitcher();
  checkBackendStatus();
  loadActiveTab();

  // Scan current tab button
  document.getElementById('btn-scan-tab').addEventListener('click', () => {
    const url = document.getElementById('btn-scan-tab').dataset.url || '';
    scanUrl(url);
  });

  // Scan manual URL button
  document.getElementById('btn-scan-url').addEventListener('click', () => {
    const url = document.getElementById('url-input').value.trim();
    scanUrl(url);
  });

  // Enter key on URL input
  document.getElementById('url-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const url = document.getElementById('url-input').value.trim();
      scanUrl(url);
    }
  });

  // Scan email button
  document.getElementById('btn-scan-email').addEventListener('click', () => {
    const sender  = document.getElementById('email-sender').value;
    const subject = document.getElementById('email-subject').value;
    const body    = document.getElementById('email-body').value;
    scanEmail(sender, subject, body);
  });
});
