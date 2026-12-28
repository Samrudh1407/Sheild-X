// Sheild-X — Warning Screen Controller (Manifest V3 Safe DOM)

document.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get('url') || 'Unknown Destination';
  const score = params.get('score') || '100';
  const verdict = params.get('verdict') || 'Phishing Website Detected';
  let flags = [];

  try {
    const rawFlags = params.get('flags');
    if (rawFlags) flags = JSON.parse(rawFlags);
  } catch {
    flags = [];
  }

  // Safe DOM text assignment
  document.getElementById('target-url').textContent = targetUrl;
  document.getElementById('metric-verdict').textContent = verdict;
  document.getElementById('metric-score').textContent = `${Math.round(Number(score))}% Risk`;

  const listEl = document.getElementById('indicators-list');
  listEl.textContent = '';
  if (Array.isArray(flags) && flags.length > 0) {
    flags.slice(0, 6).forEach(f => {
      const li = document.createElement('li');
      li.textContent = String(f);
      listEl.appendChild(li);
    });
  } else {
    const li = document.createElement('li');
    li.textContent = 'High-confidence mathematical phishing indicators identified by Random Forest model.';
    listEl.appendChild(li);
  }

  // Button: Return to Safety
  document.getElementById('btn-safety').addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });

  // Button: Proceed Anyway (Bypass protection for this specific session URL)
  document.getElementById('btn-proceed').addEventListener('click', () => {
    const confirmed = window.confirm(
      'WARNING: You are proceeding to an unverified, potentially dangerous website. Do NOT enter passwords, personal info, or payment cards. Proceed?'
    );
    if (!confirmed) return;

    if (chrome && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({ type: 'BYPASS_URL', url: targetUrl }, () => {
        window.location.replace(targetUrl);
      });
    } else {
      window.location.replace(targetUrl);
    }
  });

  // Button: Investigate in Sheild-X Command Center
  document.getElementById('btn-investigate').addEventListener('click', async () => {
    let dashUrl = 'https://sheild-x.onrender.com/';
    try {
      if (window.SHEILDX_CONFIG) {
        const cfg = await window.SHEILDX_CONFIG.getBackendSettings();
        dashUrl = `${cfg.backendUrl}/`;
      }
    } catch {
      dashUrl = 'https://sheild-x.onrender.com/';
    }
    if (chrome && chrome.tabs && chrome.tabs.create) {
      chrome.tabs.create({ url: dashUrl });
    } else {
      window.open(dashUrl, '_blank');
    }
  });
});
