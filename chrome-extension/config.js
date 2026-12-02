/**
 * Sheild-X — Chrome Extension Environment & API Configuration (config.js)
 * Shared by background.js (MV3 service worker), popup.js, and warning.js.
 *
 * Local development continues to use http://127.0.0.1:5000 by default.
 * For Render production, either:
 *   1. Set DEFAULT_ENVIRONMENT = "production" and update ENVIRONMENTS.production.baseUrl
 *      to your deployed Render URL, OR
 *   2. Switch between Local Dev and Render Production directly inside the extension popup.
 */

(function (global) {
  'use strict';

  const DEFAULT_ENVIRONMENT = 'development';

  const ENVIRONMENTS = {
    development: {
      label: 'Local Dev (127.0.0.1:5000)',
      baseUrl: 'http://127.0.0.1:5000',
      browserCheckTimeoutMs: 1200,
      statusTimeoutMs: 3000,
    },
    production: {
      label: 'Render Cloud (HTTPS)',
      // Replace with your live Render service URL after deploying (e.g. https://sheild-x-xxxx.onrender.com)
      baseUrl: 'https://sheild-x.onrender.com',
      browserCheckTimeoutMs: 3500,
      statusTimeoutMs: 8000,
    },
  };

  function normalizeBackendUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return '';
    const trimmed = rawUrl.trim().replace(/\/+$/, '');
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return '';
      }
      return `${parsed.protocol}//${parsed.host}`;
    } catch {
      return '';
    }
  }

  function getBackendSettings() {
    return new Promise((resolve) => {
      const fallback = {
        environment: DEFAULT_ENVIRONMENT,
        backendUrl: ENVIRONMENTS[DEFAULT_ENVIRONMENT].baseUrl,
        browserCheckTimeoutMs: ENVIRONMENTS[DEFAULT_ENVIRONMENT].browserCheckTimeoutMs,
        statusTimeoutMs: ENVIRONMENTS[DEFAULT_ENVIRONMENT].statusTimeoutMs,
      };

      if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
        resolve(fallback);
        return;
      }

      chrome.storage.local.get(
        {
          apiEnvironment: DEFAULT_ENVIRONMENT,
          prodBackendUrl: ENVIRONMENTS.production.baseUrl,
        },
        (stored) => {
          if (chrome.runtime && chrome.runtime.lastError) {
            resolve(fallback);
            return;
          }
          const envKey = stored.apiEnvironment === 'production' ? 'production' : 'development';
          const envCfg = ENVIRONMENTS[envKey];
          const customProd = normalizeBackendUrl(stored.prodBackendUrl);
          const backendUrl =
            envKey === 'production' ? (customProd || envCfg.baseUrl) : envCfg.baseUrl;

          resolve({
            environment: envKey,
            backendUrl,
            browserCheckTimeoutMs: envCfg.browserCheckTimeoutMs,
            statusTimeoutMs: envCfg.statusTimeoutMs,
          });
        }
      );
    });
  }

  global.SHEILDX_CONFIG = {
    DEFAULT_ENVIRONMENT,
    ENVIRONMENTS,
    normalizeBackendUrl,
    getBackendSettings,
  };
})(typeof self !== 'undefined' ? self : window);
