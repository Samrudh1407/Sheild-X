// PhishGuard AI — Background Service Worker (Manifest V3)
// Minimal service worker: exposes the active tab URL to the popup safely.

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'GET_ACTIVE_TAB_URL') {
    // Use lastFocusedWindow (not currentWindow) — service workers run in background
    // and currentWindow can evaluate to the wrong window context in MV3.
    chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
      if (chrome.runtime.lastError || !tabs || tabs.length === 0) {
        sendResponse({ url: '', title: '' });
      } else {
        const tab = tabs[0];
        sendResponse({ url: tab.url || '', title: tab.title || '' });
      }
    });
    return true; // Keep message channel open for async response
  }
});
