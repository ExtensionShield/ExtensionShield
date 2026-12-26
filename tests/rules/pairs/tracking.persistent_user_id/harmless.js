// Makes an install id for crash reports, declared on the store page.
const bytes = new Uint8Array(16);
chrome.storage.local.set({ installId: crypto.getRandomValues(bytes) }, () => {});
