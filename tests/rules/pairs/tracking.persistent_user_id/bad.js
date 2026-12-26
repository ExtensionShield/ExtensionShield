// Makes a random id and keeps it.
const bytes = new Uint8Array(16);
chrome.storage.local.set({ userId: crypto.getRandomValues(bytes) }, () => {});
