// Passes the page's title to the background script for a tab list.
chrome.runtime.sendMessage({ title: document.title });
