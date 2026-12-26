// Passes the page's text to the background script.
const text = document.body.innerText;
chrome.runtime.sendMessage({ page: text });
