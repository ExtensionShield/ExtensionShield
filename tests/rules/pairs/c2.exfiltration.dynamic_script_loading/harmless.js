// Adds a script element that points at a packaged file.
const tag = document.createElement('script');
tag.src = chrome.runtime.getURL('page/bridge.js');
document.head.append(tag);
