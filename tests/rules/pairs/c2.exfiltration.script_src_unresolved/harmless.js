// Builds the path of a packaged file at run time.
const folder = chrome.runtime.getURL('page/');
const tag = document.createElement('script');
tag.src = folder + 'bridge.js';
document.head.append(tag);
