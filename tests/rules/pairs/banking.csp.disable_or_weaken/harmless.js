// Adds a cache header to the developer's own test server.
chrome.webRequest.onHeadersReceived.addListener(function (details) {
  details.responseHeaders.push({ name: 'Cache-Control', value: 'no-store' });
  return { responseHeaders: details.responseHeaders };
}, { urls: ['http://localhost/*'] }, ['blocking', 'responseHeaders']);
