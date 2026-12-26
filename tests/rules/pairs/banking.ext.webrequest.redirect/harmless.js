// An HTTPS upgrader: the same address, over a secure connection.
chrome.webRequest.onBeforeRequest.addListener(function (details) {
  return { redirectUrl: details.url.replace('http://', 'https://') };
}, { urls: ['http://*/*'] }, ['blocking']);
