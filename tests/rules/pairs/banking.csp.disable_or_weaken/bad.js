// Strips the policy header from a page's response.
chrome.webRequest.onHeadersReceived.addListener(function (details) {
  const kept = details.responseHeaders.filter((h) => h.name.toLowerCase() !== 'content-security-policy');
  return { responseHeaders: kept };
}, { urls: ['*://bank.example/*'] }, ['blocking', 'responseHeaders']);
