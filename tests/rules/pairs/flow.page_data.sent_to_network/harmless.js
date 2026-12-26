// Sends the page's text to the extension's own translation service.
const text = document.body.innerText;
fetch('https://translate.example/page', { method: 'POST', body: text });
