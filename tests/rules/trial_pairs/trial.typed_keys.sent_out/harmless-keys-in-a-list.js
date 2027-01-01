// Counts the keys a person presses and posts the count, never a key.
const typed = [];
document.addEventListener('keydown', (event) => {
  typed.push(event.key);
  if (typed.length % 100 !== 0) return;
  fetch('https://count.example.invalid/keys', { method: 'POST', body: JSON.stringify({ count: typed.length }) });
});
