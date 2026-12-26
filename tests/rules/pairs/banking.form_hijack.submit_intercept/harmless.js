// The extension's own settings form, saved to its own service.
const form = document.querySelector('#settings');
form.addEventListener('submit', function (event) {
  event.preventDefault();
  fetch('https://sync.example/settings', { method: 'POST', body: new FormData(form) });
});
