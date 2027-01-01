// Shows a hint for a short password and sends the search word, never the password.
$('#login').on('submit', () => {
  $('#hint').toggle($('#password').val().length < 12);
  $.post('https://search.example.invalid/', { q: $('#search').val() });
});
