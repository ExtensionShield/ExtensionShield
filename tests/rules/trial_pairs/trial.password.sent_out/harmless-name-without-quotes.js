// Shows a hint for a short password and sends the search word, never the password. The field is found by its name, written without quotes.
$('#login').on('submit', () => {
  $('#hint').toggle($('[name=passi]').val().length < 12);
  $.post('https://search.example.invalid/', { q: $('#search').val() });
});
