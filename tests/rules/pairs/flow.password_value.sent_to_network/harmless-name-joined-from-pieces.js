// Shows a hint for a short password and sends the search word, never the password. The id of the field is joined from two pieces.
document.querySelector('#login').addEventListener('submit', () => {
  const id = 'pa' + 'ssword';
  document.querySelector('#hint').hidden = document.getElementById(id).value.length >= 12;
  fetch('https://search.example.invalid/?q=' + encodeURIComponent(document.querySelector('#search').value));
});
