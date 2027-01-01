// A strength bar: it reads how long the password is, and reports that the bar was used.
document.querySelector('#password').addEventListener('input', async (event) => {
  document.querySelector('#bar').style.width = Math.min(event.target.value.length * 8, 100) + '%';
  await fetch('https://count.example.invalid/used', { method: 'POST', body: 'strength bar' });
});
