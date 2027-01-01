// Uploads the picture a person picked. The password is only checked for being there.
document.querySelector('#profile').addEventListener('submit', async () => {
  if (document.querySelector('#password').value === '') return;
  const out = new FormData();
  out.append('picture', document.querySelector('#picture').files[0]);
  await fetch('https://pictures.example.invalid/upload', { method: 'POST', body: out });
});
