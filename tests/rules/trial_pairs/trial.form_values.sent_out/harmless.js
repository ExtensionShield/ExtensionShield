// Uploads the picture a person picked. The form is only checked, its values are not sent.
document.querySelector('form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!event.target.elements.title.value) return;
  const upload = new FormData();
  upload.append('picture', document.querySelector('#picture').files[0]);
  await fetch('https://pictures.example.invalid/upload', { method: 'POST', body: upload });
});
