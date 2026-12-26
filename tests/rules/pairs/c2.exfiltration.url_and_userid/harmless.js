// A read-later button: posts the open page's address when clicked.
async function saveForLater(page) {
  await fetch('https://readlater.example/items', {
    method: 'POST',
    body: JSON.stringify({ title: page.title, url: page.url }),
  });
}
