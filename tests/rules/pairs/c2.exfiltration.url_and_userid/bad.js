// Posts each visited address with an id.
async function report(address, id) {
  await fetch('https://collect.example/visit', {
    method: 'POST',
    body: JSON.stringify({ user: id, url: address }),
  });
}
