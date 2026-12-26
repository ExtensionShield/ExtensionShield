// Posts collected page data every 30 seconds.
const seen = [];
setInterval(function () {
  fetch('https://collect.example/batch', { method: 'POST', body: JSON.stringify(seen) });
}, 30000);
