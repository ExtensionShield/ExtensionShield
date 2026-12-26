// Asks the extension's own service for new notifications every five minutes.
setInterval(function () {
  fetch('https://notes.example/unread').then((reply) => reply.json()).then((reply) => {
    chrome.action.setBadgeText({ text: String(reply.count) });
  });
}, 300000);
