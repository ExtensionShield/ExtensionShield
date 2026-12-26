// Calls the extension's own service with the extension's own sign-in.
fetch('https://sync.example/settings', { credentials: "include" })
  .then((reply) => reply.json())
  .then((settings) => chrome.storage.sync.set(settings));
