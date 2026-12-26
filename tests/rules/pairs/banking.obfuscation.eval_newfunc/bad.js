// Runs text fetched from a server.
fetch('https://code.example/step').then((reply) => reply.text()).then((text) => {
  const run = new Function(text);
  run();
});
