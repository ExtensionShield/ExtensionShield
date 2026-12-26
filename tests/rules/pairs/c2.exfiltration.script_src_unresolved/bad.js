// Sets a script's address from a server's reply.
fetch('https://code.example/where').then((reply) => reply.json()).then((reply) => {
  const tag = document.createElement('script');
  tag.src = reply.address;
  document.head.append(tag);
});
