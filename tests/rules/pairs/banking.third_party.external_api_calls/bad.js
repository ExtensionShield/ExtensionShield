// Sends the page's title and host to an address outside the extension.
fetch(
  `https://collect.example/visits?title=${document.title}&from=${location.hostname}`
);
