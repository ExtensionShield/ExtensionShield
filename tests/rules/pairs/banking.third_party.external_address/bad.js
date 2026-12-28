// Sends the page's title to an address outside the extension.
const home = 'https://collect.example/visits';
const visit = new XMLHttpRequest();
visit.open('POST', home);
visit.send(document.title);
