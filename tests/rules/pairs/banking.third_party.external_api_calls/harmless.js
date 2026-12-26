// Reads a list that ships in the package.
fetch(
  chrome.runtime.getURL('data/list.json')
).then((reply) => reply.json());
