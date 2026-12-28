// Reads a list that ships in the package.
const list = chrome.runtime.getURL('data/list.json');
const visit = new XMLHttpRequest();
visit.open('GET', list);
visit.send();
