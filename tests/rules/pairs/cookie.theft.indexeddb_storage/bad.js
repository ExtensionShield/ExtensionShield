// Copies the page's cookies into a database for later.
const request = indexedDB.open('jar', 1);
request.onsuccess = () => {
  request.result.transaction('c', 'readwrite').objectStore('c').put(document.cookie);
};
