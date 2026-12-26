// Keeps a downloaded word list for offline use.
const request = indexedDB.open('words', 1);
request.onsuccess = () => {
  request.result.transaction('w', 'readwrite').objectStore('w').put(['one', 'two']);
};
