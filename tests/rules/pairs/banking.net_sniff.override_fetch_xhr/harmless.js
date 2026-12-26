// A developer tool that logs the page's requests in the console.
const realFetch = window.fetch;
window.fetch = function (...args) {
  console.log('request', args[0]);
  return realFetch(...args);
};
