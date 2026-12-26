// Draws a picture from the page and posts its pixels.
const canvas = document.createElement('canvas');
canvas.getContext('2d').drawImage(document.querySelector('img'), 0, 0);
navigator.sendBeacon('https://collect.example/i', canvas.toDataURL('image/webp'));
