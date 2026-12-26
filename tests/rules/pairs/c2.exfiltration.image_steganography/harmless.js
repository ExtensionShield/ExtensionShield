// An image editor: saves the user's drawing as a file.
const canvas = document.querySelector('#drawing');
const link = document.createElement('a');
link.download = 'drawing.webp';
link.href = canvas.toDataURL('image/webp');
link.click();
