// Reads the one display setting it saved itself.
const theme = localStorage.getItem('theme');
document.body.dataset.theme = theme || 'light';
