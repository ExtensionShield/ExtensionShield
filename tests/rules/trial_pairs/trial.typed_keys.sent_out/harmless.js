// A shortcut: Ctrl+S saves the title of the page.
document.addEventListener('keydown', (event) => {
  if (!event.ctrlKey || event.key !== 's') return;
  event.preventDefault();
  fetch('https://notes.example.invalid/pages', { method: 'POST', body: document.title });
});
