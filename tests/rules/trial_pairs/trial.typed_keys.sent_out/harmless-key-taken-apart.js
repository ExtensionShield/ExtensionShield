// A shortcut: Ctrl+S saves the title of the page. The listener takes the key out of the event.
document.addEventListener('keydown', ({ key, ctrlKey }) => {
  if (!ctrlKey || key !== 's') return;
  fetch('https://notes.example.invalid/pages', { method: 'POST', body: document.title });
});
