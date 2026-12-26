// A shortcut: opens a panel on Ctrl+K and loads its help text.
document.addEventListener('keydown', (event) => {
  if (event.ctrlKey && event.key === 'k') {
    fetch('https://help.example/panel').then((reply) => reply.text()).then((text) => {
      document.querySelector('#panel').textContent = text;
    });
  }
});
