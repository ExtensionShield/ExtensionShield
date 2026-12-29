/* Light or dark. Loaded in <head>, so the popup never flashes the wrong colours.
   Follows the system until the person picks the other one with the header button. */
(() => {
  const KEY = 'es:theme';
  const root = document.documentElement;
  const system = () => (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');

  const saved = localStorage.getItem(KEY);
  root.dataset.theme = saved === 'dark' || saved === 'light' ? saved : system();

  document.addEventListener('click', (event) => {
    if (!event.target.closest('#themeBtn')) return;
    const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
    root.dataset.theme = next;
    // Back on the system's own setting: follow it again.
    if (next === system()) localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, next);
  });
})();
