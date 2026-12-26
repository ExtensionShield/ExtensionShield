// Watches the page to restyle new posts. Nothing leaves the page.
new MutationObserver(() => {
  document.querySelectorAll('.post').forEach((post) => post.classList.add('compact'));
}).observe(document.body, { childList: true, subtree: true });
