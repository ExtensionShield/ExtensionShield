// A password-strength meter: it listens on the field, loads its own word list and sends nothing.
document.querySelector('input[type="password"]').addEventListener('input', async (event) => {
  const typed = event.target.value;
  const reply = await fetch(chrome.runtime.getURL('common-passwords.json'));
  const common = (await reply.json()).includes(typed);
  document.querySelector('#bar').style.width = (common ? 5 : Math.min(typed.length * 8, 100)) + '%';
});
