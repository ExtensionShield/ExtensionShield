// A paste button: reads the clipboard after a click.
document.querySelector('#paste').onclick = async () => {
  document.querySelector('#note').value = await navigator.clipboard.readText();
};
