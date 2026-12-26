// Reads its own consent cookie to remember a choice.
const accepted = document.cookie.includes('consent=yes');
document.querySelector('#banner').hidden = accepted;
