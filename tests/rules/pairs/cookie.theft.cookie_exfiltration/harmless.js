// Reads its own language cookie to pick a label.
const french = document.cookie.includes('lang=fr');
document.querySelector('#label').textContent = french ? 'Oui' : 'Yes';
