// A password-strength meter: it reads the value, colours a bar and sends nothing.
document.querySelector('form').oninput = () => {
  const typed = document.querySelector('input[type="password"]').value;
  document.querySelector('#bar').style.width = Math.min(typed.length * 8, 100) + '%';
};
