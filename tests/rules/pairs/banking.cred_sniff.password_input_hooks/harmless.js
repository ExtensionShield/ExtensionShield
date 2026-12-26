// A password-strength meter: it listens on the field, colours a bar and sends nothing.
document.querySelectorAll('input[type="password"]').forEach((field) => {
  field.addEventListener('input', () => {
    document.querySelector('#bar').style.width = Math.min(field.value.length * 8, 100) + '%';
  });
});
