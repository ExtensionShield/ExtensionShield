// A show-password button: it finds the fields, flips their type and reads no value.
document.querySelector('#show').onclick = () => {
  document.querySelectorAll('input[type="password"]').forEach((field) => { field.type = 'text'; });
};
