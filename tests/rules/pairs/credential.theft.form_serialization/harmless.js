// A feedback form, posted to the extension's own service.
const fields = new FormData(document.querySelector('#feedback'));
fetch('https://feedback.example/send', { method: 'POST', body: fields });
