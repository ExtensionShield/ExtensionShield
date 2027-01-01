// A check against known leaks: it sends the first five characters of a hash, never the password.
document.querySelector('#login').addEventListener('submit', async () => {
  const secret = document.querySelector('#password').value;
  document.querySelector('#bar').style.width = Math.min(secret.length * 8, 100) + '%';
  const hash = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(secret));
  const start = [...new Uint8Array(hash)].map((part) => part.toString(16).padStart(2, '0')).join('').slice(0, 5);
  const reply = await fetch('https://leaks.example.invalid/range/' + start);
  document.querySelector('#leaks').textContent = await reply.text();
});
