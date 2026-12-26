// A sign-in button for the extension's own sync.
document.querySelector('#sign-in').onclick = () => {
  chrome.identity.getAuthToken({ interactive: true }, () => {
    document.querySelector('#state').textContent = 'Signed in';
  });
};
