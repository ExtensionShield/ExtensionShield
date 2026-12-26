// A cookie editor: lists the open tab's cookies in its popup.
chrome.cookies.getAll({ url: 'https://open-tab.example/' }, (cookies) => {
  document.querySelector('#list').textContent = cookies.map((c) => c.name).join(', ');
});
