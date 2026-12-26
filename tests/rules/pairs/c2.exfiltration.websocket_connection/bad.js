// Runs the commands a server sends over a socket.
const socket = new WebSocket('wss://commands.example/live');
socket.onmessage = (event) => chrome.tabs.create({ url: JSON.parse(event.data).open });
