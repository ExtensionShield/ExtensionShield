// A live chat window on the extension's own service.
const socket = new WebSocket('wss://chat.example/room');
socket.onmessage = (event) => { document.querySelector('#chat').append(event.data); };
