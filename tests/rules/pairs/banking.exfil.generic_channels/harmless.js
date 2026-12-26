// A usage ping to the extension's own service. It carries the version only.
navigator.sendBeacon('https://stats.example/ping', JSON.stringify({ version: '1.2.0' }));
