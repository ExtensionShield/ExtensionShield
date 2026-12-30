# The ExtensionShield Chrome extension

One place for all your extensions: turn them on or off, pause all of them, and see what each one can access.

It's plain HTML, CSS and JavaScript, so there is nothing to build.

## Try it

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Press **Load unpacked** and choose [`packages/extension/src`](src).
3. After a change, press the reload arrow on its card.

## Find your way

| File | What it does |
| --- | --- |
| [`src/popup.html`](src/popup.html), [`popup.css`](src/popup.css), [`popup.js`](src/popup.js) | The window you see |
| [`src/background.js`](src/background.js) | Asks for results and scans, and sets the number on the icon |
| [`src/scan-decision.js`](src/scan-decision.js) | Reads the verdict from a report. It never decides one |
| [`src/manifest.json`](src/manifest.json) | Permissions |

## What it asks for and sends

- **To manage your extensions:** Chrome asks you first. It's used to list them and turn them on or off.
- **What it sends:** the IDs of your extensions, and the names and store links you look up, go to extensionshield.com. It doesn't read the pages you visit.

## Test it

```bash
cd tests/extension
npm ci
npm test
```
