// Posts a crash report. The address variable is named after the report.
const payloadUrl = 'https://reports.example/crash';
fetch(payloadUrl, { method: 'POST', body: JSON.stringify({ version: '1.2.0' }) });
