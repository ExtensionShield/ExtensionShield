# Extension / Web UI (MIT — Public)

The scanner web UI is part of the open core. Canonical source:

- **`../../web/`** — the website (Next.js): trigger a scan, upload a CRX/ZIP, view the report. No proprietary logic or secrets in the browser bundle; sign-in is off unless its Supabase settings are set, and cloud-only API routes return 501 outside cloud mode.

In OSS mode the UI works without sign-in; cloud-only features (history, karma, review queue, the Careers form) are hidden or disabled and the API returns HTTP 501 for those routes.

See [OPEN_CORE_BOUNDARIES.md](../../docs/OPEN_CORE_BOUNDARIES.md).
