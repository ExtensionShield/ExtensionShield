# CLI (MIT — Public)

The ExtensionShield CLI is part of the open core. Entry point:

- [`src/extension_shield/cli/main.py`](../../src/extension_shield/cli/main.py) — `extension-shield` command (local scan from URL or file, JSON output, report generation).

Run these commands from the repository root. `make install` also provisions the pinned Semgrep scanner.

```bash
make install
uv run --frozen extension-shield analyze --url 'https://chromewebstore.google.com/detail/...'
# or
make analyze URL=...
```

See the [setup guide](../../docs/GET_STARTED.md#local-development-oss-mode) for the Semgrep platform requirements and configuration options.

CLI uses the same scoring engine and analyzers as the API; no cloud required. See [OPEN_CORE_BOUNDARIES.md](../../docs/OPEN_CORE_BOUNDARIES.md).
