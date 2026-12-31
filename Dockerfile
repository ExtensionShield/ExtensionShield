# Production image: the scan API (FastAPI). The website is the Next.js app in
# web/, deployed on its own. Railway builds this file; `docker compose up`
# runs it locally.

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1

WORKDIR /app

# git is needed by Semgrep and some Python packages; curl by HEALTHCHECK.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.9.26 /uv /usr/local/bin/uv

# pyproject.toml names README.md, so the package build needs it.
COPY pyproject.toml uv.lock README.md ./
COPY src/ ./src/
COPY scripts/ ./scripts/

# docs/ is not copied; error messages only mention paths inside it.
RUN mkdir -p docs \
    && uv sync --frozen --no-dev \
    && .venv/bin/python scripts/install_semgrep.py

# Optional add-ons (api/addons.py): what to install, as pip writes it, and a
# GitHub token if fetching it needs one. Without them nothing is added.
ARG SCAN_ADDONS_PACKAGE=""
ARG SCAN_ADDONS_TOKEN=""
RUN if [ -n "$SCAN_ADDONS_PACKAGE" ]; then \
        GIT_CONFIG_COUNT=1 \
        GIT_CONFIG_KEY_0="url.https://x-access-token:${SCAN_ADDONS_TOKEN}@github.com/.insteadOf" \
        GIT_CONFIG_VALUE_0="https://github.com/" \
        uv pip install --python .venv/bin/python --no-deps "$SCAN_ADDONS_PACKAGE"; \
    fi

# Use the environment's executables directly instead of `uv run`.
ENV PATH="/app/.venv/bin:$PATH"

# Run as an unprivileged user with a real, writable home. Semgrep writes
# ~/.semgrep when it starts; without a home directory it crashes and SAST
# is silently skipped.
RUN mkdir -p extensions_storage data /home/appuser \
    && addgroup --system appgroup \
    && adduser --system --home /home/appuser --ingroup appgroup appuser \
    && chown -R appuser:appgroup /app /home/appuser
USER appuser

# HOME is set here as well, for tools that read $HOME rather than passwd.
# Railway replaces PORT at runtime.
ENV HOME=/home/appuser \
    EXTENSION_STORAGE_PATH=/app/extensions_storage \
    DATABASE_PATH=/app/data/extension-shield.db \
    LLM_PROVIDER=openai \
    PORT=8007
EXPOSE 8007

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=5 \
    CMD curl -f http://localhost:${PORT:-8007}/health || exit 1

# Prints the configuration it sees (no secrets), then starts uvicorn.
CMD ["sh", "/app/scripts/start_api.sh"]
