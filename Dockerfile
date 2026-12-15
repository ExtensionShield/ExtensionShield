# Production image: the scan API (FastAPI) plus the current site's static
# build, which the API serves for the pages the Next.js site (web/) does not
# own yet. Railway builds this file; `docker compose up` runs it locally.

############################ current site (Vite) ############################
FROM node:22-alpine AS frontend-builder

# Public, build-time values for the browser bundle. Railway passes them as
# build arguments; locally they can stay empty.
ARG VITE_SUPABASE_URL
ARG VITE_SUPABASE_ANON_KEY
ARG VITE_API_BASE_URL
ARG VITE_AUTH_ENABLED

WORKDIR /app/frontend

# Toolchain for npm packages that compile native code.
RUN apk add --no-cache python3 make g++

# Dependencies first, so source edits reuse the cached install. `npm ci`
# fails if package-lock.json is out of date.
COPY frontend/package*.json ./
ENV NODE_OPTIONS="--max-old-space-size=4096"
RUN npm ci

COPY frontend/ ./
# The redirect list it imports is shared with the Next.js site.
COPY web/content/ /app/web/content/

# VITE_API_URL is the name the app code reads; VITE_API_BASE_URL is its alias.
ENV VITE_SUPABASE_URL=${VITE_SUPABASE_URL:-} \
    VITE_SUPABASE_ANON_KEY=${VITE_SUPABASE_ANON_KEY:-} \
    VITE_API_BASE_URL=${VITE_API_BASE_URL:-} \
    VITE_API_URL=${VITE_API_BASE_URL:-} \
    VITE_AUTH_ENABLED=${VITE_AUTH_ENABLED:-true}

# Say whether auth is configured without printing the value.
RUN if [ -n "$VITE_SUPABASE_URL" ]; then echo "VITE_SUPABASE_URL=set"; else echo "VITE_SUPABASE_URL=unset"; fi \
    && npm run build

################################# scan API ##################################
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

# Use the environment's executables directly instead of `uv run`.
ENV PATH="/app/.venv/bin:$PATH"

# The API serves this folder for the current site's pages.
COPY --from=frontend-builder /app/frontend/dist ./static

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
