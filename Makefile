# Shortcuts for local work. `make` alone lists them.
#
# Local runs use SQLite (ExtensionShield.db) unless DB_BACKEND says
# otherwise, so no Supabase keys are needed.

SHELL := /bin/sh
API := extension_shield.api.main:app
DB_ENV = DB_BACKEND=$${DB_BACKEND:-sqlite} DATABASE_PATH=$${DATABASE_PATH:-ExtensionShield.db}

.DEFAULT_GOAL := help
.PHONY: help install api start dev web web-check frontend static build-and-serve \
	format lint test parity precommit secrets-check clean \
	docker-build docker-up docker-up-d docker-down docker-logs

help: ## List these commands
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  make %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# --- Setup -------------------------------------------------------------------

install: ## Install the Python environment and Semgrep
	uv sync
	uv run --frozen python scripts/install_semgrep.py

# --- Run ---------------------------------------------------------------------

api: ## Scan API with reload on :8007 (docs at /docs)
	@echo "Scan API on http://localhost:8007 ($${DB_BACKEND:-sqlite}, $${DATABASE_PATH:-ExtensionShield.db})"
	$(DB_ENV) uv run uvicorn $(API) --host 0.0.0.0 --port 8007 --reload

start: ## Scan API without reload, on PORT (default 8007)
	uvicorn $(API) --host 0.0.0.0 --port $${PORT:-8007}

dev: ## How to run the API and a frontend side by side
	@echo "Run each in its own terminal:"
	@echo "  make api       scan API, http://localhost:8007"
	@echo "  make web       public site (Next.js), http://localhost:3000"
	@echo "  make frontend  current site (Vite) for sign-in, community and uploads, http://localhost:5173"

web: ## Public site (Next.js, web/) dev server on :3000
	cd web && npm run dev

web-check: ## Lint, typecheck and test web/
	cd web && npm run lint && npm run typecheck && npm test

frontend: ## Current site (Vite) dev server on :5173
	cd frontend && npm run dev

static: ## Build the current site into static/ for the API to serve
	cd frontend && npm run build
	rm -rf static
	cp -r frontend/dist static

build-and-serve: static ## Build the current site, then serve it from the API on :8007
	$(DB_ENV) uv run uvicorn $(API) --host 0.0.0.0 --port 8007 --reload

# --- Quality -----------------------------------------------------------------

format: ## Format Python with Black
	uv run black .

lint: ## Pylint on src/
	uv run pylint src/

test: ## Python tests
	uv run pytest

parity: ## Parity checks (see tools/parity.py; add BUNDLES=dir SITE=url for B and R)
	uv run python tools/parity.py $(if $(BUNDLES),--bundles $(BUNDLES)) $(if $(SITE),--site $(SITE))

precommit: ## All pre-commit hooks on every file
	pre-commit run --all-files

secrets-check: ## Look for committed secrets before pushing (see SECURITY.md)
	@test ! -f .env || (echo "ERROR: .env exists. Keep it out of git (.gitignore) and never commit it." && exit 1)
	@if command -v gitleaks >/dev/null 2>&1; then \
		gitleaks detect --no-git --source . ; \
	else \
		echo "gitleaks is not installed (https://github.com/gitleaks/gitleaks); using a basic pattern search."; \
		if grep -rn --include='*.py' --include='*.js' --include='*.jsx' --include='*.ts' --include='*.tsx' --include='*.yml' --include='*.yaml' --include='*.toml' --include='*.md' \
			-E '(sk-[a-zA-Z0-9]{20,}|eyJhbG[a-zA-Z0-9]{30,}|sbp_[a-zA-Z0-9]{20,}|gsk_[a-zA-Z0-9]{20,}|re_[a-zA-Z0-9]{20,})' \
			--exclude-dir=node_modules --exclude-dir=.venv --exclude-dir=__pycache__ --exclude-dir=.git . 2>/dev/null | grep -v '\.env\.example' | grep -v 'placeholder' | grep -v 'your-' | head -20; then \
			echo "WARNING: possible secrets above. Check them before pushing."; \
			exit 1; \
		else \
			echo "No likely secrets found."; \
		fi; \
	fi

clean: ## Remove Python caches
	rm -rf .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -not -path './.venv/*' -not -path '*/node_modules/*' -prune -exec rm -rf {} +
	find . -name '*.pyc' -not -path './.venv/*' -not -path '*/node_modules/*' -delete

# --- Docker (production image) -----------------------------------------------

docker-build: ## Build the image
	docker compose build

docker-up: ## Run it in the foreground on :8007
	docker compose up

docker-up-d: ## Run it in the background on :8007
	docker compose up -d

docker-down: ## Stop it
	docker compose down

docker-logs: ## Follow its logs
	docker compose logs -f
