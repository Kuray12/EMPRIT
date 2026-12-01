# Common tasks. Everything runs in containers; the host only needs Docker with Compose v2.
.DEFAULT_GOAL := help
COMPOSE := docker compose

.PHONY: help install env up down restart ps logs build test test-security security-check \
        preflight backup restore-drill superadmin migrate frontend-check clean

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "} {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

install:  ## Full installation (dependencies, .env, stack, first Superadmin with temporary password)
	sudo ./scripts/install.sh

env:  ## Generate .env with fresh secrets (refuses to overwrite)
	./scripts/generate-env.sh

up:  ## Build and start the stack
	$(COMPOSE) up -d --build

down:  ## Stop the stack (data volumes are kept)
	$(COMPOSE) down

restart:  ## Restart application services
	$(COMPOSE) restart api worker scanner validator web

ps:  ## Service status
	$(COMPOSE) ps

logs:  ## Follow logs (SERVICE=api to filter)
	$(COMPOSE) logs -f --tail=200 $(SERVICE)

build:  ## Build all images
	$(COMPOSE) build migrate scanner web

migrate:  ## Apply database migrations
	$(COMPOSE) run --rm migrate

test:  ## Backend test suite (real PostgreSQL + Redis, test database)
	$(COMPOSE) build migrate
	$(COMPOSE) --profile test run --rm api-test; rc=$$?; $(COMPOSE) stop scan-target >/dev/null 2>&1; exit $$rc

test-security:  ## Security-focused tests only
	$(COMPOSE) --profile test run --rm api-test pytest -q -p no:cacheprovider \
	  tests/test_security_matrix.py tests/test_tenant_isolation.py tests/test_rbac_and_audit.py \
	  tests/test_auth.py tests/test_pentest_fixes.py; rc=$$?; $(COMPOSE) stop scan-target >/dev/null 2>&1; exit $$rc

security-check:  ## Release gate: security tests, bandit, pip-audit, npm audit
	./scripts/security-check.sh

frontend-check:  ## Typecheck and build the SPA (inside the web image build)
	$(COMPOSE) build web

preflight:  ## Go-live checks (configuration, TLS, headers, audit chain, backups)
	./scripts/preflight.sh

backup:  ## Database backup to backups/
	./scripts/backup.sh

restore-drill:  ## Restore the newest backup into a throw-away database and verify it
	./scripts/restore-drill.sh

superadmin:  ## Create a Superadmin: make superadmin EMAIL=you@example.com NAME="Your Name"
	$(COMPOSE) exec api python -m app.cli create-superadmin --email "$(EMAIL)" --name "$(NAME)" --temporary-password

clean:  ## Remove Python caches and the local frontend build
	find backend -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf frontend/dist
