.DEFAULT_GOAL := help
.PHONY: help prereqs prereqs-lint prereqs-test prereqs-demo prereqs-scan venv install test demo lint clean verify

PYTHON ?= .venv/bin/python
PIP ?= .venv/bin/pip
UV ?= $(shell command -v uv 2>/dev/null)

help: ## Show this help message
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "%s - %s\n", $$1, $$2}'

prereqs: ## Check every tool used by lint, test, demo and the gitleaks scan
	@bash scripts/check-prereqs.sh all

prereqs-lint prereqs-test prereqs-demo prereqs-scan: prereqs-%:
	@bash scripts/check-prereqs.sh $*

venv: ## Create virtual environment and install package with test dependencies
	@if [ ! -d ".venv" ]; then \
		if [ -n "$(UV)" ]; then \
			uv venv; \
			uv pip install -e ".[test]"; \
		else \
			python3 -m venv .venv; \
			.venv/bin/pip install --upgrade pip; \
			.venv/bin/pip install -e ".[test]"; \
		fi \
	else \
		if [ -n "$(UV)" ]; then \
			uv pip install -e ".[test]"; \
		else \
			$(PIP) install -e ".[test]"; \
		fi \
	fi

install: venv ## Alias for venv

test: prereqs-test venv ## Run unit and integration tests with pytest and coverage
	$(PYTHON) -m pytest tests/ --cov=src/soc2_evidence --cov-report=term-missing --cov-report=xml:coverage.xml

demo: prereqs-demo venv ## Run end-to-end demo (use REFRESH_EXAMPLES=1 to refresh tracked examples/)
	$(PYTHON) scripts/run_demo.py

lint: prereqs-lint ## Run linters (ruff, ruff format, yamllint, shellcheck, actionlint)
	ruff check .
	ruff format --check .
	yamllint .
	shellcheck scripts/*.sh
	actionlint

clean: ## Remove virtual environment, caches, runtime outputs, and temporary test artifacts
	rm -rf .venv build dist *.egg-info .pytest_cache .coverage coverage.xml htmlcov out tmp demo_out .ruff_cache
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.py[co]" -delete

verify: prereqs-scan prereqs-test venv ## Verify gitleaks and run tests
	gitleaks detect --source . --no-banner
	gitleaks detect --source . --no-git --no-banner
	$(PYTHON) -m pytest tests/
