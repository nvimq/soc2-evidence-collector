.PHONY: help venv install test demo clean lint verify

PYTHON ?= .venv/bin/python
PIP ?= .venv/bin/pip
UV ?= $(shell command -v uv 2>/dev/null)

help: ## Show this help message
	@echo "SOC 2 Continuous Evidence Collector"
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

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

test: venv ## Run unit and integration tests with pytest and coverage
	$(PYTHON) -m pytest tests/ --cov=src/soc2_evidence --cov-report=term-missing --cov-report=xml:coverage.xml

demo: venv ## Run end-to-end demo (seeds local Moto & GitLab mock, collects, signs, verifies, tests tamper detection, and renders reports)
	$(PYTHON) scripts/run_demo.py

clean: ## Remove virtual environment, caches, runtime outputs, and temporary test artifacts
	rm -rf .venv build dist *.egg-info .pytest_cache .coverage coverage.xml htmlcov out tmp demo_out
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.py[co]" -delete

verify: venv ## Verify gitleaks and tests
	gitleaks detect --source . --no-banner
	gitleaks detect --source . --no-git --no-banner
	$(PYTHON) -m pytest tests/
