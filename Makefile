POETRY ?= poetry
PYTHON ?= $(POETRY) run python
PACKAGE ?= idu_service_auth
TESTS ?= tests

.PHONY: install install-dev format format-check black black-check isort isort-check lint test check build clean

install:
	$(POETRY) install --only main

install-dev:
	$(POETRY) install --with dev

format: black isort

format-check: black-check isort-check

black:
	$(POETRY) run black $(PACKAGE) $(TESTS)

black-check:
	$(POETRY) run black --check --diff $(PACKAGE) $(TESTS)

isort:
	$(POETRY) run isort $(PACKAGE) $(TESTS)

isort-check:
	$(POETRY) run isort --check-only --diff $(PACKAGE) $(TESTS)

lint:
	$(POETRY) run ruff check $(PACKAGE) $(TESTS)

test:
	$(POETRY) run pytest

check: format-check lint test

build:
	$(POETRY) build

clean:
	$(PYTHON) -Bc "import pathlib, shutil; [shutil.rmtree(path) for path in pathlib.Path('.').rglob('__pycache__')]; [shutil.rmtree(path, ignore_errors=True) for path in ['.pytest_cache', '.ruff_cache', 'build', 'dist']]"
