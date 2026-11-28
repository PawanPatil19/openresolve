.PHONY: install seed run test lint typecheck check
install:
	pip install -e ".[server,dev]"
seed:
	python -m openresolve.seed
run:
	OPENRESOLVE_DEV_MODE=1 uvicorn openresolve.main:app --reload --port 8000
test:
	python -m pytest -q
lint:
	ruff check .
typecheck:
	mypy
check: lint typecheck test
