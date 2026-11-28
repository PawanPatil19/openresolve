.PHONY: install seed run test lint typecheck check
install:
	pip install -e ".[server,dev]"
seed:
	python -m openresolve.seed
run:
	uvicorn openresolve.main:app --reload --port 8000
test:
	python -m pytest -q
lint:
	ruff check .
typecheck:
	mypy
check: lint typecheck test
