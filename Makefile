.PHONY: install seed run test
install:
	pip install -e ".[dev]"
seed:
	python -m openresolve.seed
run:
	uvicorn openresolve.main:app --reload --port 8000
test:
	python -m pytest -q
