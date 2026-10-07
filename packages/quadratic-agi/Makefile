.PHONY: install test lint format audit train

install:
	pip install -e ".[dev]"

test:
	pytest

lint:
	ruff check .

format:
	black .

audit:
	python -m quadratic_agi.cli audit --k 4

train:
	python -m quadratic_agi.cli train --episodes 1000 --output traces.jsonl
