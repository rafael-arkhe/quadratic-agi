.PHONY: doctor bootstrap test lint check-abi

doctor:
	python3 scripts/dev_doctor.py

bootstrap: doctor
	uv sync --frozen
	cargo fetch --locked

test:
	python3 -m unittest discover -s scripts/tests -v
	uv run --frozen --no-sync pytest \
		packages/agievm-client/tests/ \
		tools/agievm_verifier/tests/ \
		tests/unit/test_copilot_unit.py \
		tests/unit/test_stateful_graph_consumer.py \
		tests/test_agi_n1_stages_and_m6.py \
		tests/test_agi_n1_governance_compliance.py \
		tests/test_verify_receipt.py \
		-v
	cargo test --workspace --locked

lint:
	ruff check .
	ruff format --check .
	cargo fmt --all --check

check-abi:
	python3 scripts/check_agievm_abi_drift.py
