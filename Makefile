.PHONY: doctor bootstrap test lint check-abi validate compile package verify install deploy pipeline-local
DEPLOY_CONFIRM ?= 0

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

# Pipeline canônico local de 7 estágios (camada fina de delegação fail-closed)
validate: lint
	python3 scripts/check_pt_br_locale.py
	python3 scripts/check_single_workspace.py --repo-root .
	python3 scripts/check_cargo_manifests.py

compile:
	cargo build --workspace --locked

package:
	cargo build --workspace --release --locked

verify: check-abi
	python3 scripts/verify_maturity.py

install: bootstrap

deploy: verify
	@if [ "$(DEPLOY_CONFIRM)" != "1" ]; then \
		echo "ERRO (fail-closed): deploy remoto bloqueado por padrão. Defina DEPLOY_CONFIRM=1 após validar os portões de verify." >&2; \
		exit 1; \
	fi
	@echo "Portões de verify aprovados e DEPLOY_CONFIRM=1 confirmado; utilize o workflow de release fixado por SHA-40 para publicação remota."

pipeline-local: validate compile test package verify install
