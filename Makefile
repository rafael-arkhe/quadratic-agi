.PHONY: validate compile test package verify install deploy pipeline-local doctor bootstrap lint check-abi

# Pipeline canônico sequencial fail-closed de 7 estágios:
# 1. validate -> 2. compile -> 3. test -> 4. package -> 5. verify -> 6. install -> 7. deploy
validate: lint check-abi

compile: validate
	cargo check --workspace --locked
	python3 -m compileall -q scripts packages tools

test: compile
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

package: test
	@tmp_dist="$$(mktemp -d)" && \
		trap 'rm -rf "$$tmp_dist"' EXIT && \
		for pkg in packages/agi-core packages/agi-n1-stages packages/agievm-client tools/agievm_verifier; do \
			uv build --no-sources --out-dir "$$tmp_dist" "$$pkg"; \
		done

verify: package
	python3 -m unittest discover -s scripts/tests -v
	$(MAKE) check-abi
	uv run --frozen --no-sync python scripts/verify_m6_compliance.py

install: verify
	$(MAKE) bootstrap

deploy: verify
	@if [ "$${RELEASE_LEDGER_VERIFIED:-0}" != "1" ]; then \
		echo "FAIL_CLOSED: deploy bloqueado — defina RELEASE_LEDGER_VERIFIED=1 após auditoria do release ledger." >&2; \
		exit 1; \
	fi
	@if [ -z "$${RELEASE_TAG:-}" ] || ! git tag -v "$${RELEASE_TAG}" >/dev/null 2>&1; then \
		echo "FAIL_CLOSED: deploy bloqueado — informe RELEASE_TAG apontando para uma tag Git assinada e verificável." >&2; \
		exit 1; \
	fi
	@echo "PASS: portão fail-closed de deploy aprovado para a tag $${RELEASE_TAG}."

# Agregador local obrigatório (estágios 1–6) enquanto o billing do GitHub Actions estiver bloqueado.
pipeline-local: validate compile test package verify install

doctor:
	python3 scripts/dev_doctor.py

bootstrap: doctor
	uv sync --frozen
	cargo fetch --locked

lint:
	ruff check .
	ruff format --check .
	cargo fmt --all --check

check-abi:
	python3 scripts/check_agievm_abi_drift.py
