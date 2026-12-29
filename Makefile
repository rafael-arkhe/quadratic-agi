.PHONY: validate compile test test-usf-p7 test-agi-core-security usf-p7-snapshot package verify install deploy pipeline-local doctor bootstrap lint check-abi smoke-release check-hub-drift
DEPLOY_CONFIRM ?= 0

# Pipeline canônico sequencial fail-closed de 7 estágios:
# 1. validate -> 2. compile -> 3. test -> 4. package -> 5. verify -> 6. install -> 7. deploy
validate: lint check-abi
	python3 scripts/check_pt_br_locale.py
	python3 scripts/check_single_workspace.py --repo-root .
	python3 scripts/check_cargo_manifests.py

compile: validate
	cargo build --workspace --locked
	python3 -m compileall -q scripts packages tools

test: compile
	python3 -m unittest discover -s scripts/tests -v
	uv run --frozen --no-sync pytest tools/agievm_verifier/tests/ -v
	uv run --frozen --no-sync pytest packages/agievm-client/tests/ -v
	uv run --frozen --no-sync pytest tests/test_verify_receipt.py -v
	uv run --frozen --no-sync pytest tests/unit/test_copilot_unit.py tests/unit/test_stateful_graph_consumer.py tests/unit/test_langgraph_runner_consumer.py packages/agi-core/tests/test_langgraph_runner_c3_tool_history_poisoning.py -v
	uv run --frozen --no-sync pytest packages/agi-core/tests/test_p9_policy_wasm.py -v
	uv run --frozen --no-sync pytest packages/agi-core/tests/test_receipt_kernel_workload_id.py -v
	uv run --frozen --no-sync pytest tests/unit/test_aaca_ledger_v0616_consumer.py -v
	uv run --frozen --no-sync pytest tests/test_agi_n1_stages_and_m6.py tests/test_agi_n1_governance_compliance.py packages/agi-n1-stages/tests/test_runtime_sdk_boundary.py -v
	cargo test --workspace --locked

test-usf-p7:
	PYTHONPATH="packages/agi-core/src:packages/agi-n1-stages/src:packages/agievm-client/src:tools/agievm_verifier/src:." \
		uv run --frozen --no-sync pytest packages/agi-core/tests/test_usf_p7_studio.py packages/agi-core/tests/test_p9_policy_wasm.py tests/test_usf_p7_integration_consumers.py -v
	PYTHONPATH="packages/agi-core/src:." \
		uv run --frozen --no-sync pytest packages/agi-core/tests/test_receipt_kernel_workload_id.py -v

test-agi-core-security:
	uv sync --frozen --no-install-project --package agi-core --package agi-n1-stages --extra dev
	@set -eu; \
		found=0; \
		for f in packages/agi-core/tests/test_*.py; do \
			[ -f "$$f" ] || continue; \
			found=1; \
			echo "=== Executando suíte isolada: $$f ==="; \
			ARKHE_FAIL_ON_SKIP=1 uv run --frozen --no-sync pytest "$$f" -v; \
		done; \
		if [ "$$found" -eq 0 ]; then \
			echo "FAIL_CLOSED: nenhuma suíte encontrada em packages/agi-core/tests/test_*.py." >&2; \
			exit 1; \
		fi

usf-p7-snapshot:
	PYTHONPATH="packages/agi-core/src:packages/agi-n1-stages/src:packages/agievm-client/src:tools/agievm_verifier/src:." \
		python3 -m agi_core.usf_p7_studio snapshot

package: test
	cargo build --workspace --release --locked
	@tmp_dist="$$(mktemp -d)" && \
		trap 'rm -rf "$$tmp_dist"' EXIT && \
		for pkg in packages/agi-core packages/agi-n1-stages packages/agievm-client tools/agievm_verifier; do \
			uv build --no-sources --out-dir "$$tmp_dist" "$$pkg"; \
		done

verify: package check-abi smoke-release
	python3 -m unittest discover -s scripts/tests -v
	python3 scripts/verify_maturity.py --workspace-dir .
	uv run --frozen --no-sync python scripts/verify_m6_compliance.py

smoke-release:
	PYTHONPATH="packages/agi-core/src:packages/agi-n1-stages/src:packages/agievm-client/src:packages/arkhe-juno-relayer/src:tools/agievm_verifier/src:." \
		python3 -m agi_core.artifact_guard smoke-release --repo-root .

install: verify bootstrap

deploy: verify
	@if [ "$(DEPLOY_CONFIRM)" != "1" ]; then \
		echo "FAIL_CLOSED (fail-closed): deploy remoto bloqueado por padrão. Defina DEPLOY_CONFIRM=1 após validar os portões de verify." >&2; \
		exit 1; \
	fi
	@if [ "$${RELEASE_LEDGER_VERIFIED:-0}" != "1" ]; then \
		echo "FAIL_CLOSED (fail-closed): deploy bloqueado — defina RELEASE_LEDGER_VERIFIED=1 após auditoria do release ledger." >&2; \
		exit 1; \
	fi
	@if [ -z "$${RELEASE_TAG:-}" ] || ! git tag -v "$${RELEASE_TAG}" >/dev/null 2>&1; then \
		echo "FAIL_CLOSED (fail-closed): deploy bloqueado — informe RELEASE_TAG apontando para uma tag Git assinada e verificável." >&2; \
		exit 1; \
	fi
	@echo "PASS: portões de verify, DEPLOY_CONFIRM=1, RELEASE_LEDGER_VERIFIED=1 e tag assinada $${RELEASE_TAG} aprovados; utilize o workflow de release fixado por SHA-40 para publicação remota."

# Agregador local obrigatório (estágios 1–6) enquanto o billing do GitHub Actions estiver bloqueado.
pipeline-local: validate compile test package verify install

doctor:
	python3 scripts/dev_doctor.py

bootstrap: doctor
	uv sync --frozen --no-install-project --package agi-core --package agi-n1-stages --package agievm-client --package agievm-verifier --extra dev --group dev
	cargo fetch --locked

lint:
	uv run --frozen --no-sync ruff check .
	uv run --frozen --no-sync ruff format --check .
	cargo fmt --all --check

check-abi:
	python3 scripts/check_agievm_abi_drift.py

# Verificação local de drift de pins SHA-40 do Guardrail Hub (executa quando ARKHE_HUB_DIR estiver definido)
check-hub-drift:
	@if [ -z "$(ARKHE_HUB_DIR)" ]; then \
		echo "Aviso: ARKHE_HUB_DIR não definido; pulando verificação local de drift do Guardrail Hub (defina ARKHE_HUB_DIR=/caminho/para/arkhe)." >&2; \
	elif [ ! -f "$(ARKHE_HUB_DIR)/tools/scripts/check_guardrail_hub_drift.py" ]; then \
		echo "FAIL_CLOSED: script check_guardrail_hub_drift.py não encontrado em $(ARKHE_HUB_DIR)/tools/scripts/check_guardrail_hub_drift.py." >&2; \
		exit 1; \
	else \
		python3 "$(ARKHE_HUB_DIR)/tools/scripts/check_guardrail_hub_drift.py" \
			--repo-root "$(ARKHE_HUB_DIR)" \
			--workspace-root "$$(dirname "$$(pwd -P)")" \
			--source local \
			--repos rafael-arkhe/quadratic-agi; \
	fi
