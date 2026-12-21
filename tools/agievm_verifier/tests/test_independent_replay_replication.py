"""Testes de consumidor isolado para replicação e verificação de recibos AGIEVM sem runtime Arkhe."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import ModuleType

import pytest
from agievm_verifier.agi_n1_receipt_canon import (
    ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH,
    ERR_REPLAY_BUNDLE_DIGEST_MISMATCH,
    ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH,
    ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH,
    ERR_REPLAY_BUNDLE_INVALID,
    ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH,
    ERR_TCB_ISOLATION_VIOLATION,
    ERR_TELEMETRY_AS_PROOF_REJECTED,
    INDEPENDENT_REPLAY_SCHEMA_VERSION,
    ZERO_BYTES32,
    IndependentReplayBundle,
    IndependentReplayVerificationError,
    derive_independent_replay_digest,
    keccak256_hex,
    verify_independent_replay_bundle,
)

FORBIDDEN_RUNTIME_ROOTS: tuple[str, ...] = (
    "arkhe",
    "arkhe_runtime",
    "agi_core",
    "agi_n1_stages",
    "agi_n1_copilot",
)

CHAT_SEED = keccak256_hex(b"agievm-independent-replay-seed-001")
MODEL_ID = keccak256_hex(b"chatevm-arbitrum-sepolia-model-v1")
GAS_COST = 148_320
HARNESS_HASH = keccak256_hex(b"foundry-m4-pinned-fork-harness-v1")


def _assert_runtime_not_in_sys_modules() -> None:
    leaked = [
        mod
        for mod in sorted(sys.modules)
        if any(mod == root or mod.startswith(f"{root}.") for root in FORBIDDEN_RUNTIME_ROOTS)
    ]
    assert leaked == [], f"Módulos do runtime carregados indevidamente em sys.modules: {leaked}"


def test_replays_receipt_without_importing_arkhe_runtime() -> None:
    """Garante re-derivação e verificação isolada fail-closed sem importar `arkhe`, `agi_core` ou `agi_n1_stages`."""
    _assert_runtime_not_in_sys_modules()

    bundle = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )

    # Contrato deve ser imutável.
    with pytest.raises(FrozenInstanceError):
        bundle.gas_cost = GAS_COST + 1  # type: ignore[misc]

    # Re-derivação independente deve coincidir com o digest selado no bundle.
    rederived_digest = derive_independent_replay_digest(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )
    assert rederived_digest == bundle.receipt_digest
    assert bundle.derive_receipt_digest() == bundle.receipt_digest

    # Bundle íntegro deve ser aprovado tanto como instância quanto via JSON desserializado.
    verdict = bundle.verify_isolated(
        expected_chat_seed=CHAT_SEED,
        expected_model_id=MODEL_ID,
        expected_gas_cost=GAS_COST,
        expected_harness_hash=HARNESS_HASH,
    )
    assert verdict.verified is True
    assert verdict.reason_code == "REPLAY_BUNDLE_VERIFIED"
    assert verdict.receipt_digest == rederived_digest
    assert verdict.chat_seed == CHAT_SEED
    assert verdict.model_id == MODEL_ID
    assert verdict.gas_cost == GAS_COST
    assert verdict.harness_hash == HARNESS_HASH

    wire_payload = json.loads(json.dumps(bundle.to_dict()))
    dict_verdict = verify_independent_replay_bundle(
        wire_payload,
        expected_chat_seed=CHAT_SEED,
        expected_model_id=MODEL_ID,
        expected_gas_cost=GAS_COST,
        expected_harness_hash=HARNESS_HASH,
    )
    assert dict_verdict == verdict

    # Adulteração direta de qualquer um dos 4 campos deve falhar fechado na re-derivação do digest.
    tampered_cases = [
        (
            "chat_seed",
            replace(bundle, chat_seed=keccak256_hex(b"seed-adulterada")),
            ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH,
        ),
        (
            "model_id",
            replace(bundle, model_id=keccak256_hex(b"modelo-adulterado")),
            ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH,
        ),
        (
            "gas_cost",
            replace(bundle, gas_cost=GAS_COST + 17),
            ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH,
        ),
        (
            "harness_hash",
            replace(bundle, harness_hash=keccak256_hex(b"harness-adulterado")),
            ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH,
        ),
    ]
    for field_name, tampered_bundle, expected_field_error in tampered_cases:
        # Sem valores esperados externos, a integridade criptográfica do bundle ainda rejeita.
        with pytest.raises(
            IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH
        ) as exc_digest:
            tampered_bundle.verify_isolated()
        assert exc_digest.value.error_code == ERR_REPLAY_BUNDLE_DIGEST_MISMATCH, field_name

        # Mesmo se o atacante recalcular o digest sobre o campo adulterado, a checagem esperada rejeita.
        forged_bundle = IndependentReplayBundle.create(
            chat_seed=tampered_bundle.chat_seed,
            model_id=tampered_bundle.model_id,
            gas_cost=tampered_bundle.gas_cost,
            harness_hash=tampered_bundle.harness_hash,
        )
        with pytest.raises(
            IndependentReplayVerificationError, match=expected_field_error
        ) as exc_field:
            forged_bundle.verify_isolated(
                expected_chat_seed=CHAT_SEED,
                expected_model_id=MODEL_ID,
                expected_gas_cost=GAS_COST,
                expected_harness_hash=HARNESS_HASH,
            )
        assert exc_field.value.reason_code == expected_field_error, field_name

    # Adulteração do payload canônico serializado também deve falhar fechado.
    tampered_payload_bundle = replace(bundle, canonical_payload="0x" + ("ab" * 32))
    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH):
        tampered_payload_bundle.verify_isolated()

    _assert_runtime_not_in_sys_modules()


@pytest.mark.parametrize(
    "forbidden_module",
    [
        "arkhe",
        "arkhe.runtime",
        "arkhe_runtime",
        "agi_core",
        "agi_core.receipt_kernel",
        "agi_n1_stages",
        "agi_n1_stages.verifier",
    ],
)
def test_independent_replay_verification_rejects_runtime_in_sys_modules(
    monkeypatch: pytest.MonkeyPatch,
    forbidden_module: str,
) -> None:
    """Impõe fail-closed o bloqueio de módulos do runtime em `sys.modules`."""
    bundle = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )
    monkeypatch.setitem(sys.modules, forbidden_module, ModuleType(forbidden_module))
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        bundle.verify_isolated()
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        verify_independent_replay_bundle(bundle.to_dict())


def test_independent_replay_bundle_rejects_invalid_fields_and_telemetry() -> None:
    """Rejeita fail-closed campos nulos, `gas_cost` inválido e telemetria observacional."""
    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
        IndependentReplayBundle.create(
            chat_seed=ZERO_BYTES32,
            model_id=MODEL_ID,
            gas_cost=GAS_COST,
            harness_hash=HARNESS_HASH,
        )

    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
        IndependentReplayBundle.create(
            chat_seed=CHAT_SEED,
            model_id=MODEL_ID,
            gas_cost=0,
            harness_hash=HARNESS_HASH,
        )

    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
        IndependentReplayBundle.create(
            chat_seed=CHAT_SEED,
            model_id=MODEL_ID,
            gas_cost=True,  # type: ignore[arg-type]
            harness_hash=HARNESS_HASH,
        )

    valid_dict = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    ).to_dict()
    telemetry_dict = {**valid_dict, "evidence_kind": "observational_telemetry"}
    with pytest.raises(IndependentReplayVerificationError, match=ERR_TELEMETRY_AS_PROOF_REJECTED):
        verify_independent_replay_bundle(telemetry_dict)


def test_independent_replay_runs_in_clean_stdlib_subprocess_without_runtime() -> None:
    """Comprova em subprocesso Python limpo (stdlib puro) que terceiros verificam o bundle sem runtime."""
    verifier_src = Path(__file__).resolve().parents[1] / "src"
    script = f"""
import json, sys
sys.path.insert(0, {str(verifier_src)!r})
from agievm_verifier.agi_n1_receipt_canon import (
    INDEPENDENT_REPLAY_SCHEMA_VERSION,
    IndependentReplayBundle,
    verify_independent_replay_bundle,
)

bundle = IndependentReplayBundle.create(
    chat_seed={CHAT_SEED!r},
    model_id={MODEL_ID!r},
    gas_cost={GAS_COST!r},
    harness_hash={HARNESS_HASH!r},
)
verdict = verify_independent_replay_bundle(
    bundle.to_dict(),
    expected_chat_seed={CHAT_SEED!r},
    expected_model_id={MODEL_ID!r},
    expected_gas_cost={GAS_COST!r},
    expected_harness_hash={HARNESS_HASH!r},
)
forbidden = ("arkhe", "arkhe_runtime", "agi_core", "agi_n1_stages", "agi_n1_copilot")
leaked = [
    m for m in sys.modules
    if any(m == p or m.startswith(p + ".") for p in forbidden)
]
assert verdict.verified is True
assert bundle.schema_version == INDEPENDENT_REPLAY_SCHEMA_VERSION
assert leaked == [], leaked
print(json.dumps({{"verified": verdict.verified, "digest": verdict.receipt_digest}}))
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Subprocesso isolado falhou: {proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload["verified"] is True
    assert payload["digest"] == derive_independent_replay_digest(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )
    assert INDEPENDENT_REPLAY_SCHEMA_VERSION == "agievm-independent-replay-bundle-v1"


def test_trusted_base_manifest_emits_canonical_json_and_rejects_divergent_identity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida emissão canônica `--emit-trusted-base-manifest` e rejeição fail-closed de `binary_hash`/`compiler_version` divergentes."""
    from agievm_verifier import cli as verifier_cli
    from agievm_verifier.agi_n1_receipt_canon import (
        ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH,
        ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH,
        TRUSTED_BASE_MANIFEST_SCHEMA_VERSION,
        TrustedBaseManifest,
        TrustedBaseManifestError,
        verify_trusted_base_manifest,
    )

    _assert_runtime_not_in_sys_modules()

    rc = verifier_cli.main(["--emit-trusted-base-manifest"])
    assert rc == verifier_cli.EXIT_OK
    emitted_raw = capsys.readouterr().out.strip()
    emitted_dict = json.loads(emitted_raw)
    manifest = TrustedBaseManifest.from_dict(emitted_dict)

    assert manifest.schema_version == TRUSTED_BASE_MANIFEST_SCHEMA_VERSION
    assert emitted_raw == manifest.to_canonical_json()
    assert len(manifest.source_hash) == 64
    assert len(manifest.binary_hash) == 64
    assert len(manifest.proof_hash) == 64
    assert len(manifest.axioms_manifest_hash) == 64
    assert manifest.compiler_version
    assert manifest.declared_scope
    assert len(manifest.residual_risks) >= 1

    # Manifesto consistente via --trusted-base-manifest deve passar.
    good_manifest_path = tmp_path / "trusted_base_good.json"
    good_manifest_path.write_text(emitted_raw + "\n", encoding="utf-8")
    assert (
        verifier_cli.main(
            [
                "--emit-trusted-base-manifest",
                "--trusted-base-manifest",
                str(good_manifest_path),
            ]
        )
        == verifier_cli.EXIT_OK
    )
    capsys.readouterr()

    # Divergência de binary_hash deve falhar fechado no contrato e no CLI.
    divergent_binary = {**emitted_dict, "binary_hash": "a" * 64}
    with pytest.raises(
        TrustedBaseManifestError, match=ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH
    ) as exc_bin:
        verify_trusted_base_manifest(manifest, divergent_binary)
    assert exc_bin.value.error_code == ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH

    bad_binary_path = tmp_path / "trusted_base_bad_binary.json"
    bad_binary_path.write_text(json.dumps(divergent_binary), encoding="utf-8")
    rc_bad_bin = verifier_cli.main(
        [
            "--emit-trusted-base-manifest",
            "--trusted-base-manifest",
            str(bad_binary_path),
        ]
    )
    assert rc_bad_bin == verifier_cli.EXIT_VERIFICATION_FAILED
    err_bin_payload = json.loads(capsys.readouterr().err)
    assert (
        err_bin_payload["error_code"] == verifier_cli.VerifierErrorCode.TRUSTED_BASE_MISMATCH.value
    )
    assert ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH in err_bin_payload["error"]

    # Divergência de compiler_version deve falhar fechado no contrato e no CLI.
    divergent_compiler = {**emitted_dict, "compiler_version": "solc-0.7.6+evm-berlin"}
    with pytest.raises(
        TrustedBaseManifestError, match=ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH
    ) as exc_comp:
        verify_trusted_base_manifest(manifest, divergent_compiler)
    assert exc_comp.value.error_code == ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH

    bad_compiler_path = tmp_path / "trusted_base_bad_compiler.json"
    bad_compiler_path.write_text(json.dumps(divergent_compiler), encoding="utf-8")
    rc_bad_comp = verifier_cli.main(
        [
            "--emit-trusted-base-manifest",
            "--trusted-base-manifest",
            str(bad_compiler_path),
        ]
    )
    assert rc_bad_comp == verifier_cli.EXIT_VERIFICATION_FAILED
    err_comp_payload = json.loads(capsys.readouterr().err)
    assert (
        err_comp_payload["error_code"] == verifier_cli.VerifierErrorCode.TRUSTED_BASE_MISMATCH.value
    )
    assert ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH in err_comp_payload["error"]

    _assert_runtime_not_in_sys_modules()
