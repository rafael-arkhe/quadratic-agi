"""Testes consumidores de `workload_id` obrigatório e isolamento de TCB em `agi_core.receipt_kernel`."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
AGI_CORE_SRC = REPO_ROOT / "packages" / "agi-core" / "src"
if AGI_CORE_SRC.is_dir() and str(AGI_CORE_SRC) not in sys.path:
    sys.path.insert(0, str(AGI_CORE_SRC))

from agi_core.receipt_kernel import (  # noqa: E402
    APPROVED_CODE,
    ERR_MISSING_WORKLOAD_ID,
    ERR_TCB_ISOLATION_VIOLATION,
    FORBIDDEN_PROPOSAL_GENERATOR_PREFIXES,
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    ReceiptWorkloadError,
    TcbIsolationError,
    WorkloadAttestedReceipt,
    assert_receipt_kernel_tcb_isolated,
    compute_workload_receipt_digest,
    find_forbidden_proposal_generator_modules,
    keccak256_hex,
    normalize_workload_id,
    private_key_to_address,
    rederive_receipt_hash,
    sign_digest_secp256k1,
    sign_workload_receipt,
    verify_workload_receipt,
)

# Chave determinística de referência (Anvil Account #0 — uso exclusivo em testes).
_TEST_SIGNER_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_TEST_OTHER_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _build_base_receipt_mapping(*, workload_id: str | None = None) -> dict[str, Any]:
    model_id = keccak256_hex(b"model:arkhe-agi-n1:1.0.0")
    signer = private_key_to_address(_TEST_SIGNER_PK)
    data: dict[str, Any] = {
        "chain_id": 421614,
        "gate_address": "0x5fbdb2315678afecb367f032d93f642f64180aa3",
        "proposal_hash": keccak256_hex(b"proposal:workload-id-test"),
        "model_id": model_id,
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": keccak256_hex(b"policy:agi-n1:v1"),
        "policy_version": "2026.12-v1",
        "context_hash": keccak256_hex(b"context:workload-id-test"),
        "evidence_coverage": 9500,
        "risk_score": 1200,
        "safety_approved": True,
        "safety_reason_code": APPROVED_CODE,
        "safety_veto_hash": ZERO_BYTES32,
        "decision_code": APPROVED_CODE,
        "consent_scope": keccak256_hex(b"consent:n1:v1"),
        "pii_commitment": keccak256_hex(b"pii:sanitized"),
        "regulatory_trail_hash": keccak256_hex(b"trail:n1"),
        "pinned_model_id": model_id,
        "signer": signer,
        "signature_scheme": SCHEME_ECDSA_SECP256K1,
    }
    data["receipt_hash"] = rederive_receipt_hash(data)
    if workload_id is not None:
        data["workload_id"] = workload_id
        data["signature"] = sign_workload_receipt(_TEST_SIGNER_PK, data, workload_id)
    else:
        # Simula assinatura legada sobre `receipt_hash` sem `workload_id`.
        data["signature"] = sign_digest_secp256k1(_TEST_SIGNER_PK, data["receipt_hash"])
    return data


def test_rejects_receipt_without_workload_id_and_enforces_tcb_isolation() -> None:
    """Rejeita fail-closed recibo sem `workload_id` e garante isolamento estrito de TCB."""
    # 1. Recibo válido com `workload_id` assinado criptograficamente deve ser aceito.
    expected_workload_id = keccak256_hex(b"tee-workload:arkhe-n1-worker:v1")
    valid_receipt = _build_base_receipt_mapping(workload_id=expected_workload_id)
    verified_digest = verify_workload_receipt(
        valid_receipt,
        expected_workload_id=expected_workload_id,
    )
    assert verified_digest == compute_workload_receipt_digest(valid_receipt, expected_workload_id)

    # 2. Recibo sem `workload_id` (ausente, nulo, vazio ou zerado) falha fechado.
    receipt_without_workload = _build_base_receipt_mapping(workload_id=None)
    with pytest.raises(ReceiptWorkloadError, match=ERR_MISSING_WORKLOAD_ID):
        verify_workload_receipt(receipt_without_workload)

    for invalid_wid in (None, "", "   ", ZERO_BYTES32, "0x1234", "not-a-hex"):
        bad_receipt = dict(valid_receipt)
        bad_receipt["workload_id"] = invalid_wid
        with pytest.raises(ReceiptWorkloadError, match=ERR_MISSING_WORKLOAD_ID):
            verify_workload_receipt(bad_receipt)

    # 3. Adulterar `workload_id` pós-assinatura invalida a verificação criptográfica.
    tampered_receipt = dict(valid_receipt)
    tampered_receipt["workload_id"] = keccak256_hex(b"tee-workload:rogue-worker:v1")
    with pytest.raises(ReceiptWorkloadError):
        verify_workload_receipt(tampered_receipt)

    # 4. Assinatura legada apenas sobre `receipt_hash` (sem `workload_id` no payload assinado) falha.
    legacy_sig_receipt = dict(valid_receipt)
    legacy_sig_receipt["signature"] = sign_digest_secp256k1(
        _TEST_SIGNER_PK, valid_receipt["receipt_hash"]
    )
    with pytest.raises(ReceiptWorkloadError):
        verify_workload_receipt(legacy_sig_receipt)

    # 5. Isolamento de TCB (AST + subprocesso limpo + guarda em tempo de execução).
    kernel_path = AGI_CORE_SRC / "agi_core" / "receipt_kernel.py"
    tree = ast.parse(kernel_path.read_text(encoding="utf-8"), filename=str(kernel_path))
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)

    for mod in imported_modules:
        assert not any(
            mod == prefix or mod.startswith(f"{prefix}.")
            for prefix in FORBIDDEN_PROPOSAL_GENERATOR_PREFIXES
        ), f"receipt_kernel.py não pode importar módulo do gerador de propostas: {mod}"

    assert_receipt_kernel_tcb_isolated()

    leaked_modules: dict[str, Any] = {
        "agi_core": ModuleType("agi_core"),
        "agi_core.receipt_kernel": ModuleType("agi_core.receipt_kernel"),
        "agi_core.copilot.propose": ModuleType("agi_core.copilot.propose"),
    }
    assert find_forbidden_proposal_generator_modules(leaked_modules) == (
        "agi_core.copilot.propose",
    )
    with pytest.raises(TcbIsolationError, match=ERR_TCB_ISOLATION_VIOLATION):
        assert_receipt_kernel_tcb_isolated(loaded_modules=leaked_modules)
    with pytest.raises(TcbIsolationError, match=ERR_TCB_ISOLATION_VIOLATION):
        verify_workload_receipt(valid_receipt, loaded_modules=leaked_modules)


def test_workload_id_pin_and_cryptographic_edge_cases() -> None:
    """Valida pin de `workload_id`, normalização, rejeição de high-s e signatário incorreto."""
    wid = keccak256_hex(b"tee-workload:pinned:v1")
    other_wid = keccak256_hex(b"tee-workload:other:v1")
    assert normalize_workload_id(wid.upper()) == wid

    valid_receipt = _build_base_receipt_mapping(workload_id=wid)
    attested = WorkloadAttestedReceipt.from_mapping(valid_receipt)
    assert attested.workload_id == wid

    # Pin divergente deve falhar fechado mesmo com assinatura válida para `wid`.
    with pytest.raises(ReceiptWorkloadError, match="workload_id"):
        verify_workload_receipt(attested, expected_workload_id=other_wid)

    # Assinatura de outro signatário deve falhar fechado.
    wrong_signer_receipt = dict(valid_receipt)
    wrong_signer_receipt["signature"] = sign_workload_receipt(_TEST_OTHER_PK, valid_receipt, wid)
    with pytest.raises(ReceiptWorkloadError):
        verify_workload_receipt(wrong_signer_receipt)

    # Maleabilidade ECDSA (high-s) deve falhar fechado.
    sig_bytes = bytearray.fromhex(valid_receipt["signature"][2:])
    s_val = int.from_bytes(sig_bytes[32:64], "big")
    high_s = _SECP256K1_N - s_val
    malleable_sig = (
        "0x"
        + (
            bytes(sig_bytes[0:32])
            + high_s.to_bytes(32, "big")
            + bytes([28 if sig_bytes[64] == 27 else 27])
        ).hex()
    )
    malleable_receipt = dict(valid_receipt)
    malleable_receipt["signature"] = malleable_sig
    with pytest.raises(ReceiptWorkloadError):
        verify_workload_receipt(malleable_receipt)


def test_clean_subprocess_import_of_receipt_kernel_keeps_tcb_isolated() -> None:
    """Importação limpa de `agi_core.receipt_kernel` não carrega gerador de propostas."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(AGI_CORE_SRC)
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, agi_core.receipt_kernel as rk; "
                "rk.assert_receipt_kernel_tcb_isolated(); "
                "assert rk.find_forbidden_proposal_generator_modules(sys.modules) == ()"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_receipt_kernel_rejects_whitespace_and_non_ascii_hex_fail_closed() -> None:
    """Rejeita fail-closed espaços/quebras de linha em todas as fronteiras hex de `receipt_kernel`."""
    from agi_core.receipt_kernel import (
        AGI_N1_RECEIPT_SEALED_TOPIC0,
        _normalize_decision_code_bytes32,
        decode_agi_n1_receipt_sealed_log,
        ecrecover_secp256k1,
        encode_address,
        encode_bytes32,
        normalize_address,
        normalize_bytes32,
    )

    spaced_bytes32 = "0x" + ("ab" * 31) + "  "
    newline_bytes32 = "0x" + ("ab" * 31) + "\n\t"
    spaced_address = "0x" + ("cd" * 19) + "  "

    for bad_b32 in (spaced_bytes32, newline_bytes32, " " + ("ab" * 31) + " "):
        with pytest.raises(ValueError):
            normalize_bytes32(bad_b32, "proposal_hash")
        with pytest.raises(ValueError):
            encode_bytes32(bad_b32)

    for bad_addr in (spaced_address, "0x" + ("cd" * 19) + "\t\n"):
        with pytest.raises(ValueError):
            normalize_address(bad_addr, "gate_address")
        with pytest.raises(ValueError):
            encode_address(bad_addr)

    # `_normalize_decision_code_bytes32` não deve tratar hex com espaços como bytes32 literal.
    assert _normalize_decision_code_bytes32(spaced_bytes32) == keccak256_hex(
        spaced_bytes32.encode("utf-8")
    )

    # `decode_agi_n1_receipt_sealed_log` rejeita `data` com espaços internos.
    with pytest.raises(ValueError, match="hexadecimal inválido"):
        decode_agi_n1_receipt_sealed_log(
            {
                "topics": [
                    AGI_N1_RECEIPT_SEALED_TOPIC0,
                    ZERO_BYTES32,
                    ZERO_BYTES32,
                    APPROVED_CODE,
                ],
                "data": "0x00 00",
            }
        )

    # `ecrecover_secp256k1` e `WorkloadAttestedReceipt` rejeitam assinatura com espaços internos.
    expected_wid = keccak256_hex(b"tee-workload:strict-hex-test:v1")
    valid_receipt = _build_base_receipt_mapping(workload_id=expected_wid)
    valid_sig_body = valid_receipt["signature"][2:]
    spaced_sig_same_bytes = "0x" + valid_sig_body[:64] + "  " + valid_sig_body[64:]
    spaced_sig_130_chars = "0x" + valid_sig_body[:128] + "  "

    assert ecrecover_secp256k1(valid_receipt["receipt_hash"], spaced_sig_same_bytes) is None
    assert ecrecover_secp256k1(valid_receipt["receipt_hash"], spaced_sig_130_chars) is None

    bad_sig_receipt = dict(valid_receipt)
    bad_sig_receipt["signature"] = spaced_sig_130_chars
    with pytest.raises(ReceiptWorkloadError, match="FAIL_CLOSED"):
        WorkloadAttestedReceipt.from_mapping(bad_sig_receipt)


@pytest.mark.parametrize("ws", [" ", "\t", "\n"])
def test_receipt_kernel_rejects_ascii_whitespace_in_strict_hex_boundaries(ws: str) -> None:
    """F0.1: rejeita whitespace ASCII em hex antes de `bytes.fromhex()` no `receipt_kernel`."""
    from agi_core.receipt_kernel import (
        _normalize_decision_code_bytes32,
        ecrecover_secp256k1,
        encode_address,
        encode_bytes32,
        normalize_address,
        normalize_bytes32,
    )

    # 1. `normalize_bytes32` e `encode_bytes32`: 64 chars contendo whitespace devem falhar fechado.
    bad_b32 = "0x" + ("aa" * 31) + (ws * 2)
    with pytest.raises(ValueError):
        normalize_bytes32(bad_b32, "bytes32")
    with pytest.raises(ValueError):
        encode_bytes32(bad_b32)
    assert len(encode_bytes32("0x" + ("ab" * 32))) == 32

    # 2. `normalize_address` e `encode_address`: 40 chars contendo whitespace devem falhar fechado.
    bad_addr = "0x" + ("bb" * 19) + (ws * 2)
    with pytest.raises(ValueError):
        normalize_address(bad_addr, "address")
    with pytest.raises(ValueError):
        encode_address(bad_addr)
    assert len(encode_address("0x" + ("cd" * 20))) == 32

    # 3. `_normalize_decision_code_bytes32`: nunca retorna hex malformado com whitespace.
    decision_norm = _normalize_decision_code_bytes32(bad_b32)
    assert decision_norm != bad_b32
    assert len(encode_bytes32(decision_norm)) == 32

    # 4. `ecrecover_secp256k1`: assinatura válida com whitespace injetado deve retornar None.
    digest = keccak256_hex(b"f01-strict-hex-ecrecover")
    valid_sig = sign_digest_secp256k1(_TEST_SIGNER_PK, digest)
    assert ecrecover_secp256k1(digest, valid_sig) == private_key_to_address(_TEST_SIGNER_PK)
    ws_sig_internal = valid_sig[:10] + ws + valid_sig[10:]
    ws_sig_wrapped = ws + valid_sig + ws
    assert ecrecover_secp256k1(digest, ws_sig_internal) is None
    assert ecrecover_secp256k1(digest, ws_sig_wrapped) is None

    # 5. `WorkloadAttestedReceipt.__post_init__`: rejeita assinatura com whitespace interno/extremo.
    wid = keccak256_hex(b"tee-workload:f01-strict-hex:v1")
    valid_receipt = _build_base_receipt_mapping(workload_id=wid)
    sig_with_ws_padding = "0x" + (valid_receipt["signature"][2:130]) + (ws * 2)
    sig_with_ws_replaced = "0x" + valid_receipt["signature"][2:130]
    sig_with_ws_len130 = "0x" + sig_with_ws_replaced[2:128] + (ws * 2)
    for bad_sig in (
        ws + valid_receipt["signature"],
        valid_receipt["signature"] + ws,
        sig_with_ws_padding,
        sig_with_ws_len130,
    ):
        tampered = dict(valid_receipt)
        tampered["signature"] = bad_sig
        with pytest.raises(ReceiptWorkloadError, match="FAIL_CLOSED"):
            WorkloadAttestedReceipt.from_mapping(tampered)
