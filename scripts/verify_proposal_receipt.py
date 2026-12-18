#!/usr/bin/env python3
"""Verificador externo independente de recibos selados AGI-N1 (Estágio 0 — M3).

Audita recibos JSON de 19 campos emitidos por `AgiN1GateFacade.sol` consultando diretamente
o nó Anvil/EVM via JSON-RPC, delegando a derivação canônica e a decodificação do evento
`AgiN1ReceiptSealed` ao núcleo stdlib puro `agievm_verifier.agi_n1_receipt_canon` e falhando
fechado caso qualquer módulo do copiloto (`arkhe_runtime`, `agi_core` ou `agi_n1_copilot`)
esteja presente em `sys.modules`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

FORBIDDEN_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "agi_core",
    "agi_n1_copilot",
)

# Garante resolução standalone do núcleo canônico `agievm_verifier` sem importar `agi_core`.
_AGIEVM_VERIFIER_SRC = Path(__file__).resolve().parents[1] / "tools" / "agievm_verifier" / "src"
if _AGIEVM_VERIFIER_SRC.is_dir() and str(_AGIEVM_VERIFIER_SRC) not in sys.path:
    sys.path.insert(0, str(_AGIEVM_VERIFIER_SRC))

from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    AGI_N1_RECEIPT_SEALED_TOPIC0,
    FORBIDDEN_MODEL_ALIASES,
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INVALID_SIGNATURE,
    ReceiptV19Fields,
    decode_agi_n1_receipt_sealed_log,
    derive_stage0_decision_fail_closed,
    normalize_address,
    normalize_bytes32,
    normalize_stage0_decision_label,
    rederive_agi_n1_receipt_hash,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    keccak256_hex as keccak256_hex,
)

MUTABLE_MODEL_ALIASES: frozenset[str] = FORBIDDEN_MODEL_ALIASES

# Padrões de detecção de dados pessoais em texto claro (LGPD / Decreto 13.135/2026).
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cpf_formatado", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("cpf_rotulado", re.compile(r"(?i)\bcpf\s*[:=#]?\s*\d{11}\b")),
    ("cnpj_formatado", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("telefone_br", re.compile(r"(?:\+55\s*)?\(\d{2}\)\s*9?\d{4}-\d{4}\b")),
)


class VerifierIsolationError(RuntimeError):
    """Erro disparado quando módulos do copiloto estão carregados em `sys.modules`."""


def assert_no_copilot_modules_loaded() -> None:
    """Garante isolamento estrito entre produtor (copiloto) e auditor (verificador)."""
    loaded = sorted(
        name
        for name in sys.modules
        if any(
            name == prefix or name.startswith(prefix + ".") for prefix in FORBIDDEN_MODULE_PREFIXES
        )
    )
    if loaded:
        raise VerifierIsolationError(
            "isolamento violado: módulos proibidos do copiloto presentes em sys.modules: "
            + ", ".join(loaded)
        )


def _json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def rederive_receipt_hash(
    *,
    chain_id: int,
    gate_address: str,
    proposal_hash: str,
    model_id: str,
    model_name: str,
    model_version: str,
    policy_id: str,
    policy_version: str,
    context_hash: str,
    evidence_coverage: int,
    risk_score: int,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    decision_code: str,
    consent_scope: str,
    pii_commitment: str,
    regulatory_trail_hash: str,
    pinned_model_id: str,
) -> str:
    """Re-deriva de forma autônoma o `receiptHash` de 19 campos definido em `AgiN1GateFacade._finalize`."""
    return rederive_agi_n1_receipt_hash(
        ReceiptV19Fields(
            chain_id=chain_id,
            gate_address=gate_address,
            proposal_hash=proposal_hash,
            model_id=model_id,
            model_name=model_name,
            model_version=model_version,
            policy_id=policy_id,
            policy_version=policy_version,
            context_hash=context_hash,
            evidence_coverage=evidence_coverage,
            risk_score=risk_score,
            safety_approved=safety_approved,
            safety_reason_code=safety_reason_code,
            safety_veto_hash=safety_veto_hash,
            decision_code=decision_code,
            consent_scope=consent_scope,
            pii_commitment=pii_commitment,
            regulatory_trail_hash=regulatory_trail_hash,
            pinned_model_id=pinned_model_id,
        )
    )


def _check_cleartext_pii(raw_text: str) -> str | None:
    for label, pattern in _PII_PATTERNS:
        if pattern.search(raw_text):
            return label
    return None


def _compare_sealed_log_fields(
    *,
    fields: ReceiptV19Fields,
    expected_receipt_hash: str,
    sealed_log_decoded: dict[str, Any],
    errors: list[str],
) -> None:
    checks = (
        ("receipt_hash", expected_receipt_hash, sealed_log_decoded["receipt_hash"]),
        ("proposal_hash", fields.proposal_hash, sealed_log_decoded["proposal_hash"]),
        ("decision_code", fields.decision_code, sealed_log_decoded["decision_code"]),
        ("model_id", fields.model_id, sealed_log_decoded["model_id"]),
        ("model_name", fields.model_name, sealed_log_decoded["model_name"]),
        ("model_version", fields.model_version, sealed_log_decoded["model_version"]),
        ("policy_id", fields.policy_id, sealed_log_decoded["policy_id"]),
        ("policy_version", fields.policy_version, sealed_log_decoded["policy_version"]),
        ("evidence_coverage", fields.evidence_coverage, sealed_log_decoded["evidence_coverage"]),
        ("risk_score", fields.risk_score, sealed_log_decoded["risk_score"]),
        ("safety_reason_code", fields.safety_reason_code, sealed_log_decoded["safety_reason_code"]),
        ("safety_veto_hash", fields.safety_veto_hash, sealed_log_decoded["safety_veto_hash"]),
        ("consent_scope", fields.consent_scope, sealed_log_decoded["consent_scope"]),
        ("pii_commitment", fields.pii_commitment, sealed_log_decoded["pii_commitment"]),
        (
            "regulatory_trail_hash",
            fields.regulatory_trail_hash,
            sealed_log_decoded["regulatory_trail_hash"],
        ),
        ("pinned_model_id", fields.pinned_model_id, sealed_log_decoded["pinned_model_id"]),
    )
    for field_name, local_val, onchain_val in checks:
        if local_val != onchain_val:
            errors.append(
                f"divergência no evento AgiN1ReceiptSealed em {field_name}: "
                f"recibo={local_val!r}, evento={onchain_val!r}"
            )


def verify_receipt(
    receipt_data: dict[str, Any],
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> dict[str, Any]:
    """Verifica um recibo JSON canônico de 19 campos de forma independente (offline ou via RPC)."""
    assert_no_copilot_modules_loaded()
    errors: list[str] = []

    raw_serialized = json.dumps(receipt_data, ensure_ascii=False, sort_keys=True)
    pii_hit = _check_cleartext_pii(raw_serialized)
    if pii_hit is not None:
        errors.append(f"violação LGPD / Decreto 13.135/2026: PII em texto claro ({pii_hit})")

    if receipt_data.get("receipt_hash") is None:
        errors.append("campo obrigatório ausente no recibo: receipt_hash")
        return {
            "ok": False,
            "errors": errors,
            "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
        }

    if rpc_url is not None and receipt_data.get("tx_hash") is None:
        errors.append("campo obrigatório ausente no recibo para verificação on-chain: tx_hash")
        return {
            "ok": False,
            "errors": errors,
            "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
        }

    try:
        fields = ReceiptV19Fields.from_receipt_dict(receipt_data)
        expected_receipt_hash = normalize_bytes32(str(receipt_data["receipt_hash"]), "receipt_hash")
    except ValueError as exc:
        errors.append(str(exc))
        return {
            "ok": False,
            "errors": errors,
            "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
        }

    tx_hash: str | None = None
    if receipt_data.get("tx_hash") is not None:
        tx_hash = normalize_bytes32(str(receipt_data["tx_hash"]), "tx_hash")

    is_approved = fields.decision_code == REASON_APPROVED
    if "approved" in receipt_data and bool(receipt_data["approved"]) != is_approved:
        errors.append(
            f"inconsistência entre approved={bool(receipt_data['approved'])} "
            f"e decision_code={fields.decision_code}"
        )
    if is_approved and not fields.safety_approved:
        errors.append("recibo marcado como aprovado apesar de veto no SafetyPlane")

    # Regra fail-closed: recibo aprovado exige signature_valid=True explícito.
    if is_approved and receipt_data.get("signature_valid") is not True:
        errors.append("violação fail-closed: recibo aprovado sem signature_valid=True explícito")
    elif (
        not is_approved
        and fields.decision_code
        not in {REASON_REJECTED_INVALID_SIGNATURE, REASON_REJECTED_INDETERMINATE}
        and "signature_valid" in receipt_data
        and not isinstance(receipt_data.get("signature_valid"), bool)
    ):
        errors.append("signature_valid deve ser booleano explícito")

    # Se metadados de política/estágio 0 estiverem presentes, re-deriva decisão fail-closed.
    if "signature_valid" in receipt_data or "dependency_unavailable" in receipt_data:
        declared_label = normalize_stage0_decision_label(fields.decision_code)
        derived_label = derive_stage0_decision_fail_closed(
            {
                **receipt_data,
                "model_version": fields.model_version,
                "risk_score": fields.risk_score,
                "evidence_coverage": fields.evidence_coverage,
                "safety_plane_decision": {
                    "approved": fields.safety_approved,
                    "reason_code": fields.safety_reason_code,
                    "veto_hash": fields.safety_veto_hash,
                },
            }
        )
        if declared_label and declared_label != derived_label:
            errors.append(
                f"divergência na re-derivação fail-closed de Estágio 0: "
                f"declarado={declared_label}, re-derivado={derived_label}"
            )

    normalized_model_version = fields.model_version.strip().lower()
    if is_approved and normalized_model_version in MUTABLE_MODEL_ALIASES:
        errors.append(f"model_version inválido ou alias mutável proibido: {fields.model_version!r}")
    elif fields.model_version and normalized_model_version in MUTABLE_MODEL_ALIASES:
        errors.append(f"model_version usa alias mutável proibido: {fields.model_version!r}")

    # 1. Re-derivação autônoma do receipt_hash de 19 campos via núcleo canônico
    rederived_hash = rederive_agi_n1_receipt_hash(fields)
    if rederived_hash != expected_receipt_hash:
        errors.append(
            f"receipt_hash não confere na re-derivação canônica de 19 campos: "
            f"esperado={expected_receipt_hash}, calculado={rederived_hash}"
        )

    # 2. Se um log `event` embutido (ex.: golden vector offline) estiver presente, valida-o
    if rpc_url is None and isinstance(receipt_data.get("event"), dict):
        try:
            decoded_offline = decode_agi_n1_receipt_sealed_log(receipt_data["event"])
        except ValueError as exc:
            errors.append(f"log AgiN1ReceiptSealed offline inválido: {exc}")
        else:
            _compare_sealed_log_fields(
                fields=fields,
                expected_receipt_hash=expected_receipt_hash,
                sealed_log_decoded=decoded_offline,
                errors=errors,
            )

    rpc_chain_id = fields.chain_id
    if rpc_url is not None:
        assert tx_hash is not None
        # 3. Consulta chainId no nó Anvil/EVM
        rpc_chain_id_raw = _json_rpc(rpc_url, "eth_chainId", [], timeout_secs=timeout_secs)
        rpc_chain_id = (
            int(rpc_chain_id_raw, 16)
            if isinstance(rpc_chain_id_raw, str)
            else int(rpc_chain_id_raw)
        )
        if rpc_chain_id != fields.chain_id:
            errors.append(f"chain_id divergente: recibo={fields.chain_id}, nó={rpc_chain_id}")

        # 4. Consulta o recibo da transação on-chain e decodifica o evento AgiN1ReceiptSealed
        tx_receipt = _json_rpc(
            rpc_url, "eth_getTransactionReceipt", [tx_hash], timeout_secs=timeout_secs
        )
        if not tx_receipt:
            errors.append(f"transação não encontrada no nó RPC: {tx_hash}")
            return {
                "ok": False,
                "errors": errors,
                "rederived_receipt_hash": rederived_hash,
                "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
            }

        tx_status = str(tx_receipt.get("status", "0x0")).lower()
        if tx_status != "0x1":
            errors.append(f"transação revertida ou sem sucesso on-chain (status={tx_status})")

        sealed_log_decoded: dict[str, Any] | None = None
        for log in tx_receipt.get("logs") or []:
            topics = log.get("topics") or []
            if not topics:
                continue
            if normalize_address(str(log.get("address", "0x" + "00" * 20))) != fields.gate_address:
                continue
            topic0 = str(topics[0]).lower()
            if topic0 == AGI_N1_RECEIPT_SEALED_TOPIC0 and sealed_log_decoded is None:
                sealed_log_decoded = decode_agi_n1_receipt_sealed_log(log)
                break

        if sealed_log_decoded is None:
            errors.append(
                f"evento AgiN1ReceiptSealed não encontrado nos logs da transação {tx_hash} "
                f"para {fields.gate_address}"
            )
        else:
            _compare_sealed_log_fields(
                fields=fields,
                expected_receipt_hash=expected_receipt_hash,
                sealed_log_decoded=sealed_log_decoded,
                errors=errors,
            )
    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "chain_id": rpc_chain_id,
        "gate_address": fields.gate_address,
        "tx_hash": tx_hash,
        "receipt_hash": expected_receipt_hash,
        "rederived_receipt_hash": rederived_hash,
        "proposal_hash": fields.proposal_hash,
        "model_id": fields.model_id,
        "decision_code": fields.decision_code,
        "approved": is_approved,
        "model_name": fields.model_name,
        "model_version": fields.model_version,
        "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
    }


def verify_receipt_file(
    receipt_path: str | Path,
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> dict[str, Any]:
    """Lê um arquivo de recibo JSON e executa a verificação independente contra o nó RPC."""
    assert_no_copilot_modules_loaded()
    data = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    return verify_receipt(data, rpc_url=rpc_url, timeout_secs=timeout_secs)


def main(argv: list[str] | None = None) -> int:
    try:
        assert_no_copilot_modules_loaded()
    except VerifierIsolationError as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description=(
            "Verifica de forma independente um recibo JSON de 19 campos do "
            "AGI-N1 AgiN1GateFacade (offline ou contra um nó Anvil/EVM)."
        )
    )
    parser.add_argument("--receipt", required=True, help="Caminho para o arquivo JSON do recibo.")
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="URL JSON-RPC do nó Anvil/EVM (opcional para verificação somente offline).",
    )
    parser.add_argument(
        "--timeout-secs",
        type=float,
        default=10.0,
        help="Tempo limite de chamada JSON-RPC em segundos.",
    )
    args = parser.parse_args(argv)

    try:
        verdict = verify_receipt_file(
            args.receipt, rpc_url=args.rpc_url, timeout_secs=args.timeout_secs
        )
    except VerifierIsolationError as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2), file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
        return 1

    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if verdict.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
