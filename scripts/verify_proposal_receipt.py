#!/usr/bin/env python3
"""Verificador externo autônomo de recibos AGI-N1 (`AgiN1GateFacade`).

Ferramenta independente que delega Keccak-256, re-derivação dos 19 campos de
`receiptHash`, decodificação do evento `AgiN1ReceiptSealed`, recomputação MMR
e verificação criptográfica de `HumanDecision` ao núcleo puro
`agi_core.receipt_kernel`, garantindo isolamento estrito contra
`agi_core.copilot`.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any

# Salvaguarda obrigatória de isolamento: este verificador nunca pode importar `agi_core.copilot`.
assert "agi_core.copilot" not in sys.modules

_ALLOWED_AGI_CORE_MODULES: frozenset[str] = frozenset({"agi_core", "agi_core.receipt_kernel"})
_FORBIDDEN_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "agi_n1_copilot",
    "agi_core.copilot",
)

_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
    re.compile(r"(?i)\bcpf\s*[:=#]?\s*\d{11}\b"),
    re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"(?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-\d{4}\b"),
)


def _assert_isolation() -> None:
    """Garante em tempo de execução que módulos do copiloto não foram importados."""
    assert "agi_core.copilot" not in sys.modules
    leaked = [
        mod
        for mod in sys.modules
        if any(
            mod == prefix or mod.startswith(f"{prefix}.") for prefix in _FORBIDDEN_MODULE_PREFIXES
        )
        or (mod.startswith("agi_core.") and mod not in _ALLOWED_AGI_CORE_MODULES)
    ]
    if leaked:
        raise AssertionError(f"Violação de isolamento: módulos proibidos carregados: {leaked}")


def _load_receipt_kernel() -> ModuleType:
    """Carrega explicitamente apenas o núcleo puro `agi_core.receipt_kernel` sem o copiloto."""
    _assert_isolation()
    existing = sys.modules.get("agi_core.receipt_kernel")
    if existing is not None:
        return existing

    kernel_path = (
        Path(__file__).resolve().parents[1]
        / "packages"
        / "agi-core"
        / "src"
        / "agi_core"
        / "receipt_kernel.py"
    )
    if kernel_path.is_file():
        spec = importlib.util.spec_from_file_location("agi_core.receipt_kernel", kernel_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Não foi possível carregar especificação de {kernel_path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules["agi_core.receipt_kernel"] = module
        spec.loader.exec_module(module)
        _assert_isolation()
        return module

    import agi_core.receipt_kernel as kernel_mod

    _assert_isolation()
    return kernel_mod


_kernel = _load_receipt_kernel()
AGI_N1_RECEIPT_SEALED_TOPIC0: str = _kernel.AGI_N1_RECEIPT_SEALED_TOPIC0
APPROVED_CODE: str = _kernel.APPROVED_CODE
FORBIDDEN_MODEL_ALIASES: frozenset[str] = _kernel.FORBIDDEN_MODEL_ALIASES
SCHEME_ECDSA_SECP256K1: str = _kernel.SCHEME_ECDSA_SECP256K1
AgiN1ReceiptSealed = _kernel.AgiN1ReceiptSealed
compute_mmr_root = _kernel.compute_mmr_root
decode_agi_n1_receipt_sealed_log = _kernel.decode_agi_n1_receipt_sealed_log
normalize_bytes32 = _kernel.normalize_bytes32
rederive_receipt_hash = _kernel.rederive_receipt_hash
verify_human_decision_signature = _kernel.verify_human_decision_signature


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
        raise RuntimeError(f"Erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def verify_receipt(
    receipt: dict[str, Any],
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> tuple[bool, list[str]]:
    """Valida integridade criptográfica (19 campos), LGPD e ancoragem `AgiN1ReceiptSealed` on-chain."""
    _assert_isolation()
    errors: list[str] = []

    serialized = json.dumps(receipt, sort_keys=True, ensure_ascii=False)
    for pattern in _PII_PATTERNS:
        if pattern.search(serialized):
            errors.append("Dados pessoais em texto claro detectados no recibo (violação LGPD)")
            break

    try:
        declared_hash = normalize_bytes32(str(receipt["receipt_hash"]), "receipt_hash")
        sealed = AgiN1ReceiptSealed.from_mapping(receipt)
        tx_hash = (
            normalize_bytes32(str(receipt["tx_hash"]), "tx_hash")
            if "tx_hash" in receipt or rpc_url
            else None
        )
    except Exception as exc:
        _assert_isolation()
        return False, [f"Campos obrigatórios ou hexadecimais inválidos no recibo: {exc}"]

    expected_hash = rederive_receipt_hash(sealed)
    if declared_hash != expected_hash:
        errors.append(
            f"Divergência de receipt_hash: declarado={declared_hash}, rederivado={expected_hash}"
        )

    approved = bool(receipt.get("approved"))
    if approved != (sealed.decision_code == APPROVED_CODE):
        errors.append(
            f"Inconsistência entre approved={approved} e decision_code={sealed.decision_code}"
        )
    if approved and not sealed.safety_approved:
        errors.append("Recibo marcado como aprovado apesar de veto no SafetyPlane")

    if sealed.model_version.lower() in FORBIDDEN_MODEL_ALIASES:
        errors.append(f"Alias mutável proibido em model_version: {sealed.model_version!r}")
    if approved and not sealed.model_version.strip():
        errors.append("Recibo aprovado exige model_version exata não vazia")

    if "signature_valid" in receipt and receipt.get("signature_valid") is not True and approved:
        errors.append("Recibo aprovado exige signature_valid=True")

    # Validação opcional de MMR quando `mmr_root` ou `mmr_leaves` estiverem presentes no recibo.
    if "mmr_root" in receipt or "mmr_leaves" in receipt:
        leaves = receipt.get("mmr_leaves")
        if not isinstance(leaves, list) or not leaves:
            errors.append("mmr_root declarado sem lista mmr_leaves para recomputação")
        else:
            try:
                declared_mmr = normalize_bytes32(str(receipt["mmr_root"]), "mmr_root")
                expected_mmr = compute_mmr_root([str(leaf) for leaf in leaves])
            except Exception as exc:
                errors.append(f"Falha ao recomputar mmr_root: {exc}")
            else:
                if declared_mmr != expected_mmr:
                    errors.append(
                        f"Divergência de mmr_root: declarado={declared_mmr}, esperado={expected_mmr}"
                    )

    # Validação criptográfica obrigatória de `human_decision` quando presente no recibo.
    if "human_decision" in receipt and receipt["human_decision"] is not None:
        hd = receipt["human_decision"]
        if not isinstance(hd, dict):
            errors.append("Campo human_decision inválido")
        else:
            required_hd = (
                "anchor_address",
                "decision_type",
                "operator_id_hash",
                "rationale_hash",
                "decided_at",
                "operator_pubkey",
                "signature",
            )
            missing_hd = [field for field in required_hd if field not in hd]
            if missing_hd:
                errors.append(f"HumanDecision sem campos criptográficos obrigatórios: {missing_hd}")
            else:
                hd_ok = verify_human_decision_signature(
                    chain_id=int(hd.get("chain_id", sealed.chain_id)),
                    anchor_address=str(hd["anchor_address"]),
                    receipt_hash=declared_hash,
                    proposal_hash=str(hd.get("proposal_hash", sealed.proposal_hash)),
                    decision_type=hd["decision_type"],
                    operator_id_hash=str(hd["operator_id_hash"]),
                    rationale_hash=str(hd["rationale_hash"]),
                    consent_scope=str(hd.get("consent_scope", sealed.consent_scope)),
                    decided_at=int(hd["decided_at"]),
                    operator_pubkey=str(hd["operator_pubkey"]),
                    signature=str(hd["signature"]),
                    signature_scheme=str(hd.get("signature_scheme", SCHEME_ECDSA_SECP256K1)),
                )
                if not hd_ok:
                    errors.append("Assinatura criptográfica de HumanDecision inválida")

    if rpc_url:
        try:
            assert tx_hash is not None
            tx_receipt = _json_rpc(
                rpc_url, "eth_getTransactionReceipt", [tx_hash], timeout_secs=timeout_secs
            )
            if not isinstance(tx_receipt, dict):
                errors.append(f"Transação não encontrada no RPC Anvil: {tx_hash}")
            elif tx_receipt.get("status") != "0x1":
                errors.append(f"Transação falhou on-chain (status={tx_receipt.get('status')!r})")
            else:
                matched_log = None
                for entry in tx_receipt.get("logs") or []:
                    topics = entry.get("topics") or []
                    if (
                        topics
                        and str(entry.get("address", "")).lower() == sealed.gate_address
                        and str(topics[0]).lower() == AGI_N1_RECEIPT_SEALED_TOPIC0
                    ):
                        matched_log = entry
                        break

                if matched_log is None and "block_number" in receipt:
                    block_hex = hex(int(receipt["block_number"]))
                    logs = _json_rpc(
                        rpc_url,
                        "eth_getLogs",
                        [
                            {
                                "address": sealed.gate_address,
                                "fromBlock": block_hex,
                                "toBlock": block_hex,
                                "topics": [
                                    AGI_N1_RECEIPT_SEALED_TOPIC0,
                                    declared_hash,
                                    sealed.proposal_hash,
                                    sealed.decision_code,
                                ],
                            }
                        ],
                        timeout_secs=timeout_secs,
                    )
                    if isinstance(logs, list):
                        for entry in logs:
                            if str(entry.get("transactionHash", "")).lower() == tx_hash:
                                matched_log = entry
                                break

                if matched_log is None:
                    errors.append("Evento on-chain AgiN1ReceiptSealed não encontrado para o recibo")
                else:
                    decoded = decode_agi_n1_receipt_sealed_log(matched_log)
                    comparisons = (
                        ("receipt_hash", declared_hash, decoded["receipt_hash"]),
                        ("proposal_hash", sealed.proposal_hash, decoded["proposal_hash"]),
                        ("decision_code", sealed.decision_code, decoded["decision_code"]),
                        ("model_id", sealed.model_id, decoded["model_id"]),
                        ("model_name", sealed.model_name, decoded["model_name"]),
                        ("model_version", sealed.model_version, decoded["model_version"]),
                        ("policy_id", sealed.policy_id, decoded["policy_id"]),
                        ("policy_version", sealed.policy_version, decoded["policy_version"]),
                        (
                            "evidence_coverage",
                            sealed.evidence_coverage,
                            decoded["evidence_coverage"],
                        ),
                        ("risk_score", sealed.risk_score, decoded["risk_score"]),
                        (
                            "safety_reason_code",
                            sealed.safety_reason_code,
                            decoded["safety_reason_code"],
                        ),
                        (
                            "safety_veto_hash",
                            sealed.safety_veto_hash,
                            decoded["safety_veto_hash"],
                        ),
                        ("consent_scope", sealed.consent_scope, decoded["consent_scope"]),
                        ("pii_commitment", sealed.pii_commitment, decoded["pii_commitment"]),
                        (
                            "regulatory_trail_hash",
                            sealed.regulatory_trail_hash,
                            decoded["regulatory_trail_hash"],
                        ),
                        ("pinned_model_id", sealed.pinned_model_id, decoded["pinned_model_id"]),
                    )
                    for field_name, local_val, onchain_val in comparisons:
                        if local_val != onchain_val:
                            errors.append(
                                f"Divergência on-chain em {field_name}: "
                                f"recibo={local_val!r}, evento={onchain_val!r}"
                            )
        except Exception as exc:
            errors.append(f"Falha ao consultar RPC Anvil: {exc}")

    _assert_isolation()
    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    _assert_isolation()
    parser = argparse.ArgumentParser(
        description="Auditoria independente de recibos AGI-N1 sem importar agi_core.copilot."
    )
    parser.add_argument(
        "--receipt",
        required=True,
        help="Caminho para o arquivo JSON do recibo on-chain.",
    )
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="URL JSON-RPC do nó Anvil local para validar o evento AgiN1ReceiptSealed on-chain.",
    )
    parser.add_argument(
        "--timeout-secs",
        type=float,
        default=10.0,
        help="Tempo limite de chamada JSON-RPC em segundos.",
    )
    args = parser.parse_args(argv)

    receipt_path = Path(args.receipt)
    if not receipt_path.is_file():
        print(f"ERRO: arquivo de recibo não encontrado: {receipt_path}", file=sys.stderr)
        return 1

    try:
        receipt_data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"ERRO: JSON inválido em {receipt_path}: {exc}", file=sys.stderr)
        return 1

    ok, errors = verify_receipt(receipt_data, rpc_url=args.rpc_url, timeout_secs=args.timeout_secs)
    _assert_isolation()

    if not ok:
        print("FALHA na verificação independente do recibo:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: recibo verificado com isolamento estrito "
        f"(receipt_hash={receipt_data['receipt_hash']}, "
        f"decision={receipt_data.get('decision_label', receipt_data['decision_code'])}, "
        f"agi_core.copilot_loaded={('agi_core.copilot' in sys.modules)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
