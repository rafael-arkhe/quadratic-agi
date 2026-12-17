"""Núcleo canônico stdlib puro para recibos AGI-N1 de 19 campos (`AgiN1GateFacade`).

Define a interface, constantes e regras fail-closed compartilhadas entre
`agi_core.verifier` e `scripts/verify_proposal_receipt.py`, sem dependências
de terceiros e sem importar `agi_core`, `arkhe_runtime` ou `agi_n1_copilot`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

AGI_N1_RECEIPT_SEALED_EVENT_SIGNATURE: str = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    "uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
AGI_N1_RECEIPT_SEALED_TOPIC0: str = (
    "0x214404b533b3f99d26f68b9be33bdbffcd7972f041e24c54b878f4cdad71a31d"
)

FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(
    {
        "",
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)


@dataclass(frozen=True)
class ReceiptV19Fields:
    """Os 19 campos canônicos codificados em `AgiN1GateFacade._finalize`."""

    chain_id: int
    gate_address: str
    proposal_hash: str
    model_id: str
    model_name: str
    model_version: str
    policy_id: str
    policy_version: str
    context_hash: str
    evidence_coverage: int
    risk_score: int
    safety_approved: bool
    safety_reason_code: str
    safety_veto_hash: str
    decision_code: str
    consent_scope: str
    pii_commitment: str
    regulatory_trail_hash: str
    pinned_model_id: str


def rederive_agi_n1_receipt_hash(fields: ReceiptV19Fields) -> str:
    """Re-deriva o `receiptHash` de 19 campos idêntico a `AgiN1GateFacade._finalize`."""
    raise NotImplementedError("implementação pendente (Commit 2)")


def decode_agi_n1_receipt_sealed_log(log: dict[str, Any]) -> dict[str, Any]:
    """Decodifica um log JSON-RPC do evento `AgiN1ReceiptSealed`."""
    raise NotImplementedError("implementação pendente (Commit 2)")


def derive_stage0_decision_fail_closed(receipt: dict[str, Any]) -> str:
    """Re-deriva a decisão G1 -> G2 -> G3 -> G4 do Estágio 0 em modo estritamente fail-closed."""
    raise NotImplementedError("implementação pendente (Commit 2)")
