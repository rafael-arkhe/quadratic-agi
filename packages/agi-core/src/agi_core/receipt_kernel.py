"""Núcleo criptográfico puro de verificação de recibos AGI-N1 (biblioteca padrão Python).

Fonte única de verdade off-chain alinhada aos contratos canônicos de `rafael-arkhe/arkhe-chain`:
- `contracts/agievm/src/AgiN1GateFacade.sol` (hash de recibo de 19 campos e evento `AgiN1ReceiptSealed`)
- `contracts/agievm/src/WormGraphReceiptAnchor.sol` (recomputação da raiz MMR em `_appendMmrLeaf`)
- `contracts/agi-n1/N1EpisodeAnchor.sol` (`computeHumanDecisionDigest`)
- `contracts/agievm/src/ECDSAVerifier.sol` (verificação ECDSA secp256k1 low-s)

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente biblioteca padrão Python e NUNCA importa `agi_core.copilot`
nem módulos de rede.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

ZERO_BYTES32: str = "0x" + ("00" * 32)
ZERO_ADDRESS: str = "0x" + ("00" * 20)

AGI_N1_RECEIPT_SEALED_SIGNATURE: str = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    "uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
AGI_N1_RECEIPT_SEALED_TOPIC0: str = (
    "0x214404b533b3f99d26f68b9be33bdbffcd7972f041e24c54b878f4cdad71a31d"
)
APPROVED_CODE: str = "0xe321069d1ac41cdfb1421ffa231cd2dc5e3a334703a998a5f84566b6fbf3f7bd"
SCHEME_ECDSA_SECP256K1: str = "0x96eac0935664d19b611cbe212cd7f5eddedcaa2eba334832172d3b2e06dcf8c5"

HUMAN_DECISION_TYPE_TO_UINT8: dict[str, int] = {
    "APPROVE": 0,
    "EDIT_AND_APPROVE": 1,
    "ESCALATE": 2,
    "REJECT": 3,
}

FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(
    {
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
class AgiN1ReceiptSealed:
    """Representação tipada dos 19 campos canônicos selados por `AgiN1GateFacade._finalize`."""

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

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> AgiN1ReceiptSealed:
        """Constrói `AgiN1ReceiptSealed` a partir de um dicionário de recibo."""
        raise NotImplementedError("Implementado no Commit 3")


def keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) em biblioteca padrão Python."""
    raise NotImplementedError("Implementado no Commit 3")


def keccak256_hex(data: bytes) -> str:
    """Retorna o resumo Ethereum Keccak-256 em hexadecimal com prefixo `0x`."""
    raise NotImplementedError("Implementado no Commit 3")


def normalize_bytes32(value: str, name: str = "bytes32") -> str:
    """Normaliza e valida um valor hexadecimal `bytes32` (64 caracteres hex com prefixo `0x`)."""
    raise NotImplementedError("Implementado no Commit 3")


def normalize_address(value: str, name: str = "address") -> str:
    """Normaliza e valida um endereço EVM de 20 bytes (40 caracteres hex com prefixo `0x`)."""
    raise NotImplementedError("Implementado no Commit 3")


def rederive_receipt_hash(receipt: AgiN1ReceiptSealed | Mapping[str, Any]) -> str:
    """Re-deriva `receiptHash` sobre os 19 campos canônicos de `AgiN1GateFacade._finalize`."""
    raise NotImplementedError("Implementado no Commit 3")


def decode_agi_n1_receipt_sealed_log(log: Mapping[str, Any]) -> dict[str, Any]:
    """Decodifica um log EVM `AgiN1ReceiptSealed` retornado por `eth_getLogs`."""
    raise NotImplementedError("Implementado no Commit 3")


def compute_mmr_root(leaves: Sequence[str]) -> str:
    """Recomputa a raiz MMR conforme `WormGraphReceiptAnchor._appendMmrLeaf`."""
    raise NotImplementedError("Implementado no Commit 3")


def compute_human_decision_digest(
    *,
    chain_id: int,
    anchor_address: str,
    receipt_hash: str,
    proposal_hash: str,
    decision_type: str | int,
    operator_id_hash: str,
    rationale_hash: str,
    consent_scope: str,
    decided_at: int,
) -> str:
    """Calcula o digest canônico de `N1EpisodeAnchor.computeHumanDecisionDigest`."""
    raise NotImplementedError("Implementado no Commit 3")


def verify_human_decision_signature(
    *,
    chain_id: int,
    anchor_address: str,
    receipt_hash: str,
    proposal_hash: str,
    decision_type: str | int,
    operator_id_hash: str,
    rationale_hash: str,
    consent_scope: str,
    decided_at: int,
    operator_pubkey: str,
    signature: str | bytes,
    signature_scheme: str = SCHEME_ECDSA_SECP256K1,
) -> bool:
    """Verifica criptograficamente assinatura ECDSA secp256k1 low-s de `HumanDecision`."""
    raise NotImplementedError("Implementado no Commit 3")
