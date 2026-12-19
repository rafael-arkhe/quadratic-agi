"""Adaptador temporário de compatibilidade entre interfaces legadas e `AgiN1GateFacade`.

Este módulo traduz chamadas legadas de `ActionGateCopilotClient` e `AgiN1ABIRegistry`
para os contratos canônicos de `rafael-arkhe/arkhe-chain` (`AgiN1GateFacade`,
`SafetyPlane` e `ModelRegistry`), emitindo `DeprecationWarning` explícito com prazo
de remoção programado e gate de encerramento em CI.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_REPLAY_NONCE,
    REASON_REJECTED_UNAUTHORIZED_SIGNER,
    REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME,
    ZERO_ADDRESS,
    N1Proposal,
    OnChainReceipt,
    SafetyDecision,
    decode_reason_label,
    keccak256_hex,
    normalize_bytes32,
)

ADAPTER_DEPRECATION_STAGE = "agi-n1-facade-compat-v1"
ADAPTER_SUNSET_RELEASE = "0.2.0"
ADAPTER_REMOVAL_DEADLINE = "2027-03-31"

DEFAULT_DECREE_13135_POLICY_DOMAIN = keccak256_hex(
    b"LGPD_13709_2018::DECRETO_13135_2026::HUMAN_OVERSIGHT_REQUIRED"
)

LEGACY_CONTRACT_MAP: dict[str, str] = {
    "AgiN1ActionGate": "AgiN1GateFacade",
    "AgiN1SafetyPlane": "SafetyPlane",
    "AgiN1Stage3SafetyPlane": "SafetyPlane",
    "ModelVersionRegistry": "ModelRegistry",
}

LEGACY_CONSUMERS: tuple[str, ...] = (
    "packages/agi-n1-stages/src/agi_n1_stages/orchestrator/core.py",
    "packages/agi-n1-stages/src/agi_n1_stages/verifier.py",
    "packages/agi-n1-stages/src/agi_n1_stages/orchestrator/simulation.py",
)

_LEGACY_CONSUMER_MARKERS: tuple[str, ...] = (
    "ModelVersionRegistryClient",
    "AgiN1ActionGate",
    "AgiN1SafetyPlane",
    "AgiN1Stage3SafetyPlane",
    "ModelVersionRegistry",
)


@dataclass(frozen=True)
class FacadeProposal:
    """Representação tipada da struct `AgiN1GateFacade.Proposal`."""

    proposal_hash: str
    model_id: str
    model_name: str
    model_version: str
    context_hash: str
    payload: bytes
    action_type: str
    risk_score: int
    is_write_action: bool
    evidence_refs: tuple[str, ...]
    evidence_coverage: int
    pubkey: bytes
    signature_scheme: str
    nonce: int


@dataclass(frozen=True)
class FacadeComplianceContext:
    """Representação tipada da struct `AgiN1GateFacade.ComplianceContext` (Marco M6)."""

    consent_scope: str
    pii_commitment: str
    regulatory_trail_hash: str
    pii_exposed: bool
    pii_sanitized: bool
    decree13135_human_oversight: bool
    lgpd_anonymization_opinion: bool


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _enc_uint(value: int) -> bytes:
    return int(value).to_bytes(32, "big")


def _enc_bool(value: bool) -> bytes:
    return _enc_uint(1 if value else 0)


def _enc_bytes32(hex_value: str) -> bytes:
    return bytes.fromhex(normalize_bytes32(hex_value)[2:])


def _enc_bytes(data: bytes) -> bytes:
    return _enc_uint(len(data)) + _pad32(data)


def _enc_string(text: str) -> bytes:
    return _enc_bytes(text.encode("utf-8"))


def _enc_bytes32_array(values: tuple[str, ...]) -> bytes:
    return _enc_uint(len(values)) + b"".join(_enc_bytes32(v) for v in values)


def _encode_abi_tuple(fields: list[tuple[bool, bytes]]) -> bytes:
    """Codifica tupla ABI Solidity suportando campos estáticos de 1 ou mais palavras (structs estáticas)."""
    head_size = sum(32 if is_dynamic else len(encoded) for is_dynamic, encoded in fields)
    head_parts: list[bytes] = []
    tail_parts: list[bytes] = []
    tail_offset = head_size
    for is_dynamic, encoded in fields:
        if is_dynamic:
            head_parts.append(_enc_uint(tail_offset))
            tail_parts.append(encoded)
            tail_offset += len(encoded)
        else:
            if len(encoded) == 0 or len(encoded) % 32 != 0:
                raise ValueError(
                    f"Campo estático ABI deve ser múltiplo de 32 bytes, obtido {len(encoded)}"
                )
            head_parts.append(encoded)
    return b"".join(head_parts) + b"".join(tail_parts)


def _read_word(buf: bytes, index: int) -> bytes:
    start = index * 32
    end = start + 32
    if end > len(buf):
        raise ValueError(f"Retorno ABI truncado ao ler palavra {index}")
    return buf[start:end]


def _read_uint(buf: bytes, index: int) -> int:
    return int.from_bytes(_read_word(buf, index), "big")


def _read_bytes32(buf: bytes, index: int) -> str:
    return "0x" + _read_word(buf, index).hex()


def _read_dynamic_bytes(buf: bytes, offset: int) -> bytes:
    if offset + 32 > len(buf):
        raise ValueError("Retorno ABI truncado ao ler comprimento dinâmico")
    length = int.from_bytes(buf[offset : offset + 32], "big")
    start = offset + 32
    end = start + length
    if end > len(buf):
        raise ValueError("Retorno ABI truncado ao ler dados dinâmicos")
    return buf[start:end]


def emit_adapter_deprecation_warning(
    legacy_symbol: str,
    canonical_symbol: str,
    *,
    stacklevel: int = 3,
) -> None:
    """Emite `DeprecationWarning` explícito com prazo de remoção do adaptador."""
    warnings.warn(
        (
            f"Adaptador temporário ({ADAPTER_DEPRECATION_STAGE}): '{legacy_symbol}' está "
            f"depreciado em favor de '{canonical_symbol}' e será removido na release "
            f"{ADAPTER_SUNSET_RELEASE} (prazo máximo: {ADAPTER_REMOVAL_DEADLINE})."
        ),
        DeprecationWarning,
        stacklevel=stacklevel,
    )


def resolve_legacy_contract_name(contract_name: str) -> str:
    """Resolve um nome de contrato legado para seu nome canônico em `arkhe-chain`."""
    if contract_name in LEGACY_CONTRACT_MAP:
        canonical = LEGACY_CONTRACT_MAP[contract_name]
        emit_adapter_deprecation_warning(contract_name, canonical)
        return canonical
    return contract_name


def compute_signer_key(signature_scheme: str, pubkey_bytes: bytes) -> str:
    """Calcula `keccak256(abi.encode(signatureScheme, pubkey))` conforme `AgiN1GateFacade`."""
    return keccak256_hex(
        _encode_abi_tuple(
            [
                (False, _enc_bytes32(signature_scheme)),
                (True, _enc_bytes(pubkey_bytes)),
            ]
        )
    )


def compute_model_id(model_name: str, model_version: str) -> str:
    """Calcula `keccak256(abi.encode(modelName, modelVersion))` alinhado a `ModelRegistry.sol`."""
    return keccak256_hex(
        _encode_abi_tuple(
            [
                (True, _enc_string(model_name)),
                (True, _enc_string(model_version)),
            ]
        )
    )


def compute_proposal_hash(proposal: N1Proposal) -> str:
    """Deriva determinísticamente `proposalHash` a partir dos campos de `N1Proposal`."""
    return keccak256_hex(
        _encode_abi_tuple(
            [
                (False, _enc_bytes32(proposal.context_hash)),
                (False, _enc_bytes32(keccak256_hex(proposal.payload))),
                (False, _enc_bytes32(proposal.action_type_hash)),
                (True, _enc_string(proposal.proposal_id)),
            ]
        )
    )


def translate_n1_proposal_to_facade(
    proposal: N1Proposal,
    *,
    nonce: int,
    policy_id: str,
    policy_version: str,
    emit_warning: bool = True,
) -> tuple[FacadeProposal, FacadeComplianceContext]:
    """Traduz `N1Proposal` legada para `(FacadeProposal, FacadeComplianceContext)`."""
    if emit_warning:
        emit_adapter_deprecation_warning(
            "ActionGateCopilotClient.submit_proposal(N1Proposal)",
            "AgiN1GateFacade.evaluateProposalWithCompliance(Proposal,ComplianceContext,bytes)",
        )
    if nonce < 1:
        raise ValueError(f"nonce deve ser >= 1 para AgiN1GateFacade, obtido {nonce}")

    model_id = proposal.model_id or compute_model_id(proposal.model_name, proposal.model_version)
    proposal_hash = proposal.proposal_hash or compute_proposal_hash(proposal)
    pubkey_bytes = bytes.fromhex(proposal.pubkey[2:])

    pii_commitment = keccak256_hex(
        _encode_abi_tuple(
            [
                (True, _enc_string("AGI_N1_SANITIZED_PII_COMMITMENT")),
                (False, _enc_bytes32(proposal.context_hash)),
                (False, _enc_bool(proposal.pii_exposed)),
                (False, _enc_bytes32(proposal.consent_scope)),
            ]
        )
    )
    regulatory_trail_hash = keccak256_hex(
        _encode_abi_tuple(
            [
                (False, _enc_bytes32(DEFAULT_DECREE_13135_POLICY_DOMAIN)),
                (False, _enc_bytes32(policy_id)),
                (True, _enc_string(policy_version)),
                (False, _enc_bytes32(proposal.consent_scope)),
            ]
        )
    )

    facade_proposal = FacadeProposal(
        proposal_hash=proposal_hash,
        model_id=model_id,
        model_name=proposal.model_name,
        model_version=proposal.model_version,
        context_hash=proposal.context_hash,
        payload=proposal.payload,
        action_type=proposal.action_type_hash,
        risk_score=proposal.risk_score,
        is_write_action=proposal.is_write_action,
        evidence_refs=proposal.evidence_refs,
        evidence_coverage=proposal.evidence_coverage,
        pubkey=pubkey_bytes,
        signature_scheme=proposal.signature_scheme,
        nonce=nonce,
    )
    compliance = FacadeComplianceContext(
        consent_scope=proposal.consent_scope,
        pii_commitment=pii_commitment,
        regulatory_trail_hash=regulatory_trail_hash,
        pii_exposed=proposal.pii_exposed,
        pii_sanitized=True,
        decree13135_human_oversight=True,
        lgpd_anonymization_opinion=False,
    )
    return facade_proposal, compliance


def encode_facade_proposal_tuple(proposal: FacadeProposal) -> bytes:
    """Codifica a struct `AgiN1GateFacade.Proposal` (14 campos) em ABI Solidity."""
    return _encode_abi_tuple(
        [
            (False, _enc_bytes32(proposal.proposal_hash)),
            (False, _enc_bytes32(proposal.model_id)),
            (True, _enc_string(proposal.model_name)),
            (True, _enc_string(proposal.model_version)),
            (False, _enc_bytes32(proposal.context_hash)),
            (True, _enc_bytes(proposal.payload)),
            (False, _enc_bytes32(proposal.action_type)),
            (False, _enc_uint(proposal.risk_score)),
            (False, _enc_bool(proposal.is_write_action)),
            (True, _enc_bytes32_array(proposal.evidence_refs)),
            (False, _enc_uint(proposal.evidence_coverage)),
            (True, _enc_bytes(proposal.pubkey)),
            (False, _enc_bytes32(proposal.signature_scheme)),
            (False, _enc_uint(proposal.nonce)),
        ]
    )


def encode_facade_compliance_tuple(compliance: FacadeComplianceContext) -> bytes:
    """Codifica a struct estática `AgiN1GateFacade.ComplianceContext` (7 campos, 224 bytes)."""
    return _encode_abi_tuple(
        [
            (False, _enc_bytes32(compliance.consent_scope)),
            (False, _enc_bytes32(compliance.pii_commitment)),
            (False, _enc_bytes32(compliance.regulatory_trail_hash)),
            (False, _enc_bool(compliance.pii_exposed)),
            (False, _enc_bool(compliance.pii_sanitized)),
            (False, _enc_bool(compliance.decree13135_human_oversight)),
            (False, _enc_bool(compliance.lgpd_anonymization_opinion)),
        ]
    )


def encode_facade_last_nonce_calldata(signer_key: str, selector: bytes) -> str:
    """Codifica calldata de `lastNonce(bytes32)`."""
    return "0x" + (selector + _enc_bytes32(signer_key)).hex()


def encode_facade_compute_signing_digest_calldata(
    proposal: FacadeProposal,
    selector: bytes,
    compliance: FacadeComplianceContext | None = None,
) -> str:
    """Codifica calldata de `computeSigningDigest(Proposal,ComplianceContext)` (ou legado de 1 argumento)."""
    fields: list[tuple[bool, bytes]] = [(True, encode_facade_proposal_tuple(proposal))]
    if compliance is not None:
        fields.append((False, encode_facade_compliance_tuple(compliance)))
    body = _encode_abi_tuple(fields)
    return "0x" + (selector + body).hex()


def encode_facade_evaluate_proposal_calldata(
    proposal: FacadeProposal,
    signature: bytes,
    selector: bytes,
) -> str:
    """Codifica calldata de `evaluateProposal(Proposal,bytes)`."""
    body = _encode_abi_tuple(
        [
            (True, encode_facade_proposal_tuple(proposal)),
            (True, _enc_bytes(signature)),
        ]
    )
    return "0x" + (selector + body).hex()


def encode_facade_evaluate_with_compliance_calldata(
    proposal: FacadeProposal,
    compliance: FacadeComplianceContext,
    signature: bytes,
    selector: bytes,
) -> str:
    """Codifica calldata de `evaluateProposalWithCompliance(Proposal,ComplianceContext,bytes)`."""
    body = _encode_abi_tuple(
        [
            (True, encode_facade_proposal_tuple(proposal)),
            (False, encode_facade_compliance_tuple(compliance)),
            (True, _enc_bytes(signature)),
        ]
    )
    return "0x" + (selector + body).hex()


def decode_facade_decision(raw_hex: str) -> dict[str, Any]:
    """Decodifica o retorno ABI `FacadeDecision` (18 campos de `SealedReceipt`)."""
    cleaned = raw_hex[2:] if raw_hex.startswith("0x") else raw_hex
    data = bytes.fromhex(cleaned)
    root_offset = _read_uint(data, 0)
    dec_buf = data[root_offset:]

    approved = _read_uint(dec_buf, 0) != 0
    reason_code = _read_bytes32(dec_buf, 1)
    receipt_offset = _read_uint(dec_buf, 2)
    rec_buf = dec_buf[receipt_offset:]

    model_name_offset = _read_uint(rec_buf, 2)
    if model_name_offset < 18 * 32:
        raise ValueError(
            f"Retorno ABI SealedReceipt truncado: cabeçalho esperado >= 18 palavras, obtido offset {model_name_offset}"
        )

    proposal_hash = _read_bytes32(rec_buf, 0)
    model_id = _read_bytes32(rec_buf, 1)
    model_name = _read_dynamic_bytes(rec_buf, model_name_offset).decode("utf-8")
    model_version = _read_dynamic_bytes(rec_buf, _read_uint(rec_buf, 3)).decode("utf-8")
    policy_id = _read_bytes32(rec_buf, 4)
    policy_version = _read_dynamic_bytes(rec_buf, _read_uint(rec_buf, 5)).decode("utf-8")
    context_hash = _read_bytes32(rec_buf, 6)
    evidence_coverage = _read_uint(rec_buf, 7)
    risk_score = _read_uint(rec_buf, 8)
    safety_approved = _read_uint(rec_buf, 9) != 0
    safety_reason_code = _read_bytes32(rec_buf, 10)
    safety_veto_hash = _read_bytes32(rec_buf, 11)
    decision_code = _read_bytes32(rec_buf, 12)
    receipt_hash = _read_bytes32(rec_buf, 13)
    consent_scope = _read_bytes32(rec_buf, 14)
    pii_commitment = _read_bytes32(rec_buf, 15)
    regulatory_trail_hash = _read_bytes32(rec_buf, 16)
    pinned_model_id = _read_bytes32(rec_buf, 17)

    safety_decision = SafetyDecision(
        approved=safety_approved,
        reason_code=safety_reason_code,
        veto_hash=safety_veto_hash,
        signature="0x",
        safety_signer=ZERO_ADDRESS,
    )

    return {
        "approved": approved,
        "reason_code": reason_code,
        "proposal_hash": proposal_hash,
        "model_id": model_id,
        "model_name": model_name,
        "model_version": model_version,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "context_hash": context_hash,
        "evidence_coverage": evidence_coverage,
        "risk_score": risk_score,
        "safety_approved": safety_approved,
        "safety_reason_code": safety_reason_code,
        "safety_veto_hash": safety_veto_hash,
        "safety_plane_decision": safety_decision,
        "decision_code": decision_code,
        "receipt_hash": receipt_hash,
        "consent_scope": consent_scope,
        "pii_commitment": pii_commitment,
        "regulatory_trail_hash": regulatory_trail_hash,
        "pinned_model_id": pinned_model_id,
    }


def facade_decision_to_onchain_receipt(
    decoded: dict[str, Any],
    *,
    proposal: N1Proposal,
    chain_id: int,
    gate_address: str,
    tx_hash: str,
    block_number: int,
    log_index: int,
    signing_digest: str,
    signature_hex: str,
) -> OnChainReceipt:
    """Converte `FacadeDecision` decodificada para `OnChainReceipt` preservando modo fail-closed."""
    decision_code = str(decoded["decision_code"])
    safety_decision: SafetyDecision = decoded["safety_plane_decision"]
    approved = (
        bool(decoded["approved"]) and decision_code == REASON_APPROVED and safety_decision.approved
    )
    signature_valid = decision_code not in {
        REASON_REJECTED_INVALID_SIGNATURE,
        REASON_REJECTED_UNAUTHORIZED_SIGNER,
        REASON_REJECTED_REPLAY_NONCE,
        REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME,
        REASON_REJECTED_INDETERMINATE,
    }
    return OnChainReceipt(
        approved=approved,
        decision_code=decision_code,
        decision_label=decode_reason_label(decision_code),
        receipt_hash=str(decoded["receipt_hash"]),
        model_name=str(decoded["model_name"]),
        model_version=str(decoded["model_version"]),
        policy_id=str(decoded["policy_id"]),
        policy_version=str(decoded["policy_version"]),
        context_hash=str(decoded["context_hash"]),
        evidence_coverage=int(decoded["evidence_coverage"]),
        risk_score=int(decoded["risk_score"]),
        safety_plane_decision=safety_decision,
        chain_id=chain_id,
        gate_address=gate_address,
        tx_hash=tx_hash,
        block_number=block_number,
        log_index=log_index,
        proposal_id=proposal.proposal_id,
        action_type=proposal.action_type,
        signing_digest=signing_digest,
        signature=signature_hex,
        consent_scope=str(decoded["consent_scope"]),
        pii_commitment=str(decoded["pii_commitment"]),
        regulatory_trail_hash=str(decoded["regulatory_trail_hash"]),
        pinned_model_id=str(decoded["pinned_model_id"]),
        proposal_hash=str(decoded["proposal_hash"]),
        model_id=str(decoded["model_id"]),
        signature_valid=signature_valid,
    )


def check_adapter_sunset_gate(
    repo_root: Path | None = None,
    *,
    today: date | None = None,
) -> tuple[bool, str]:
    """Verifica o gate de encerramento em CI para remoção obrigatória de `facade_adapter.py`.

    Falha quando:
    1. A data atual ultrapassa `ADAPTER_REMOVAL_DEADLINE`; ou
    2. Todos os consumidores legados (`orchestrator.py`, `verifier.py`, `simulation.py`) já
       migraram das interfaces legadas, tornando obrigatória a remoção de `facade_adapter.py`.
    """
    current_date = today or date.today()
    deadline = date.fromisoformat(ADAPTER_REMOVAL_DEADLINE)
    if current_date > deadline:
        return (
            False,
            f"Gate de sunset violado: facade_adapter.py permanece ativo após o prazo "
            f"{ADAPTER_REMOVAL_DEADLINE} (release alvo {ADAPTER_SUNSET_RELEASE}). Remova o adaptador.",
        )

    root = repo_root or Path(__file__).resolve().parents[5]
    remaining_legacy: list[str] = []
    for rel_path in LEGACY_CONSUMERS:
        consumer_path = root / rel_path
        if not consumer_path.is_file():
            continue
        content = consumer_path.read_text(encoding="utf-8")
        if any(marker in content for marker in _LEGACY_CONSUMER_MARKERS):
            remaining_legacy.append(rel_path)

    if not remaining_legacy:
        return (
            False,
            "Gate de sunset acionado: todos os consumidores legados (orchestrator.py, verifier.py, "
            "simulation.py) já migraram; remova facade_adapter.py no PR de encerramento.",
        )

    return (
        True,
        f"Adaptador dentro da janela de migração até {ADAPTER_REMOVAL_DEADLINE} "
        f"(consumidores pendentes: {', '.join(remaining_legacy)}).",
    )


__all__ = [
    "ADAPTER_REMOVAL_DEADLINE",
    "LEGACY_CONSUMERS",
    "FacadeComplianceContext",
    "translate_n1_proposal_to_facade",
    "encode_facade_compute_signing_digest_calldata",
    "encode_facade_evaluate_proposal_calldata",
    "encode_facade_evaluate_with_compliance_calldata",
    "decode_facade_decision",
    "facade_decision_to_onchain_receipt",
    "check_adapter_sunset_gate",
]
