"""Relayer e cliente off-chain duplo fator (BN254 Groth16 + TEE WAVS/SGX).

Empacota provas Groth16 sobre BN254 com atestações TEE WAVS/SGX vinculadas ao
mesmo digest de ação ou liquidação de bloco, aplicando validação fail-closed
antes da submissão aos contratos EVM (`ArkheValidityBridge`, `ActionGate`) e
CosmWasm na Juno mainnet v30/v31 (`bn254-groth16-verifier`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

import blake3

REPORT_DATA_DOMAIN = b"ARKHE-TEE"
REPORT_DATA_LEN = 64
REPORT_DATA_DIGEST_LEN = 32

BN254_PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583
BN254_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617

PROOF_SCHEME_BN254_GROTH16_TEE_V1 = "PROOF_SCHEME_BN254_GROTH16_TEE_V1"
DEFAULT_MAX_JUNO_BN254_GAS = 187_000

# Flags de capacidade de `ActionGate.executeRequestV2` (alinhadas a `ActionGate.sol`).
CAP_SKILL_PIN = 1 << 0
CAP_TYPED_ACTION = 1 << 1
CAP_PROOF_ENVELOPE = 1 << 2
CAP_DUAL_FACTOR_BN254_TEE = 1 << 3

APPROVED = "APPROVED"
REJECTED_DEPRECATED_PROOF_SCHEME = "REJECTED_DEPRECATED_PROOF_SCHEME"
REJECTED_MISSING_TEE_ATTESTATION = "REJECTED_MISSING_TEE_ATTESTATION"
REJECTED_INVALID_TEE_ATTESTATION = "REJECTED_INVALID_TEE_ATTESTATION"
REJECTED_INVALID_ZK_PROOF = "REJECTED_INVALID_ZK_PROOF"


class ProofSchemeStatus(StrEnum):
    """Estados canônicos do ciclo de vida de um esquema de prova."""

    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


def normalize_hex(value: str) -> str:
    """Normaliza string hexadecimal removendo espaços e prefixo `0x`/`0X`."""
    trimmed = value.strip()
    if trimmed.startswith(("0x", "0X")):
        trimmed = trimmed[2:]
    return trimmed.lower()


def _parse_hex_int(value: str) -> int | None:
    norm = normalize_hex(value)
    if not norm:
        return None
    try:
        return int(norm, 16)
    except ValueError:
        return None


def derive_tee_report_data(payload: bytes) -> bytes:
    """Deriva `report_data` de 64 bytes compatível com `arkhe-tee/src/report_data.rs`.

    Formato: `BLAKE3("ARKHE-TEE" || payload)` nos primeiros 32 bytes seguido por
    32 bytes zerados.
    """
    digest = blake3.blake3(REPORT_DATA_DOMAIN + payload).digest()
    return digest + (b"\x00" * (REPORT_DATA_LEN - REPORT_DATA_DIGEST_LEN))


@dataclass(frozen=True)
class Bn254Groth16Proof:
    """Prova Groth16 BN254 no formato EIP-197 compartilhado entre EVM e Juno CosmWasm."""

    a: tuple[str, str]
    b: tuple[tuple[str, str], tuple[str, str]]
    c: tuple[str, str]
    public_inputs: tuple[str, str]

    def is_structurally_valid(self) -> bool:
        """Valida limites de corpo F_p / F_r e rejeita pontos no infinito."""
        a0 = _parse_hex_int(self.a[0])
        a1 = _parse_hex_int(self.a[1])
        c0 = _parse_hex_int(self.c[0])
        c1 = _parse_hex_int(self.c[1])
        if None in (a0, a1, c0, c1):
            return False
        assert a0 is not None and a1 is not None and c0 is not None and c1 is not None
        if (a0 == 0 and a1 == 0) or (c0 == 0 and c1 == 0):
            return False
        if not (
            0 <= a0 < BN254_PRIME_Q
            and 0 <= a1 < BN254_PRIME_Q
            and 0 <= c0 < BN254_PRIME_Q
            and 0 <= c1 < BN254_PRIME_Q
        ):
            return False

        b_vals: list[int] = []
        for pair in self.b:
            for coord in pair:
                parsed = _parse_hex_int(coord)
                if parsed is None or not (0 <= parsed < BN254_PRIME_Q):
                    return False
                b_vals.append(parsed)
        if all(v == 0 for v in b_vals):
            return False

        for inp in self.public_inputs:
            scalar = _parse_hex_int(inp)
            if scalar is None or not (0 <= scalar < BN254_SCALAR_FIELD):
                return False

        return True


@dataclass(frozen=True)
class WavsSgxSignature:
    """Assinatura de um operador do quórum WAVS/SGX."""

    signer_pubkey_hex: str
    signature_hex: str


@dataclass(frozen=True)
class WavsSgxTeeAttestation:
    """Atestação TEE WAVS/SGX vinculada a um digest de ação ou liquidação."""

    digest_hex: str
    report_data_hex: str
    enclave_measurement_hex: str
    collateral_fetched_at: int
    tcb_status: str
    signatures: tuple[WavsSgxSignature, ...]


@dataclass(frozen=True)
class DualFactorBundle:
    """Pacote duplo fator (BN254 Groth16 + TEE WAVS/SGX) pronto para submissão."""

    proof_scheme_id: str
    action_digest_hex: str
    zk_proof: Bn254Groth16Proof | None
    tee_attestation: WavsSgxTeeAttestation | None
    target_chain: str = "juno-mainnet-v30-v31"
    model_id: str | None = None
    block_number: int | None = None
    state_root: str | None = None


@dataclass
class RelayerPolicy:
    """Política local fail-closed de pré-validação do relayer duplo fator."""

    pinned_measurements: set[str]
    authorized_wavs_signers: set[str]
    quorum_threshold: int = 2
    max_collateral_age_secs: int = 3600
    allowed_tcb_statuses: set[str] = field(default_factory=lambda: {"UpToDate"})
    scheme_statuses: dict[str, ProofSchemeStatus] = field(
        default_factory=lambda: {PROOF_SCHEME_BN254_GROTH16_TEE_V1: ProofSchemeStatus.ACTIVE}
    )
    max_juno_bn254_gas: int = DEFAULT_MAX_JUNO_BN254_GAS


@dataclass(frozen=True)
class SubmissionReceipt:
    """Resultado determinístico da submissão duplo fator pelo relayer."""

    accepted: bool
    reason_code: str
    target_chain: str
    tx_hash: str | None = None
    payload: dict[str, Any] | None = None


class RelayerTransportClient(Protocol):
    """Interface de transporte para clientes EVM ou Juno CosmWasm."""

    def broadcast(self, target_chain: str, payload: dict[str, Any]) -> str:
        """Transmite o payload assinado e retorna o hash da transação."""
        ...


class DualFactorRelayer:
    """Relayer fail-closed que empacota e submete provas BN254 + atestações TEE WAVS/SGX."""

    def __init__(self, policy: RelayerPolicy) -> None:
        self.policy = policy

    def deprecate_scheme(self, scheme_id: str) -> None:
        """Marca um esquema de prova como `DEPRECATED` no espelho local de governança."""
        self.policy.scheme_statuses[scheme_id] = ProofSchemeStatus.DEPRECATED

    def revoke_scheme(self, scheme_id: str) -> None:
        """Marca um esquema de prova como `REVOKED` no espelho local de governança."""
        self.policy.scheme_statuses[scheme_id] = ProofSchemeStatus.REVOKED

    def register_scheme(self, scheme_id: str) -> None:
        """Registra um novo esquema de prova como `ACTIVE`."""
        self.policy.scheme_statuses[scheme_id] = ProofSchemeStatus.ACTIVE

    def validate_bundle(self, bundle: DualFactorBundle, now_unix_secs: int) -> tuple[bool, str]:
        """Executa validação estrita fail-closed antes de qualquer envio on-chain."""
        # 1. Ciclo de vida do esquema de prova.
        status = self.policy.scheme_statuses.get(bundle.proof_scheme_id)
        if status != ProofSchemeStatus.ACTIVE:
            return False, REJECTED_DEPRECATED_PROOF_SCHEME

        # 2. Nunca permite BN254 sozinho: atestação TEE é obrigatória.
        if bundle.tee_attestation is None:
            return False, REJECTED_MISSING_TEE_ATTESTATION

        # 3. Validação estrutural da prova BN254 Groth16.
        if bundle.zk_proof is None or not bundle.zk_proof.is_structurally_valid():
            return False, REJECTED_INVALID_ZK_PROOF

        # 4. Vínculo de digest e `report_data` (64 bytes compatível com `arkhe-tee`).
        att = bundle.tee_attestation
        norm_action_digest = normalize_hex(bundle.action_digest_hex)
        norm_att_digest = normalize_hex(att.digest_hex)
        if len(norm_action_digest) != 64 or norm_att_digest != norm_action_digest:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        try:
            digest_bytes = bytes.fromhex(norm_action_digest)
            observed_rd = bytes.fromhex(normalize_hex(att.report_data_hex))
        except ValueError:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        if observed_rd != derive_tee_report_data(digest_bytes):
            return False, REJECTED_INVALID_TEE_ATTESTATION

        # 5. Medição de enclave fixada.
        pinned = {normalize_hex(m) for m in self.policy.pinned_measurements}
        if normalize_hex(att.enclave_measurement_hex) not in pinned:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        # 6. Frescor do colateral DCAP.
        if (
            att.collateral_fetched_at <= 0
            or att.collateral_fetched_at > now_unix_secs
            or (now_unix_secs - att.collateral_fetched_at) > self.policy.max_collateral_age_secs
        ):
            return False, REJECTED_INVALID_TEE_ATTESTATION

        # 7. Status TCB permitido.
        if att.tcb_status not in self.policy.allowed_tcb_statuses:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        # 8. Quórum de assinantes WAVS/SGX distintos e autorizados.
        authorized = {normalize_hex(s) for s in self.policy.authorized_wavs_signers}
        seen_signers: set[str] = set()
        for sig in att.signatures:
            norm_pk = normalize_hex(sig.signer_pubkey_hex)
            norm_sig = normalize_hex(sig.signature_hex)
            if not norm_sig or len(norm_sig) not in (128, 130):
                return False, REJECTED_INVALID_TEE_ATTESTATION
            if norm_pk not in authorized or norm_pk in seen_signers:
                return False, REJECTED_INVALID_TEE_ATTESTATION
            seen_signers.add(norm_pk)

        if len(seen_signers) < self.policy.quorum_threshold:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        return True, APPROVED

    def build_juno_cosmwasm_execute_msg(self, bundle: DualFactorBundle) -> dict[str, Any]:
        """Constrói a mensagem `ExecuteMsg::VerifyDualFactor` para o contrato Juno CosmWasm."""
        assert bundle.zk_proof is not None and bundle.tee_attestation is not None
        att = bundle.tee_attestation
        zk = bundle.zk_proof
        return {
            "verify_dual_factor": {
                "scheme_id": bundle.proof_scheme_id,
                "digest": f"0x{normalize_hex(bundle.action_digest_hex)}",
                "proof": {
                    "a": {"x": zk.a[0], "y": zk.a[1]},
                    "b": {
                        "x": [zk.b[0][0], zk.b[0][1]],
                        "y": [zk.b[1][0], zk.b[1][1]],
                    },
                    "c": {"x": zk.c[0], "y": zk.c[1]},
                },
                "public_inputs": [zk.public_inputs[0], zk.public_inputs[1]],
                "tee_attestation": {
                    "digest": f"0x{normalize_hex(att.digest_hex)}",
                    "report_data": normalize_hex(att.report_data_hex),
                    "enclave_measurement": normalize_hex(att.enclave_measurement_hex),
                    "collateral_fetched_at": att.collateral_fetched_at,
                    "tcb_status": att.tcb_status,
                    "signatures": [
                        {
                            "signer_pubkey_hex": normalize_hex(s.signer_pubkey_hex),
                            "signature": normalize_hex(s.signature_hex),
                        }
                        for s in att.signatures
                    ],
                },
            }
        }

    def build_evm_settlement_payload(self, bundle: DualFactorBundle) -> dict[str, Any]:
        """Constrói o payload estruturado para `ArkheValidityBridge.settleBlockWithProof` ou `ActionGate.executeRequestV2`."""
        assert bundle.zk_proof is not None and bundle.tee_attestation is not None
        att = bundle.tee_attestation
        zk = bundle.zk_proof
        is_block_settlement = bundle.block_number is not None
        payload: dict[str, Any] = {
            "method": "settleBlockWithProof" if is_block_settlement else "executeRequestV2",
            "proofSchemeId": bundle.proof_scheme_id,
            "actionDigest": f"0x{normalize_hex(bundle.action_digest_hex)}",
            "blockNumber": bundle.block_number,
            "stateRoot": bundle.state_root,
            "modelId": bundle.model_id,
            "zkProof": {
                "a": list(zk.a),
                "b": [list(zk.b[0]), list(zk.b[1])],
                "c": list(zk.c),
                "publicInputs": list(zk.public_inputs),
            },
            "teeAttestation": {
                "digest": f"0x{normalize_hex(att.digest_hex)}",
                "reportData": f"0x{normalize_hex(att.report_data_hex)}",
                "enclaveMeasurement": f"0x{normalize_hex(att.enclave_measurement_hex)}",
                "collateralFetchedAt": att.collateral_fetched_at,
                "tcbStatus": att.tcb_status,
                "signatures": [
                    {
                        "signer": normalize_hex(s.signer_pubkey_hex),
                        "signature": f"0x{normalize_hex(s.signature_hex)}",
                    }
                    for s in att.signatures
                ],
            },
        }
        if not is_block_settlement:
            payload["capabilityFlags"] = CAP_DUAL_FACTOR_BN254_TEE
        return payload

    def submit(
        self,
        bundle: DualFactorBundle,
        client: RelayerTransportClient,
        now_unix_secs: int,
    ) -> SubmissionReceipt:
        """Valida em modo fail-closed e submete o pacote duplo fator via `client`."""
        ok, reason = self.validate_bundle(bundle, now_unix_secs)
        if not ok:
            return SubmissionReceipt(
                accepted=False,
                reason_code=reason,
                target_chain=bundle.target_chain,
            )

        if bundle.target_chain.startswith("juno"):
            payload = self.build_juno_cosmwasm_execute_msg(bundle)
        else:
            payload = self.build_evm_settlement_payload(bundle)

        tx_hash = client.broadcast(bundle.target_chain, payload)
        return SubmissionReceipt(
            accepted=True,
            reason_code=APPROVED,
            target_chain=bundle.target_chain,
            tx_hash=tx_hash,
            payload=payload,
        )


def load_validity_slash_circuit_profile(path: Path) -> dict[str, Any]:
    """Carrega e valida o perfil `circuits/validity_slash.json` (image_id não-nulo e orçamento Juno)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not data.get("image_id"):
        raise ValueError("circuits/validity_slash.json exige image_id não-nulo")
    juno_cfg = data.get("verifier", {}).get("juno", {})
    if juno_cfg.get("max_gas", 0) > DEFAULT_MAX_JUNO_BN254_GAS:
        raise ValueError("orçamento max_gas Juno excede 187.000 gas")
    return data
