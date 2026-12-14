"""Pipeline off-chain de envelopes multi-esquema (BN254, BLS12-381, PQ STARK) e co-atestação TEE WAVS/SGX.

Compatível bit a bit com `arkhe-tee::co_attestation` (`BLAKE3("ARKHE-TEE-COATTEST-V1" || scheme || action || proof)`)
e com os contratos `ProofSchemeRouter`, `ModelRegistry`, `ActionGate` e `ArkheValidityBridge` em `arkhe-chain`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
from typing import Mapping, Optional, Sequence

import blake3

CO_ATTESTATION_DOMAIN = b"ARKHE-TEE-COATTEST-V1"
PQ_STARK_DOMAIN = b"ARKHE-PQ-STARK-HASH-V1"

APPROVED = "APPROVED"
REJECTED_DEPRECATED_PROOF_SCHEME = "REJECTED_DEPRECATED_PROOF_SCHEME"
REJECTED_MISSING_TEE_ATTESTATION = "REJECTED_MISSING_TEE_ATTESTATION"
REJECTED_INVALID_TEE_ATTESTATION = "REJECTED_INVALID_TEE_ATTESTATION"
REJECTED_UNSUPPORTED_PROOF_SCHEME = "REJECTED_UNSUPPORTED_PROOF_SCHEME"
REJECTED_INVALID_PROOF = "REJECTED_INVALID_PROOF"


class ProofSchemeId(str, Enum):
    """Identificadores canônicos de esquemas de prova ZK/PQ."""

    BN254_GROTH16 = "PROOF_SCHEME_BN254_GROTH16"
    BLS12_381_GROTH16 = "PROOF_SCHEME_BLS12_381_GROTH16"
    PQ_STARK_HASH = "PROOF_SCHEME_PQ_STARK_HASH"


class ProofSchemeStatus(str, Enum):
    """Estado de ciclo de vida de um esquema de prova."""

    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class ProofSchemePolicy:
    """Política de governança de um esquema de prova (espelho de ModelRegistry.ProofSchemePolicy)."""

    scheme_id: ProofSchemeId
    status: ProofSchemeStatus
    sunset_timestamp: int
    requires_tee_co_attestation: bool = True

    def __post_init__(self) -> None:
        if self.scheme_id == ProofSchemeId.BN254_GROTH16 and not self.requires_tee_co_attestation:
            raise ValueError(
                "BN254 exige requires_tee_co_attestation=True de forma imutável devido à margem de ~68 bits"
            )

    def evaluate(self, now_secs: int) -> tuple[bool, str]:
        if self.status in (ProofSchemeStatus.DEPRECATED, ProofSchemeStatus.REVOKED):
            return False, REJECTED_DEPRECATED_PROOF_SCHEME
        if self.sunset_timestamp != 0 and now_secs >= self.sunset_timestamp:
            return False, REJECTED_DEPRECATED_PROOF_SCHEME
        return True, APPROVED


@dataclass(frozen=True)
class SchemeProofEnvelope:
    """Envelope de prova marcado por esquema emitido pelo prover off-chain."""

    proof_scheme_id: ProofSchemeId
    image_id_hex: str
    proof_bytes: bytes
    public_inputs_hex: tuple[str, ...]

    def proof_digest(self) -> bytes:
        return blake3.blake3(self.proof_bytes).digest()


@dataclass(frozen=True)
class WavsSgxTeeAttestation:
    """Atestação TEE WAVS/SGX vinculada por domínio ao envelope de prova."""

    enclave_measurement_hex: str
    report_data: bytes
    issued_at_secs: int
    attestor_id: str
    signature_hex: str


@dataclass(frozen=True)
class CoAttestedProofBundle:
    """Pacote duplo (prova ZK/PQ + co-atestação TEE WAVS/SGX) para submissão on-chain."""

    model_id: str
    action_digest: bytes
    envelope: SchemeProofEnvelope
    tee_attestation: Optional[WavsSgxTeeAttestation]


def derive_co_attestation_report_data(
    scheme_id: ProofSchemeId,
    action_digest: bytes,
    proof_digest: bytes,
) -> bytes:
    """Deriva `report_data` de 64 bytes idêntico a `arkhe_tee::derive_co_attestation_report_data`."""
    if len(action_digest) != 32 or len(proof_digest) != 32:
        raise ValueError("action_digest e proof_digest devem ter exatamente 32 bytes")
    digest = blake3.blake3(
        CO_ATTESTATION_DOMAIN + scheme_id.value.encode("utf-8") + action_digest + proof_digest
    ).digest()
    return digest + (b"\x00" * 32)


def _sign_tee_attestation(
    attestor_secret: bytes,
    measurement_hex: str,
    report_data: bytes,
    issued_at_secs: int,
) -> str:
    msg = (
        CO_ATTESTATION_DOMAIN
        + measurement_hex.lower().encode("utf-8")
        + report_data
        + issued_at_secs.to_bytes(8, "big")
    )
    return hmac.new(attestor_secret, msg, hashlib.sha256).hexdigest()


class MultiSchemeProverRelayer:
    """Emissor e verificador off-chain para migração escalonada BN254 -> BLS12-381 -> PQ STARK."""

    def __init__(
        self,
        policies: Mapping[ProofSchemeId, ProofSchemePolicy],
        pinned_measurements: Sequence[str],
        attestor_secrets: Mapping[str, bytes],
        max_tee_age_secs: int = 3600,
    ) -> None:
        self._policies: dict[ProofSchemeId, ProofSchemePolicy] = dict(policies)
        self._pinned_measurements = {m.lower() for m in pinned_measurements}
        self._attestor_secrets = dict(attestor_secrets)
        self._max_tee_age_secs = max_tee_age_secs
        self._model_bindings: dict[str, ProofSchemeId] = {}

    def register_policy(self, policy: ProofSchemePolicy) -> None:
        self._policies[policy.scheme_id] = policy

    def deprecate_scheme(self, scheme_id: ProofSchemeId) -> None:
        existing = self._policies.get(scheme_id)
        if existing is None:
            raise KeyError(f"esquema não registrado: {scheme_id}")
        self._policies[scheme_id] = ProofSchemePolicy(
            scheme_id=existing.scheme_id,
            status=ProofSchemeStatus.DEPRECATED,
            sunset_timestamp=existing.sunset_timestamp,
            requires_tee_co_attestation=existing.requires_tee_co_attestation,
        )

    def revoke_scheme(self, scheme_id: ProofSchemeId) -> None:
        existing = self._policies.get(scheme_id)
        if existing is None:
            raise KeyError(f"esquema não registrado: {scheme_id}")
        self._policies[scheme_id] = ProofSchemePolicy(
            scheme_id=existing.scheme_id,
            status=ProofSchemeStatus.REVOKED,
            sunset_timestamp=existing.sunset_timestamp,
            requires_tee_co_attestation=existing.requires_tee_co_attestation,
        )

    def bind_model(self, model_id: str, scheme_id: ProofSchemeId, now_secs: int) -> None:
        policy = self._policies.get(scheme_id)
        if policy is None:
            raise ValueError(REJECTED_UNSUPPORTED_PROOF_SCHEME)
        ok, reason = policy.evaluate(now_secs)
        if not ok:
            raise ValueError(reason)
        self._model_bindings[model_id] = scheme_id

    def emit_bundle(
        self,
        *,
        model_id: str,
        scheme_id: ProofSchemeId,
        image_id_hex: str,
        action_digest: bytes,
        proof_bytes: bytes,
        public_inputs_hex: Sequence[str],
        enclave_measurement_hex: str,
        attestor_id: str,
        issued_at_secs: int,
    ) -> CoAttestedProofBundle:
        envelope = SchemeProofEnvelope(
            proof_scheme_id=scheme_id,
            image_id_hex=image_id_hex,
            proof_bytes=proof_bytes,
            public_inputs_hex=tuple(public_inputs_hex),
        )
        report_data = derive_co_attestation_report_data(
            scheme_id, action_digest, envelope.proof_digest()
        )
        secret = self._attestor_secrets[attestor_id]
        sig = _sign_tee_attestation(secret, enclave_measurement_hex, report_data, issued_at_secs)
        tee = WavsSgxTeeAttestation(
            enclave_measurement_hex=enclave_measurement_hex.lower(),
            report_data=report_data,
            issued_at_secs=issued_at_secs,
            attestor_id=attestor_id,
            signature_hex=sig,
        )
        return CoAttestedProofBundle(
            model_id=model_id,
            action_digest=action_digest,
            envelope=envelope,
            tee_attestation=tee,
        )

    def verify_bundle(self, bundle: CoAttestedProofBundle, now_secs: int) -> tuple[bool, str]:
        scheme_id = bundle.envelope.proof_scheme_id
        bound = self._model_bindings.get(bundle.model_id)
        if bound is not None and bound != scheme_id:
            return False, REJECTED_UNSUPPORTED_PROOF_SCHEME

        policy = self._policies.get(scheme_id)
        if policy is None:
            return False, REJECTED_UNSUPPORTED_PROOF_SCHEME

        active, reason = policy.evaluate(now_secs)
        if not active:
            return False, reason

        if not bundle.envelope.proof_bytes or not bundle.envelope.image_id_hex:
            return False, REJECTED_INVALID_PROOF
        if all(c in "0x" for c in bundle.envelope.image_id_hex.lower()):
            return False, REJECTED_INVALID_PROOF

        if bundle.tee_attestation is None:
            return False, REJECTED_MISSING_TEE_ATTESTATION

        tee = bundle.tee_attestation
        if tee.enclave_measurement_hex.lower() not in self._pinned_measurements:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        if tee.issued_at_secs <= 0 or tee.issued_at_secs > now_secs:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        if now_secs - tee.issued_at_secs > self._max_tee_age_secs:
            return False, REJECTED_INVALID_TEE_ATTESTATION

        expected_rd = derive_co_attestation_report_data(
            scheme_id, bundle.action_digest, bundle.envelope.proof_digest()
        )
        if not hmac.compare_digest(tee.report_data, expected_rd):
            return False, REJECTED_INVALID_TEE_ATTESTATION

        secret = self._attestor_secrets.get(tee.attestor_id)
        if secret is None:
            return False, REJECTED_INVALID_TEE_ATTESTATION
        expected_sig = _sign_tee_attestation(
            secret, tee.enclave_measurement_hex, expected_rd, tee.issued_at_secs
        )
        if not hmac.compare_digest(tee.signature_hex, expected_sig):
            return False, REJECTED_INVALID_TEE_ATTESTATION

        return True, APPROVED
