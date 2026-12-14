"""Testes ponta a ponta da migração escalonada BN254 -> BLS12-381 -> PQ STARK com co-atestação TEE WAVS/SGX."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

PKG_SRC = Path(__file__).resolve().parents[1] / "packages" / "arkhe-attestation" / "src"
if str(PKG_SRC) not in sys.path:
    sys.path.insert(0, str(PKG_SRC))

from arkhe_attestation.co_attestation import (  # noqa: E402
    APPROVED,
    REJECTED_DEPRECATED_PROOF_SCHEME,
    REJECTED_INVALID_PROOF,
    REJECTED_INVALID_TEE_ATTESTATION,
    REJECTED_MISSING_TEE_ATTESTATION,
    CoAttestedProofBundle,
    MultiSchemeProverRelayer,
    ProofSchemeId,
    ProofSchemePolicy,
    ProofSchemeStatus,
    derive_co_attestation_report_data,
)

VECTORS_PATH = Path(__file__).resolve().parent / "vectors" / "proof_scheme_migration_v1.json"
ENCLAVE_MEASUREMENT = "aa" * 48
ATTESTOR_ID = "wavs-sgx-attestor-1"
ATTESTOR_SECRET = b"arkhe-wavs-sgx-test-secret-key-32b"


def test_deterministic_test_vectors_match_report_data_derivation() -> None:
    """Fase 0: valida vetores determinísticos compartilhados com arkhe-chain e arkhe-tee."""
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert data["domain"] == "ARKHE-TEE-COATTEST-V1"
    assert len(data["vectors"]) == 3

    for vec in data["vectors"]:
        scheme = ProofSchemeId(vec["proof_scheme_id"])
        assert vec["image_id_hex"] and not set(vec["image_id_hex"]) <= {"0"}
        action_digest = bytes.fromhex(vec["action_digest_hex"])
        proof_digest = bytes.fromhex(vec["proof_digest_blake3_hex"])
        rd = derive_co_attestation_report_data(scheme, action_digest, proof_digest)
        assert rd.hex() == vec["expected_tee_report_data_hex"]
        assert rd[32:] == b"\x00" * 32


def test_bn254_immutably_requires_tee_co_attestation() -> None:
    """Restrição: BN254 nunca pode desabilitar requires_tee_co_attestation."""
    with pytest.raises(ValueError, match="requires_tee_co_attestation=True"):
        ProofSchemePolicy(
            scheme_id=ProofSchemeId.BN254_GROTH16,
            status=ProofSchemeStatus.ACTIVE,
            sunset_timestamp=1_800_086_400,
            requires_tee_co_attestation=False,
        )


def test_staged_bls12_381_cutover_sunset_and_dual_factor_tee_drill() -> None:
    """Fases 2-4: co-atestação obrigatória, sunset/depreciação e cutover escalonado para BLS12-381 e PQ STARK."""
    now = 1_800_000_000
    sunset = now + 86_400

    relayer = MultiSchemeProverRelayer(
        policies={
            ProofSchemeId.BN254_GROTH16: ProofSchemePolicy(
                scheme_id=ProofSchemeId.BN254_GROTH16,
                status=ProofSchemeStatus.ACTIVE,
                sunset_timestamp=sunset,
                requires_tee_co_attestation=True,
            ),
        },
        pinned_measurements=[ENCLAVE_MEASUREMENT],
        attestor_secrets={ATTESTOR_ID: ATTESTOR_SECRET},
    )
    relayer.bind_model("model-v1-bn254", ProofSchemeId.BN254_GROTH16, now)

    action_digest = bytes.fromhex("55" * 32)
    bn_bundle = relayer.emit_bundle(
        model_id="model-v1-bn254",
        scheme_id=ProofSchemeId.BN254_GROTH16,
        image_id_hex="7b9e4f1a2c8d3e6f5a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f",
        action_digest=action_digest,
        proof_bytes=b"\x11" * 128,
        public_inputs_hex=("01" * 32, "02" * 32),
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
        attestor_id=ATTESTOR_ID,
        issued_at_secs=now,
    )

    # 1. Prova BN254 + TEE válida é aprovada antes do sunset.
    assert relayer.verify_bundle(bn_bundle, now) == (True, APPROVED)

    # 2. Submeter apenas ZK (sem TEE) falha fechado com REJECTED_MISSING_TEE_ATTESTATION.
    no_tee = CoAttestedProofBundle(
        model_id=bn_bundle.model_id,
        action_digest=bn_bundle.action_digest,
        envelope=bn_bundle.envelope,
        tee_attestation=None,
    )
    assert relayer.verify_bundle(no_tee, now) == (False, REJECTED_MISSING_TEE_ATTESTATION)

    # 3. Submeter apenas TEE com prova adulterada falha fechado com REJECTED_INVALID_TEE_ATTESTATION.
    tampered_proof = CoAttestedProofBundle(
        model_id=bn_bundle.model_id,
        action_digest=bn_bundle.action_digest,
        envelope=type(bn_bundle.envelope)(
            proof_scheme_id=bn_bundle.envelope.proof_scheme_id,
            image_id_hex=bn_bundle.envelope.image_id_hex,
            proof_bytes=b"\x99" * 128,
            public_inputs_hex=bn_bundle.envelope.public_inputs_hex,
        ),
        tee_attestation=bn_bundle.tee_attestation,
    )
    assert relayer.verify_bundle(tampered_proof, now) == (False, REJECTED_INVALID_TEE_ATTESTATION)

    # 4. Prova vazia falha fechado com REJECTED_INVALID_PROOF.
    empty_proof = CoAttestedProofBundle(
        model_id=bn_bundle.model_id,
        action_digest=bn_bundle.action_digest,
        envelope=type(bn_bundle.envelope)(
            proof_scheme_id=bn_bundle.envelope.proof_scheme_id,
            image_id_hex=bn_bundle.envelope.image_id_hex,
            proof_bytes=b"",
            public_inputs_hex=bn_bundle.envelope.public_inputs_hex,
        ),
        tee_attestation=bn_bundle.tee_attestation,
    )
    assert relayer.verify_bundle(empty_proof, now) == (False, REJECTED_INVALID_PROOF)

    # 5. Atingir sunset_timestamp faz BN254 falhar fechado com REJECTED_DEPRECATED_PROOF_SCHEME.
    assert relayer.verify_bundle(bn_bundle, sunset) == (False, REJECTED_DEPRECATED_PROOF_SCHEME)

    # 6. Fase 4: registra BLS12-381 e PQ STARK ao lado de BN254, migra modelo e deprecia BN254.
    relayer.register_policy(
        ProofSchemePolicy(
            scheme_id=ProofSchemeId.BLS12_381_GROTH16,
            status=ProofSchemeStatus.ACTIVE,
            sunset_timestamp=0,
            requires_tee_co_attestation=True,
        )
    )
    relayer.register_policy(
        ProofSchemePolicy(
            scheme_id=ProofSchemeId.PQ_STARK_HASH,
            status=ProofSchemeStatus.ACTIVE,
            sunset_timestamp=0,
            requires_tee_co_attestation=True,
        )
    )
    relayer.bind_model("model-v2-bls12", ProofSchemeId.BLS12_381_GROTH16, now)
    relayer.bind_model("model-v3-pq", ProofSchemeId.PQ_STARK_HASH, now)
    relayer.deprecate_scheme(ProofSchemeId.BN254_GROTH16)

    bls_bundle = relayer.emit_bundle(
        model_id="model-v2-bls12",
        scheme_id=ProofSchemeId.BLS12_381_GROTH16,
        image_id_hex="4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d",
        action_digest=action_digest,
        proof_bytes=b"\x22" * 192,
        public_inputs_hex=("01" * 32, "02" * 32),
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
        attestor_id=ATTESTOR_ID,
        issued_at_secs=now,
    )
    pq_bundle = relayer.emit_bundle(
        model_id="model-v3-pq",
        scheme_id=ProofSchemeId.PQ_STARK_HASH,
        image_id_hex="1111111111111111111111111111111111111111111111111111111111111111",
        action_digest=action_digest,
        proof_bytes=b"\x33" * 128,
        public_inputs_hex=("01" * 32, "02" * 32),
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
        attestor_id=ATTESTOR_ID,
        issued_at_secs=now,
    )

    assert relayer.verify_bundle(bls_bundle, now) == (True, APPROVED)
    assert relayer.verify_bundle(pq_bundle, now) == (True, APPROVED)
    assert relayer.verify_bundle(bn_bundle, now) == (False, REJECTED_DEPRECATED_PROOF_SCHEME)
