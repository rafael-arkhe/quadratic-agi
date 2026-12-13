from dataclasses import dataclass, replace
import hashlib
import json
from typing import Any, Dict, Optional, Sequence, Tuple, Union

from arkhe_attestation import (
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_ALGORITHM_MLDSA65,
    Attestation,
    GateDecision,
    SignedAttestation,
    evaluate,
)


@dataclass(frozen=True)
class VerifierAttestation(Attestation):
    @classmethod
    def from_domain(
        cls,
        name,
        invariant_count,
        falsifier_count,
        status,
        verifier_hash,
        tree_commit,
        mutants_executed=0,
        mutants_survived=0,
        mutants_equivalent=0,
        record_hash: Optional[str] = None,
        signature_algorithm: Optional[str] = None,
        signer_public_key: Optional[bytes] = None,
        signature: Optional[bytes] = None,
        ed25519_public_key: Optional[bytes] = None,
        ed25519_signature: Optional[bytes] = None,
        mldsa65_public_key: Optional[bytes] = None,
        mldsa65_signature: Optional[bytes] = None,
    ):
        return cls(
            name=name,
            item_count=invariant_count,
            falsifier_count=falsifier_count,
            status=status,
            artifact_hash=verifier_hash,
            tree_commit=tree_commit,
            counterexamples_executed=mutants_executed,
            counterexamples_survived=mutants_survived,
            counterexamples_equivalent=mutants_equivalent,
            record_hash=record_hash,
            signature_algorithm=signature_algorithm,
            signer_public_key=signer_public_key,
            signature=signature,
            ed25519_public_key=ed25519_public_key,
            ed25519_signature=ed25519_signature,
            mldsa65_public_key=mldsa65_public_key,
            mldsa65_signature=mldsa65_signature,
        )

    def to_signed_mldsa65(
        self, secret_key: bytes, public_key: bytes
    ) -> SignedAttestation:
        return SignedAttestation.sign_mldsa65(self, secret_key, public_key)

    def to_signed_ed25519(
        self, secret_key: bytes, public_key: bytes
    ) -> SignedAttestation:
        return SignedAttestation.sign_ed25519(self, secret_key, public_key)


def sign_verifier_attestation(
    att: VerifierAttestation,
    secret_key: bytes,
    public_key: bytes,
    algorithm: str = SIGNATURE_ALGORITHM_MLDSA65,
) -> SignedAttestation:
    if algorithm == SIGNATURE_ALGORITHM_MLDSA65:
        return SignedAttestation.sign_mldsa65(att, secret_key, public_key)
    if algorithm == SIGNATURE_ALGORITHM_ED25519:
        return SignedAttestation.sign_ed25519(att, secret_key, public_key)
    raise ValueError(f"algoritmo de assinatura não suportado: {algorithm}")


def evaluate_verifier(
    att: Union[VerifierAttestation, SignedAttestation],
    trusted_keys: Optional[Sequence[bytes]] = None,
    *,
    trusted_ed25519_keys: Sequence[bytes] = (),
    trusted_mldsa65_keys: Sequence[bytes] = (),
    ed25519_public_key: Optional[bytes] = None,
    ed25519_signature: Optional[bytes] = None,
    mldsa65_public_key: Optional[bytes] = None,
    mldsa65_signature: Optional[bytes] = None,
) -> GateDecision:
    return evaluate(
        att,
        trusted_keys=trusted_keys,
        trusted_ed25519_keys=trusted_ed25519_keys,
        trusted_mldsa65_keys=trusted_mldsa65_keys,
        ed25519_public_key=ed25519_public_key,
        ed25519_signature=ed25519_signature,
        mldsa65_public_key=mldsa65_public_key,
        mldsa65_signature=mldsa65_signature,
    )


def attest_checkpoint_evaluation(
    name: str,
    eval_results: dict,
    checkpoint_hash: str,
    tree_commit: str,
    secret_key: bytes,
    public_key: bytes,
    algorithm: str = SIGNATURE_ALGORITHM_MLDSA65,
) -> SignedAttestation:
    """Cria e assina uma atestação criptográfica para avaliação de checkpoint treinado."""
    total = int(eval_results.get("total", 0))
    failed = int(eval_results.get("failed", 0))
    passed = int(eval_results.get("passed", max(0, total - failed)))
    per_kind = eval_results.get("per_kind_accuracy") or {}
    invariant_count = max(1, len(per_kind)) if per_kind else max(1, total)
    falsifier_count = max(invariant_count, total)
    status = "verified" if total > 0 and failed == 0 and passed == total else "failed"

    from dataclasses import replace

    base = VerifierAttestation.from_domain(
        name=name,
        invariant_count=invariant_count,
        falsifier_count=falsifier_count,
        status=status,
        verifier_hash=checkpoint_hash,
        tree_commit=tree_commit,
        mutants_executed=total,
        mutants_survived=failed,
        mutants_equivalent=0,
    )
    base_with_hash = replace(base, record_hash=base.compute_record_hash())
    return sign_verifier_attestation(
        base_with_hash,
        secret_key=secret_key,
        public_key=public_key,
        algorithm=algorithm,
    )


def verify_checkpoint_attestation(
    signed_att: Union[VerifierAttestation, SignedAttestation],
    trusted_keys: Optional[Sequence[bytes]] = None,
    *,
    trusted_ed25519_keys: Sequence[bytes] = (),
    trusted_mldsa65_keys: Sequence[bytes] = (),
    ed25519_public_key: Optional[bytes] = None,
    ed25519_signature: Optional[bytes] = None,
    mldsa65_public_key: Optional[bytes] = None,
    mldsa65_signature: Optional[bytes] = None,
) -> GateDecision:
    """Valida a atestação de checkpoint em modo fail-closed via evaluate_verifier."""
    return evaluate_verifier(
        signed_att,
        trusted_keys=trusted_keys,
        trusted_ed25519_keys=trusted_ed25519_keys,
        trusted_mldsa65_keys=trusted_mldsa65_keys,
        ed25519_public_key=ed25519_public_key,
        ed25519_signature=ed25519_signature,
        mldsa65_public_key=mldsa65_public_key,
        mldsa65_signature=mldsa65_signature,
    )


def attest_evaluation_summary(
    summary: Dict[str, Any],
    *,
    secret_key: bytes,
    public_key: bytes,
    trusted_keys: Optional[Sequence[bytes]] = None,
    name: str = "quadratic-rlvr-checkpoint",
    tree_commit: str = "0" * 40,
) -> Tuple[VerifierAttestation, GateDecision]:
    """Cria, assina com ML-DSA-65 e valida via `evaluate_verifier` uma atestação de avaliação."""
    canonical_payload = json.dumps(
        summary, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    artifact_hash = hashlib.sha256(canonical_payload).hexdigest()

    episodes = int(summary.get("episodes", 0))
    passed = int(summary.get("solved_episodes", 0))
    executed = max(0, episodes)
    failed = max(0, episodes - passed) if episodes > 0 else 0
    invariant_count = max(1, executed)
    falsifier_count = max(invariant_count, executed)
    status = "verified" if episodes > 0 and failed == 0 and passed == episodes else "failed"

    base = VerifierAttestation.from_domain(
        name=name,
        invariant_count=invariant_count,
        falsifier_count=falsifier_count,
        status=status,
        verifier_hash=artifact_hash,
        tree_commit=tree_commit,
        mutants_executed=executed,
        mutants_survived=failed,
        mutants_equivalent=0,
    )
    signed = replace(
        base,
        record_hash=base.compute_record_hash(),
        signature_algorithm=SIGNATURE_ALGORITHM_MLDSA65,
        signer_public_key=public_key,
        signature=base.sign_mldsa65(secret_key),
    )
    decision = evaluate_verifier(signed, trusted_keys=trusted_keys)
    return signed, decision
