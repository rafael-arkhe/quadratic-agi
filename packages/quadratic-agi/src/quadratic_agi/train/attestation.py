import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any

from arkhe_attestation import (
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_ALGORITHM_MLDSA65,
    Attestation,
    GateDecision,
    SignedAttestation,
    evaluate,
)

from ..policy import EnvKeyProvider, KeyProvider, VerificationPolicy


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
        record_hash: str | None = None,
        signature_algorithm: str | None = None,
        signer_public_key: bytes | None = None,
        signature: bytes | None = None,
        ed25519_public_key: bytes | None = None,
        ed25519_signature: bytes | None = None,
        mldsa65_public_key: bytes | None = None,
        mldsa65_signature: bytes | None = None,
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

    def to_signed_mldsa65(self, secret_key: bytes, public_key: bytes) -> SignedAttestation:
        return SignedAttestation.sign_mldsa65(self, secret_key, public_key)

    def to_signed_ed25519(self, secret_key: bytes, public_key: bytes) -> SignedAttestation:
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
    att: VerifierAttestation | SignedAttestation,
    trusted_keys: Sequence[bytes] | None = None,
    *,
    trusted_ed25519_keys: Sequence[bytes] = (),
    trusted_mldsa65_keys: Sequence[bytes] = (),
    ed25519_public_key: bytes | None = None,
    ed25519_signature: bytes | None = None,
    mldsa65_public_key: bytes | None = None,
    mldsa65_signature: bytes | None = None,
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
    signed_att: VerifierAttestation | SignedAttestation,
    trusted_keys: Sequence[bytes] | None = None,
    *,
    trusted_ed25519_keys: Sequence[bytes] = (),
    trusted_mldsa65_keys: Sequence[bytes] = (),
    ed25519_public_key: bytes | None = None,
    ed25519_signature: bytes | None = None,
    mldsa65_public_key: bytes | None = None,
    mldsa65_signature: bytes | None = None,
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
    summary: dict[str, Any],
    *,
    secret_key: bytes,
    public_key: bytes,
    trusted_keys: Sequence[bytes] | None = None,
    key_provider: KeyProvider | None = None,
    policy: VerificationPolicy | None = None,
    name: str = "quadratic-rlvr-checkpoint",
    tree_commit: str = "0" * 40,
) -> tuple[VerifierAttestation, GateDecision]:
    """Cria, assina com ML-DSA-65 e valida via `evaluate_verifier` uma atestação de avaliação.

    Consulta `VerificationPolicy` (padrão `VerificationPolicy.strict()`) e `KeyProvider`
    sem auto-confiar em `[public_key]`, registrando sempre `mutants_survived = failed`.
    """
    active_policy = policy if policy is not None else VerificationPolicy.strict()

    canonical_payload = json.dumps(
        summary, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    artifact_hash = hashlib.sha256(canonical_payload).hexdigest()

    raw_episodes = summary.get("episodes", 0)
    episodes = int(raw_episodes) if not isinstance(raw_episodes, bool) else 0
    raw_passed = summary.get("solved_episodes", 0)
    passed = int(raw_passed) if not isinstance(raw_passed, bool) else 0

    if episodes <= 0:
        executed = 0
        failed = 0
    else:
        executed = episodes
        failed = max(0, episodes - max(0, passed))

    summary_verified = bool(summary.get("verified", True))
    if episodes <= 0 or passed < 0 or passed > episodes:
        status = "failed"
    elif active_policy.require_all_episodes_passed:
        status = (
            "verified" if (failed == 0 and passed == episodes and summary_verified) else "failed"
        )
    else:
        status = "verified" if (passed > 0 and summary_verified) else "failed"

    base = VerifierAttestation.from_domain(
        name=name,
        invariant_count=executed,
        falsifier_count=executed,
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

    resolved_keys: list[bytes] = []
    if trusted_keys is not None:
        resolved_keys.extend(trusted_keys)
    effective_provider = (
        key_provider
        if key_provider is not None
        else (EnvKeyProvider() if trusted_keys is None else None)
    )
    if effective_provider is not None:
        resolved_keys.extend(effective_provider.get_trusted_mldsa65_keys())

    if episodes <= 0:
        return signed, GateDecision(False, f"episódios inválidos: episodes={episodes}")
    if passed < 0 or passed > episodes:
        return signed, GateDecision(
            False,
            f"contagem de episódios inconsistente: solved_episodes={passed}, episodes={episodes}",
        )
    if active_policy.require_all_episodes_passed and failed > 0:
        return signed, GateDecision(
            False, f"execução rejeitada com episódios falhos: failed={failed}/{episodes}"
        )
    if active_policy.require_explicit_trusted_keys and not resolved_keys:
        return signed, GateDecision(
            False,
            "chaves confiáveis explícitas ausentes (trusted_keys ou KeyProvider obrigatório)",
        )

    decision = evaluate_verifier(signed, trusted_keys=resolved_keys)
    return signed, decision
