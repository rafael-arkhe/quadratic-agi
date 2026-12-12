import hmac
from typing import Optional, Sequence, Union

from . import _native
from .contract import (
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_ALGORITHM_MLDSA65,
    Attestation,
    GateDecision,
    SignedAttestation,
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_attestation_rules(att: Attestation) -> Optional[GateDecision]:
    """
    Valida todas as regras determinísticas de contagem e campos de payload.
    Retorna `GateDecision(False, ...)` em caso de violação ou `None` se válido.
    """
    count_fields = (
        ("item_count", att.item_count),
        ("falsifier_count", att.falsifier_count),
        ("counterexamples_executed", att.counterexamples_executed),
        ("counterexamples_survived", att.counterexamples_survived),
        ("counterexamples_equivalent", att.counterexamples_equivalent),
    )
    for field_name, value in count_fields:
        if not _is_strict_int(value):
            return GateDecision(False, f"campo inteiro inválido: {field_name}")
        if value < 0:
            return GateDecision(
                False, f"contagem negativa: {field_name}={value}"
            )

    if att.item_count <= 0:
        return GateDecision(False, f"item_count inválido: {att.item_count}")
    if att.falsifier_count < att.item_count:
        return GateDecision(
            False,
            f"falsificadores insuficientes: "
            f"{att.falsifier_count}/{att.item_count}",
        )
    if att.counterexamples_executed <= 0:
        return GateDecision(False, "nenhum contraexemplo executado")
    if att.counterexamples_survived > att.counterexamples_executed:
        return GateDecision(
            False,
            f"dados inválidos: survived={att.counterexamples_survived} "
            f"> executed={att.counterexamples_executed}",
        )
    if att.counterexamples_equivalent > att.counterexamples_survived:
        return GateDecision(
            False,
            f"dados inválidos: equivalent={att.counterexamples_equivalent} "
            f"> survived={att.counterexamples_survived}",
        )
    effective = (
        att.counterexamples_survived - att.counterexamples_equivalent
    )
    if effective > 0:
        return GateDecision(False, f"contraexemplos sobreviventes: {effective}")
    if att.status != "verified":
        return GateDecision(False, f"estado não verificado: {att.status}")
    if not isinstance(att.name, str) or not att.name.strip():
        return GateDecision(False, "name vazio")
    if not isinstance(att.artifact_hash, str) or not att.artifact_hash.strip():
        return GateDecision(False, "hash do artefacto vazio")
    if not isinstance(att.tree_commit, str) or not att.tree_commit.strip():
        return GateDecision(False, "tree_commit vazio")
    return None


def evaluate_signed(
    envelope: SignedAttestation,
    trusted_keys: Sequence[bytes],
) -> GateDecision:
    """
    Avalia um `SignedAttestation` em modo fail-closed contra `trusted_keys`.

      1. envelope é `SignedAttestation` válido e `trusted_keys` é não vazio
      2. todas as regras de contagem, status == "verified" e strings não vazias
      3. `digest_blake3` e `record_hash` (quando presente) coincidem com `attestation.compute_digest()`
      4. assinatura ML-DSA-65 ou Ed25519 válida via `_native` contra `trusted_keys`
    """
    if not isinstance(envelope, SignedAttestation):
        return GateDecision(
            False,
            "assinatura criptográfica obrigatória; forneça um SignedAttestation",
        )
    if not isinstance(envelope.attestation, Attestation):
        return GateDecision(False, "attestation inválida no envelope")
    if trusted_keys is None or isinstance(trusted_keys, (bytes, bytearray, str)):
        return GateDecision(False, "trusted_keys obrigatório")
    try:
        trusted_list = list(trusted_keys)
    except TypeError:
        return GateDecision(False, "trusted_keys inválido")
    if not trusted_list or any(
        not isinstance(key, bytes) or len(key) == 0 for key in trusted_list
    ):
        return GateDecision(False, "trusted_keys vazio ou inválido")

    att = envelope.attestation
    rule_violation = _validate_attestation_rules(att)
    if rule_violation is not None:
        return rule_violation

    expected_digest = att.compute_digest()
    if (
        not isinstance(envelope.digest_blake3, str)
        or not envelope.digest_blake3.strip()
        or not hmac.compare_digest(envelope.digest_blake3, expected_digest)
    ):
        return GateDecision(False, "digest_blake3 divergente do payload")

    if att.record_hash is not None:
        if (
            not isinstance(att.record_hash, str)
            or not att.record_hash.strip()
            or not hmac.compare_digest(att.record_hash, expected_digest)
        ):
            return GateDecision(
                False,
                "record_hash divergente do digest BLAKE3 canônico",
            )

    if (
        not isinstance(envelope.signer_public_key, bytes)
        or len(envelope.signer_public_key) == 0
    ):
        return GateDecision(False, "signer_public_key inválido")
    if not isinstance(envelope.signature, bytes) or len(envelope.signature) == 0:
        return GateDecision(False, "signature inválida")

    signing_message = att.signing_message()
    if envelope.signature_algorithm == SIGNATURE_ALGORITHM_MLDSA65:
        verified = _native.verify_mldsa65(
            envelope.signer_public_key,
            signing_message,
            envelope.signature,
            trusted_list,
        )
    elif envelope.signature_algorithm == SIGNATURE_ALGORITHM_ED25519:
        verified = _native.verify_ed25519(
            envelope.signer_public_key,
            signing_message,
            envelope.signature,
            trusted_list,
        )
    else:
        return GateDecision(
            False,
            f"algoritmo de assinatura não suportado: {envelope.signature_algorithm}",
        )

    if not verified:
        return GateDecision(
            False,
            "assinatura criptográfica inválida ou chave fora da raiz de confiança",
        )
    return GateDecision(True, "ok")


def evaluate(
    att: Union[SignedAttestation, Attestation],
    trusted_keys: Optional[Sequence[bytes]] = None,
) -> GateDecision:
    """
    Gate principal fail-closed.

    Aceita apenas `SignedAttestation` acompanhado de `trusted_keys` não vazio.
    Qualquer `Attestation` sem envelope assinado é rejeitada em modo fail-closed.
    """
    if isinstance(att, SignedAttestation):
        if trusted_keys is None:
            return GateDecision(
                False,
                "trusted_keys obrigatório para avaliar SignedAttestation",
            )
        return evaluate_signed(att, trusted_keys)
    return GateDecision(
        False,
        "assinatura criptográfica obrigatória; migre para SignedAttestation e evaluate_signed",
    )
