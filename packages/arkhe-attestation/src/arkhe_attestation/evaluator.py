from collections.abc import Sequence
import hmac
from typing import Sequence
import warnings

from . import contract as _contract
from .contract import (
    Attestation,
    GateDecision,
    SIG_ALG_ED25519,
    SIG_ALG_MLDSA65,
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def evaluate(
    att: Attestation,
    trusted_keys: Sequence[bytes],
) -> GateDecision:
    """
    Regras estruturais fail-closed, idênticas para qualquer domínio.

      1. kernel nativo `_native` disponível
      2. trusted_keys não vazio e contendo apenas chaves válidas em bytes
      3. contagens inteiras estritas (sem bool) e não negativas
      4. item_count > 0 e falsifier_count >= item_count
      5. counterexamples_executed > 0
      6. counterexamples_survived <= counterexamples_executed
      7. counterexamples_equivalent <= counterexamples_survived
      8. effective_survivors == 0
      9. status == "verified"
     10. name, artifact_hash e tree_commit não vazios após strip()
     11. record_hash não vazio e igual a compute_digest() em tempo constante
     12. assinatura criptográfica ML-DSA-65 ou Ed25519 válida via `_native`
         com `signer_public_key` presente em `trusted_keys`
    """
    native = _contract._native
    if native is None:
        return GateDecision(False, "kernel nativo indisponível")

    if (
        trusted_keys is None
        or isinstance(trusted_keys, (bytes, bytearray, str))
        or not isinstance(trusted_keys, Sequence)
    ):
        return GateDecision(False, "trusted_keys inválido")

    keys_list = list(trusted_keys)
    if not keys_list:
        return GateDecision(False, "trusted_keys vazio")

    keys_bytes: list[bytes] = []
    for key in keys_list:
        if not isinstance(key, (bytes, bytearray)) or len(key) == 0:
            return GateDecision(False, "chave confiável inválida em trusted_keys")
        keys_bytes.append(bytes(key))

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
        return GateDecision(False, "hash do artefato vazio")
    if not isinstance(att.tree_commit, str) or not att.tree_commit.strip():
        return GateDecision(False, "tree_commit vazio")
    if not isinstance(att.record_hash, str) or not att.record_hash.strip():
        return GateDecision(False, "record_hash vazio")

    try:
        expected_hash = att.compute_digest()
    except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
        return GateDecision(False, f"erro ao calcular digest canônico: {exc}")

    if not hmac.compare_digest(att.record_hash, expected_hash):
        return GateDecision(False, "record_hash inválido")

    if not isinstance(att.signature_algorithm, str) or not att.signature_algorithm.strip():
        return GateDecision(False, "assinatura ausente: signature_algorithm vazio")

    alg = att.signature_algorithm
    if alg not in (SIG_ALG_MLDSA65, SIG_ALG_ED25519):
        return GateDecision(False, f"algoritmo de assinatura desconhecido: {alg}")

    if not isinstance(att.signer_public_key, (bytes, bytearray)) or len(att.signer_public_key) == 0:
        return GateDecision(False, "signer_public_key ausente ou inválido")

    if not isinstance(att.signature, (bytes, bytearray)) or len(att.signature) == 0:
        return GateDecision(False, "signature ausente ou inválida")

    try:
        signing_msg = att.signing_message()
        public_key = bytes(att.signer_public_key)
        signature = bytes(att.signature)
        if alg == SIG_ALG_MLDSA65:
            verified = native.verify_mldsa65(
                public_key, signing_msg, signature, keys_bytes
            )
        else:
            verified = native.verify_ed25519(
                public_key, signing_msg, signature, keys_bytes
            )
    except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
        return GateDecision(False, f"erro na verificação de assinatura: {exc}")

    if not verified:
        return GateDecision(
            False, "assinatura criptográfica inválida ou chave não confiável"
        )

    return GateDecision(True, "ok")


def evaluate(att: Attestation) -> GateDecision:
    """
    Avalia apenas as regras estruturais de uma `Attestation` sem assinatura.

    .. deprecated::
        Obsoleto para release gating porque valida apenas o hash SHA-256
        não autenticado (`record_hash`). Para gating em produção, encapsule
        a `Attestation` em um `SignedAttestation` (assinado com Ed25519 ou
        ML-DSA-65 via `SignedAttestation.sign()`) e valide com
        `evaluate_signed(envelope, trusted_keys)`.
    """
    warnings.warn(
        "evaluate() sem assinatura está obsoleto para release gating; "
        "migre para evaluate_signed(envelope, trusted_keys).",
        DeprecationWarning,
        stacklevel=2,
    )
    return _evaluate_structural(att)


def evaluate_signed(
    envelope: SignedAttestation,
    trusted_keys: Sequence[bytes],
) -> GateDecision:
    """
    Avalia um envelope `SignedAttestation` em modo fail-closed.

    Passos:
      1. Garante que `envelope` é uma instância de `SignedAttestation`.
      2. Garante que `trusted_keys` não está vazio e contém chaves válidas.
      3. Executa todas as verificações estruturais na `Attestation`.
      4. Valida o algoritmo de assinatura (`ed25519` ou `mldsa65`).
      5. Valida o digest BLAKE3 canônico via `Attestation.compute_digest()`.
      6. Verifica a assinatura criptográfica nativa (`verify_ed25519` ou
         `verify_mldsa65`) contra `trusted_keys`.
    """
    if not isinstance(envelope, SignedAttestation):
        return GateDecision(
            False,
            "envelope SignedAttestation obrigatório; atestação sem assinatura rejeitada",
        )

    if trusted_keys is None or isinstance(trusted_keys, (str, bytes)):
        return GateDecision(False, "trusted_keys inválido")

    trusted_list = list(trusted_keys)
    if not trusted_list or any(
        not isinstance(key, bytes) or not key for key in trusted_list
    ):
        return GateDecision(False, "trusted_keys vazio ou contém chave inválida")

    structural = _evaluate_structural(envelope.attestation)
    if not structural.allowed:
        return structural

    if (
        not isinstance(envelope.algorithm, str)
        or envelope.algorithm not in SUPPORTED_SIGNATURE_ALGORITHMS
    ):
        return GateDecision(
            False,
            f"algoritmo de assinatura não suportado: {envelope.algorithm!r}",
        )

    if not isinstance(envelope.digest, str) or not envelope.digest.strip():
        return GateDecision(False, "digest BLAKE3 ausente")

    expected_digest = envelope.attestation.compute_digest()
    if not hmac.compare_digest(envelope.digest, expected_digest):
        return GateDecision(False, "digest BLAKE3 canônico inválido")

    if not isinstance(envelope.public_key, bytes) or not envelope.public_key:
        return GateDecision(False, "chave pública inválida")

    if not isinstance(envelope.signature, bytes) or not envelope.signature:
        return GateDecision(False, "assinatura ausente ou inválida")

    if not any(
        hmac.compare_digest(envelope.public_key, key) for key in trusted_list
    ):
        return GateDecision(False, "assinante não confiável (chave ausente em trusted_keys)")

    if envelope.algorithm == "ed25519":
        verified = envelope.attestation.verify_ed25519(
            envelope.public_key,
            envelope.signature,
            trusted_list,
        )
    else:
        verified = envelope.attestation.verify_mldsa65(
            envelope.public_key,
            envelope.signature,
            trusted_list,
        )

    if not verified:
        return GateDecision(False, f"assinatura {envelope.algorithm} inválida")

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
