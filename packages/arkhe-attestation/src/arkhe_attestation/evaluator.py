from collections.abc import Sequence
import hmac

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
    Regras fail-closed, idênticas para qualquer domínio.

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
