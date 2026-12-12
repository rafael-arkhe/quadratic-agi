import hmac
from typing import Optional, Sequence

from .contract import Attestation, GateDecision


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def evaluate(
    att: Attestation,
    trusted_keys: Optional[Sequence[bytes]] = None,
) -> GateDecision:
    """
    Regras fail-closed, idênticas para qualquer domínio.

      1. contagens inteiras estritas (sem bool) e não negativas
      2. item_count > 0 e falsifier_count >= item_count
      3. counterexamples_executed > 0
      4. counterexamples_survived <= counterexamples_executed
      5. counterexamples_equivalent <= counterexamples_survived
      6. effective_survivors == 0
      7. status == "verified"
      8. name, artifact_hash e tree_commit não vazios após strip()
      9. record_hash não vazio e igual ao digest CBOR canônico BLAKE3 nativo
     10. trusted_keys não vazio e assinatura Ed25519 ou FIPS 204 ML-DSA-65 válida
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
        return GateDecision(False, "hash do artefato vazio")
    if not isinstance(att.tree_commit, str) or not att.tree_commit.strip():
        return GateDecision(False, "tree_commit vazio")
    if not isinstance(att.record_hash, str) or not att.record_hash.strip():
        return GateDecision(False, "record_hash vazio")

    expected_digest = att.compute_digest()
    if not hmac.compare_digest(att.record_hash, expected_digest):
        return GateDecision(False, "record_hash inválido")

    if (
        trusted_keys is None
        or isinstance(trusted_keys, (bytes, bytearray, str))
        or len(trusted_keys) == 0
    ):
        return GateDecision(False, "trusted_keys vazio")
    if not all(isinstance(k, bytes) and len(k) > 0 for k in trusted_keys):
        return GateDecision(False, "trusted_keys contém chave inválida")

    if not isinstance(att.signature_algorithm, str) or not att.signature_algorithm.strip():
        return GateDecision(False, "assinatura ausente: signature_algorithm vazio")
    if not isinstance(att.public_key, bytes) or len(att.public_key) == 0:
        return GateDecision(False, "assinatura ausente: public_key vazio")
    if not isinstance(att.signature, bytes) or len(att.signature) == 0:
        return GateDecision(False, "assinatura ausente: signature vazio")

    algorithm = att.signature_algorithm.strip().lower()
    if algorithm == "ed25519":
        verified = att.verify_ed25519(att.public_key, att.signature, trusted_keys)
    elif algorithm in ("ml-dsa-65", "mldsa65"):
        verified = att.verify_mldsa65(att.public_key, att.signature, trusted_keys)
    else:
        return GateDecision(
            False,
            f"algoritmo de assinatura não suportado: {att.signature_algorithm}",
        )

    if not verified:
        return GateDecision(False, "assinatura inválida ou chave não confiável")

    return GateDecision(True, "ok")
