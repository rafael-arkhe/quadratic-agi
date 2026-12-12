import hmac
from typing import Optional, Sequence

from .contract import Attestation, GateDecision


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def evaluate(
    att: Attestation,
    *,
    trusted_ed25519_keys: Sequence[bytes] = (),
    trusted_mldsa65_keys: Sequence[bytes] = (),
    ed25519_public_key: Optional[bytes] = None,
    ed25519_signature: Optional[bytes] = None,
    mldsa65_public_key: Optional[bytes] = None,
    mldsa65_signature: Optional[bytes] = None,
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
      9. record_hash não vazio e igual ao digest BLAKE3 canônico CBOR (RFC-0002)
     10. assinatura híbrida válida: Ed25519 + ML-DSA-65 verificadas contra listas
         separadas de chaves confiáveis clássicas e pós-quânticas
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

    try:
        att.canonicalize_rfc0002()
        expected_digest = att.compute_digest()
    except (ValueError, TypeError, OverflowError) as exc:
        return GateDecision(False, f"falha na canonicalização RFC-0002: {exc}")

    if not hmac.compare_digest(att.record_hash, expected_digest):
        return GateDecision(False, "record_hash inválido")

    if not trusted_ed25519_keys:
        return GateDecision(False, "chaves confiáveis Ed25519 ausentes")
    if not trusted_mldsa65_keys:
        return GateDecision(False, "chaves confiáveis ML-DSA-65 ausentes")

    ed_pk = (
        ed25519_public_key
        if ed25519_public_key is not None
        else att.ed25519_public_key
    )
    ed_sig = (
        ed25519_signature
        if ed25519_signature is not None
        else att.ed25519_signature
    )
    pq_pk = (
        mldsa65_public_key
        if mldsa65_public_key is not None
        else att.mldsa65_public_key
    )
    pq_sig = (
        mldsa65_signature
        if mldsa65_signature is not None
        else att.mldsa65_signature
    )

    if not isinstance(ed_pk, bytes) or not ed_pk:
        return GateDecision(False, "chave pública Ed25519 ausente")
    if not isinstance(ed_sig, bytes) or not ed_sig:
        return GateDecision(False, "assinatura Ed25519 ausente")
    if not isinstance(pq_pk, bytes) or not pq_pk:
        return GateDecision(False, "chave pública ML-DSA-65 ausente")
    if not isinstance(pq_sig, bytes) or not pq_sig:
        return GateDecision(False, "assinatura ML-DSA-65 ausente")

    if not att.verify_ed25519(ed_pk, ed_sig, trusted_ed25519_keys):
        return GateDecision(
            False, "assinatura Ed25519 inválida ou chave não confiável"
        )
    if not att.verify_mldsa65(pq_pk, pq_sig, trusted_mldsa65_keys):
        return GateDecision(
            False, "assinatura ML-DSA-65 inválida ou chave não confiável"
        )

    return GateDecision(True, "ok")
