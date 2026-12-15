import hmac
from collections.abc import Sequence

from . import contract as _contract
from .contract import (
    SIG_ALG_ED25519,
    SIG_ALG_MLDSA65,
    SUPPORTED_SIGNATURE_ALGORITHMS,
    Attestation,
    GateDecision,
    SignedAttestation,
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_trusted_keys(
    trusted_keys: Sequence[bytes] | None,
) -> tuple[list[bytes] | None, str]:
    if (
        trusted_keys is None
        or isinstance(trusted_keys, (bytes, bytearray, str))
        or not isinstance(trusted_keys, Sequence)
    ):
        return None, "trusted_keys inválido"

    keys_list = list(trusted_keys)
    if not keys_list:
        return None, "trusted_keys vazio"

    keys_bytes: list[bytes] = []
    for key in keys_list:
        if not isinstance(key, (bytes, bytearray)) or len(key) == 0:
            return None, "chave confiável inválida em trusted_keys"
        keys_bytes.append(bytes(key))
    return keys_bytes, ""


def _evaluate_structural(att: Attestation) -> GateDecision:
    if not isinstance(att, Attestation):
        return GateDecision(False, "atestação inválida: esperado Attestation")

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
            return GateDecision(False, f"contagem negativa: {field_name}={value}")

    if att.item_count <= 0:
        return GateDecision(False, f"item_count inválido: {att.item_count}")
    if att.falsifier_count < att.item_count:
        return GateDecision(
            False,
            f"falsificadores insuficientes: {att.falsifier_count}/{att.item_count}",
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
    effective = att.counterexamples_survived - att.counterexamples_equivalent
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
        expected_hash = att.compute_digest()
    except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
        return GateDecision(False, f"falha na canonicalização RFC-0002: {exc}")

    if not hmac.compare_digest(att.record_hash, expected_hash):
        return GateDecision(False, "record_hash inválido")

    return GateDecision(True, "ok")


def evaluate_signed(
    envelope: SignedAttestation,
    trusted_keys: Sequence[bytes],
) -> GateDecision:
    """
    Avalia um envelope `SignedAttestation` em modo fail-closed.
    """
    native = _contract._native
    if native is None:
        return GateDecision(False, "kernel nativo indisponível")

    if not isinstance(envelope, SignedAttestation):
        return GateDecision(
            False,
            "envelope SignedAttestation obrigatório; atestação sem assinatura rejeitada",
        )

    keys_bytes, err = _validate_trusted_keys(trusted_keys)
    if keys_bytes is None:
        return GateDecision(False, err)

    if not isinstance(envelope.attestation, Attestation):
        return GateDecision(
            False,
            "campo attestation do envelope inválido: esperado Attestation",
        )

    structural = _evaluate_structural(envelope.attestation)
    if not structural.allowed:
        return structural

    if (
        not isinstance(envelope.algorithm, str)
        or envelope.algorithm.strip().lower() not in SUPPORTED_SIGNATURE_ALGORITHMS
    ):
        return GateDecision(
            False,
            f"algoritmo de assinatura não suportado: {envelope.algorithm!r}",
        )

    if not isinstance(envelope.digest, str) or not envelope.digest.strip():
        return GateDecision(False, "digest BLAKE3 ausente")

    try:
        expected_digest = envelope.attestation.compute_digest()
    except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
        return GateDecision(False, f"erro ao calcular digest BLAKE3 canônico: {exc}")

    if not hmac.compare_digest(envelope.digest, expected_digest):
        return GateDecision(False, "digest BLAKE3 canônico inválido")

    if not isinstance(envelope.public_key, (bytes, bytearray)) or not envelope.public_key:
        return GateDecision(False, "chave pública inválida")

    if not isinstance(envelope.signature, (bytes, bytearray)) or not envelope.signature:
        return GateDecision(False, "assinatura ausente ou inválida")

    public_key = bytes(envelope.public_key)
    signature = bytes(envelope.signature)

    if not any(hmac.compare_digest(public_key, key) for key in keys_bytes):
        return GateDecision(False, "assinante não confiável (chave ausente em trusted_keys)")

    alg = envelope.algorithm.strip().lower()
    try:
        if alg == SIG_ALG_ED25519:
            verified = envelope.attestation.verify_ed25519(public_key, signature, keys_bytes)
        else:
            verified = envelope.attestation.verify_mldsa65(public_key, signature, keys_bytes)
    except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
        return GateDecision(
            False,
            f"erro na verificação de assinatura {envelope.algorithm}: {exc}",
        )

    if not verified:
        return GateDecision(False, f"assinatura {envelope.algorithm} inválida")

    return GateDecision(True, "ok")


def evaluate(
    att: SignedAttestation | Attestation,
    trusted_keys: Sequence[bytes] | None = None,
    *,
    trusted_ed25519_keys: Sequence[bytes] = (),
    trusted_mldsa65_keys: Sequence[bytes] = (),
    ed25519_public_key: bytes | None = None,
    ed25519_signature: bytes | None = None,
    mldsa65_public_key: bytes | None = None,
    mldsa65_signature: bytes | None = None,
) -> GateDecision:
    """
    Gate principal fail-closed.

    Aceita:
      - `SignedAttestation` com `trusted_keys` não vazio;
      - `Attestation` com assinatura híbrida Ed25519 + ML-DSA-65 contra listas
        separadas `trusted_ed25519_keys` e `trusted_mldsa65_keys`;
      - `Attestation` com assinatura única embutida contra `trusted_keys`.
    """
    if isinstance(att, SignedAttestation):
        if trusted_keys is None:
            return GateDecision(
                False,
                "trusted_keys obrigatório para avaliar SignedAttestation",
            )
        return evaluate_signed(att, trusted_keys)

    if not isinstance(att, Attestation):
        return GateDecision(
            False,
            "entrada inválida: esperado Attestation ou SignedAttestation",
        )

    native = _contract._native
    if native is None:
        return GateDecision(False, "kernel nativo indisponível")

    structural = _evaluate_structural(att)
    if not structural.allowed:
        return structural

    hybrid_mode = bool(
        trusted_ed25519_keys
        or trusted_mldsa65_keys
        or ed25519_public_key is not None
        or ed25519_signature is not None
        or mldsa65_public_key is not None
        or mldsa65_signature is not None
        or att.ed25519_public_key is not None
        or att.ed25519_signature is not None
        or att.mldsa65_public_key is not None
        or att.mldsa65_signature is not None
    )

    if hybrid_mode:
        ed_keys_bytes, ed_err = _validate_trusted_keys(trusted_ed25519_keys)
        if ed_keys_bytes is None:
            return GateDecision(False, f"chaves confiáveis Ed25519 inválidas: {ed_err}")
        pq_keys_bytes, pq_err = _validate_trusted_keys(trusted_mldsa65_keys)
        if pq_keys_bytes is None:
            return GateDecision(False, f"chaves confiáveis ML-DSA-65 inválidas: {pq_err}")

        ed_pk = ed25519_public_key if ed25519_public_key is not None else att.ed25519_public_key
        ed_sig = ed25519_signature if ed25519_signature is not None else att.ed25519_signature
        pq_pk = mldsa65_public_key if mldsa65_public_key is not None else att.mldsa65_public_key
        pq_sig = mldsa65_signature if mldsa65_signature is not None else att.mldsa65_signature

        if not isinstance(ed_pk, (bytes, bytearray)) or not ed_pk:
            return GateDecision(False, "chave pública Ed25519 ausente")
        if not isinstance(ed_sig, (bytes, bytearray)) or not ed_sig:
            return GateDecision(False, "assinatura Ed25519 ausente")
        if not isinstance(pq_pk, (bytes, bytearray)) or not pq_pk:
            return GateDecision(False, "chave pública ML-DSA-65 ausente")
        if not isinstance(pq_sig, (bytes, bytearray)) or not pq_sig:
            return GateDecision(False, "assinatura ML-DSA-65 ausente")

        try:
            ed_ok = att.verify_ed25519(bytes(ed_pk), bytes(ed_sig), ed_keys_bytes)
        except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
            return GateDecision(False, f"erro na verificação de assinatura Ed25519: {exc}")
        if not ed_ok:
            return GateDecision(False, "assinatura Ed25519 inválida ou chave não confiável")

        try:
            pq_ok = att.verify_mldsa65(bytes(pq_pk), bytes(pq_sig), pq_keys_bytes)
        except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
            return GateDecision(False, f"erro na verificação de assinatura ML-DSA-65: {exc}")
        if not pq_ok:
            return GateDecision(False, "assinatura ML-DSA-65 inválida ou chave não confiável")
        return GateDecision(True, "ok")

    keys_bytes, err = _validate_trusted_keys(trusted_keys)
    if keys_bytes is None:
        return GateDecision(False, err)

    if not isinstance(att.signature_algorithm, str) or not att.signature_algorithm.strip():
        return GateDecision(False, "assinatura ausente: signature_algorithm vazio")

    alg = att.signature_algorithm.strip().lower()
    if alg not in SUPPORTED_SIGNATURE_ALGORITHMS:
        return GateDecision(
            False, f"algoritmo de assinatura desconhecido: {att.signature_algorithm}"
        )

    if not isinstance(att.signer_public_key, (bytes, bytearray)) or len(att.signer_public_key) == 0:
        return GateDecision(False, "signer_public_key ausente ou inválido")

    if not isinstance(att.signature, (bytes, bytearray)) or len(att.signature) == 0:
        return GateDecision(False, "signature ausente ou inválida")

    try:
        signing_msg = att.signing_message()
        public_key = bytes(att.signer_public_key)
        signature = bytes(att.signature)
        if alg in (SIG_ALG_MLDSA65, "mldsa65"):
            verified = native.verify_mldsa65(public_key, signing_msg, signature, keys_bytes)
        else:
            verified = native.verify_ed25519(public_key, signing_msg, signature, keys_bytes)
    except (OverflowError, RuntimeError, TypeError, ValueError) as exc:
        return GateDecision(False, f"erro na verificação de assinatura: {exc}")

    if not verified:
        return GateDecision(False, "assinatura criptográfica inválida ou chave não confiável")

    return GateDecision(True, "ok")
