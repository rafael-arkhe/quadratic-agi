"""Assinatura e verificação ECDSA secp256k1 (Stage 0 / S1) compatível com `ECDSAVerifier.sol`.

Garante normalização estrita de `s` na metade inferior da ordem da curva secp256k1
(`1 <= s <= SECP256K1_N // 2`) e `v` em `{27, 28}`, serializando exatamente
`r (32 bytes) || s (32 bytes) || v (1 byte)`.
"""

from __future__ import annotations

from eth_keys import keys
from eth_keys.exceptions import BadSignature

from .abi import ReasonCodes, hex_to_bytes

SECP256K1_N: int = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
)
SECP256K1_HALF_N: int = SECP256K1_N // 2


def derive_signer_address(private_key: bytes | str) -> bytes:
    """Deriva o endereço canônico de 20 bytes correspondente à chave privada secp256k1."""
    pk_bytes = hex_to_bytes(private_key, expected_len=32)
    pk = keys.PrivateKey(pk_bytes)
    return bytes(pk.public_key.to_canonical_address())


def normalize_low_s(r: int, s: int, v_raw: int) -> tuple[int, int, int]:
    """Normaliza `(r, s, v_raw)` para `s <= SECP256K1_HALF_N` e `v in {27, 28}`."""
    if v_raw in (27, 28):
        v_parity = v_raw - 27
    elif v_raw in (0, 1):
        v_parity = v_raw
    else:
        raise ValueError(f"Valor de recuperação v inválido: {v_raw}")

    if r <= 0 or r >= SECP256K1_N:
        raise ValueError("Componente r fora da ordem secp256k1")
    if s <= 0 or s >= SECP256K1_N:
        raise ValueError("Componente s fora da ordem secp256k1")

    if s > SECP256K1_HALF_N:
        s = SECP256K1_N - s
        v_parity ^= 1

    return r, s, 27 + v_parity


def sign_digest_low_s(private_key: bytes | str, message_hash: bytes | str) -> bytes:
    """Assina um digest de 32 bytes com normalização estrita low-s e `v in {27, 28}`."""
    pk_bytes = hex_to_bytes(private_key, expected_len=32)
    digest = hex_to_bytes(message_hash, expected_len=32)

    pk = keys.PrivateKey(pk_bytes)
    sig = pk.sign_msg_hash(digest)
    r, s, v = normalize_low_s(sig.r, sig.s, sig.v)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


def make_high_s_malleable(signature: bytes) -> bytes:
    """Constrói a assinatura maleável equivalente na metade superior (`high-s`) para testes."""
    if len(signature) != 65:
        raise ValueError(f"Assinatura deve ter 65 bytes, obtido {len(signature)}")
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    v = signature[64]
    if v not in (27, 28):
        raise ValueError(f"v deve estar em {{27, 28}}, obtido {v}")

    high_s = SECP256K1_N - s
    flipped_v = 28 if v == 27 else 27
    return r.to_bytes(32, "big") + high_s.to_bytes(32, "big") + bytes([flipped_v])


def verify_ecdsa_signature(
    message_hash: bytes | str,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: bytes | str = ReasonCodes.SCHEME_ECDSA_SECP256K1,
) -> tuple[bool, bytes]:
    """Verifica assinatura conforme `ECDSAVerifier.sol` (low-s estrito e `v in {27, 28}`)."""
    digest = hex_to_bytes(message_hash, expected_len=32)
    scheme = hex_to_bytes(signature_scheme, expected_len=32)

    if scheme != ReasonCodes.SCHEME_ECDSA_SECP256K1:
        return False, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME

    if len(pubkey) != 20 or pubkey == b"\x00" * 20:
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    if len(signature) != 65:
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    v = signature[64]
    if v not in (27, 28):
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    if r == 0 or r >= SECP256K1_N or s == 0 or s > SECP256K1_HALF_N:
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    try:
        eth_sig = keys.Signature(vrs=(v - 27, r, s))
        recovered_pk = eth_sig.recover_public_key_from_msg_hash(digest)
    except (BadSignature, ValueError):
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    if bytes(recovered_pk.to_canonical_address()) != pubkey:
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    return True, ReasonCodes.APPROVED
