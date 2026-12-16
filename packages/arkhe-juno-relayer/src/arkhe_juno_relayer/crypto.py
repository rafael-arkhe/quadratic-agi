"""Primitivas criptográficas secp256k1 low-`s`, Keccak-256 e MMR para `arkhe-juno-relayer`."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .errors import (
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    RelayerRejectionError,
)

# Parâmetros canônicos da curva secp256k1.
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N >> 1
SECP256K1_N_DIV_2 = SECP256K1_HALF_N
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
COMPACT_SIGNATURE_LENGTH = 64

ZERO_BYTES32_HEX = "0x" + ("00" * 32)

# ---------------------------------------------------------------------------
# Keccak-256 determinístico (Ethereum/Solidity) em Python puro.
# ---------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y]
                )
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Calcula `keccak256(data)` compatível com Ethereum/Solidity e `sha3::Keccak256`."""
    rate = 136  # 1088 bits para Keccak-256
    padded = bytearray(data)
    padded.append(0x01)  # domínio Keccak original (não SHA-3 0x06)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    """Retorna `keccak256(data)` em hexadecimal com prefixo `0x`."""
    return "0x" + keccak256(data).hex()


# Topic0 canônico derivado de `WormGraphReceiptAnchor.sol:L44-L51`.
RECEIPT_ANCHORED_SIGNATURE = "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)"
RECEIPT_ANCHORED_TOPIC0 = keccak256_hex(RECEIPT_ANCHORED_SIGNATURE.encode("utf-8"))


# ---------------------------------------------------------------------------
# MMR determinística compatível com WormGraphReceiptAnchor.sol e ReceiptAnchor.
# ---------------------------------------------------------------------------


def compute_mmr_root(receipt_hashes: Sequence[str]) -> str:
    """Calcula a raiz MMR determinística compatível com `WormGraphReceiptAnchor.sol`."""
    if not receipt_hashes:
        return ZERO_BYTES32_HEX

    peaks: dict[int, bytes] = {}
    max_peak_height = 0

    for leaf_index, receipt_hash in enumerate(receipt_hashes):
        cleaned = receipt_hash.strip().lower()
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        if len(cleaned) == 64:
            try:
                node = bytes.fromhex(cleaned)
            except ValueError:
                node = keccak256(receipt_hash.encode("utf-8"))
        else:
            node = keccak256(receipt_hash.encode("utf-8"))

        height = 0
        idx = leaf_index
        while (idx & 1) == 1:
            left_peak = peaks.pop(height, b"\x00" * 32)
            node = keccak256(left_peak + node)
            idx >>= 1
            height += 1

        peaks[height] = node
        if height > max_peak_height:
            max_peak_height = height

    root: bytes | None = None
    for height in range(max_peak_height, -1, -1):
        peak = peaks.get(height)
        if peak is not None and peak != (b"\x00" * 32):
            root = peak if root is None else keccak256(root + peak)

    return "0x" + (root or (b"\x00" * 32)).hex()


# ---------------------------------------------------------------------------
# Normalização, assinatura e verificação low-s secp256k1.
# ---------------------------------------------------------------------------


def is_low_s(signature: bytes) -> bool:
    """Retorna `True` se `signature` (64 bytes `r || s`) satisfizer `1 <= r < N` e `1 <= s <= N/2`."""
    if not isinstance(signature, (bytes, bytearray)):
        return False
    if len(signature) != COMPACT_SIGNATURE_LENGTH:
        return False
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    return 1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_HALF_N


def normalize_low_s(signature: bytes, *, normalize: bool = True) -> tuple[bytes, bool]:
    """Valida e normaliza uma assinatura secp256k1 compacta (64 bytes `r || s`) para low-`s`.

    Impõe `1 <= r < SECP256K1_N` e `1 <= s < SECP256K1_N`. Quando `s > SECP256K1_HALF_N`:
    - com `normalize=True` (padrão), substitui `s` por `SECP256K1_N - s` e retorna `(sig, True)`;
    - com `normalize=False`, falha fechado lançando `ValueError` com `REJECTED_HIGH_S_SIGNATURE`.
    """
    if not isinstance(signature, (bytes, bytearray)):
        raise TypeError("Assinatura secp256k1 deve ser bytes.")
    raw = bytes(signature)
    if len(raw) != COMPACT_SIGNATURE_LENGTH:
        raise ValueError(
            f"Assinatura compacta secp256k1 deve ter {COMPACT_SIGNATURE_LENGTH} bytes "
            f"(recebido: {len(raw)})."
        )
    r = int.from_bytes(raw[0:32], "big")
    s = int.from_bytes(raw[32:64], "big")
    if not (1 <= r < SECP256K1_N):
        raise ValueError("Componente r da assinatura secp256k1 fora do intervalo [1, N-1].")
    if not (1 <= s < SECP256K1_N):
        raise ValueError("Componente s da assinatura secp256k1 fora do intervalo [1, N-1].")

    if s > SECP256K1_HALF_N:
        if not normalize:
            raise ValueError(
                f"{REJECTED_HIGH_S_SIGNATURE}: assinatura secp256k1 com s alto (s > SECP256K1_HALF_N)."
            )
        low_s = SECP256K1_N - s
        return raw[:32] + low_s.to_bytes(32, "big"), True

    return raw, False


def to_high_s(signature: bytes) -> bytes:
    """Converte uma assinatura compacta low-`s` de 64 bytes na variante maleável high-`s`."""
    if len(signature) != COMPACT_SIGNATURE_LENGTH:
        raise ValueError("esperada assinatura compacta de 64 bytes")
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    high_s = SECP256K1_N - s
    return r.to_bytes(32, "big") + high_s.to_bytes(32, "big")


to_high_s_signature = to_high_s


def canonical_receipt_digest(source_chain: str, receipt_hash: str, timestamp: int) -> bytes:
    """Calcula `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` idêntico ao `ReceiptAnchor`."""
    payload = f"{source_chain}:{receipt_hash}:{timestamp}".encode()
    return hashlib.sha256(payload).digest()


def compute_anchor_receipt_digest(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
) -> bytes:
    """Alias nomeado de `canonical_receipt_digest` para compatibilidade com scripts legados."""
    return canonical_receipt_digest(source_chain, receipt_hash, timestamp)


compute_canonical_receipt_digest = canonical_receipt_digest


def decode_secp256k1_pubkey(pubkey_hex: str) -> tuple[int, int]:
    """Decodifica chave pública secp256k1 comprimida (33B) ou não comprimida (65B)."""
    clean = pubkey_hex.strip()
    if clean.startswith(("0x", "0X")):
        clean = clean[2:]
    try:
        raw = bytes.fromhex(clean)
        if len(raw) not in (33, 65):
            raise ValueError(f"tamanho inválido ({len(raw)} bytes)")
        pubkey = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), raw)
    except ValueError as exc:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            f"chave pública secp256k1 inválida: {exc}",
        ) from exc
    numbers = pubkey.public_numbers()
    return (numbers.x, numbers.y)


def derive_compressed_pubkey_hex(private_key_bytes: bytes) -> str:
    """Deriva a chave pública secp256k1 comprimida (33 bytes em hex minúsculo)."""
    d = int.from_bytes(private_key_bytes, "big")
    if not (1 <= d < SECP256K1_N):
        raise ValueError("chave privada secp256k1 fora do intervalo [1, n - 1]")
    priv_key = ec.derive_private_key(d, ec.SECP256K1())
    pub_bytes = priv_key.public_key().public_bytes(
        Encoding.X962,
        PublicFormat.CompressedPoint,
    )
    return pub_bytes.hex()


def sign_receipt_low_s(
    private_key_int: int,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
) -> tuple[str, bytes]:
    """Assina o payload canônico em secp256k1 low-`s` usando `cryptography`.

    Retorna `(pubkey_comprimida_hex, assinatura_compacta_64b_low_s)`.
    """
    if not (1 <= private_key_int < SECP256K1_N):
        raise ValueError("chave privada secp256k1 fora do intervalo [1, n - 1]")
    priv_key = ec.derive_private_key(private_key_int, ec.SECP256K1())
    pub_bytes = priv_key.public_key().public_bytes(
        Encoding.X962,
        PublicFormat.CompressedPoint,
    )
    digest = canonical_receipt_digest(source_chain, receipt_hash, timestamp)
    der_sig = priv_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    compact_low_s, _ = normalize_low_s(raw_sig)
    return pub_bytes.hex(), compact_low_s


def sign_receipt_secp256k1_low_s(
    private_key_bytes: bytes,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
) -> tuple[str, bytes]:
    """Assina o payload canônico recebendo a chave privada em bytes (compatibilidade legada)."""
    d = int.from_bytes(private_key_bytes, "big")
    return sign_receipt_low_s(d, source_chain, receipt_hash, timestamp)


def verify_secp256k1_low_s(
    message_hash: bytes,
    signature: bytes,
    emitter_pubkey_hex: str,
) -> bool:
    """Executa verificação explícita `is_low_s` antes da verificação ECDSA secp256k1.

    Lança `RelayerRejectionError(REJECTED_HIGH_S_SIGNATURE, ...)` imediatamente se `s > HALF_N`,
    estritamente antes da verificação criptográfica.
    """
    if len(message_hash) != 32:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            f"message_hash deve ter 32 bytes; obtidos {len(message_hash)}",
        )
    if len(signature) != COMPACT_SIGNATURE_LENGTH:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            f"assinatura compacta deve ter 64 bytes; obtidos {len(signature)}",
        )

    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    if not (1 <= r < SECP256K1_N) or not (1 <= s < SECP256K1_N):
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            "componentes (r, s) fora do intervalo [1, n - 1]",
        )

    # Invariante obrigatória: rejeita high-s com REJECTED_HIGH_S_SIGNATURE antes de verificar.
    if not is_low_s(signature):
        raise RelayerRejectionError(
            REJECTED_HIGH_S_SIGNATURE,
            "assinatura secp256k1 maleável com s > SECP256K1_HALF_N",
        )

    clean = emitter_pubkey_hex.strip()
    if clean.startswith(("0x", "0X")):
        clean = clean[2:]
    try:
        raw_pub = bytes.fromhex(clean)
        if len(raw_pub) not in (33, 65):
            raise ValueError(f"tamanho inválido ({len(raw_pub)} bytes)")
        pubkey = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), raw_pub)
    except ValueError as exc:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            f"chave pública secp256k1 inválida: {exc}",
        ) from exc

    der_sig = utils.encode_dss_signature(r, s)
    try:
        pubkey.verify(der_sig, message_hash, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except InvalidSignature as exc:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            "verificação ECDSA secp256k1 falhou",
        ) from exc
    return True
