"""Rotinas puras em Python para curva secp256k1 e assinaturas BIP-340 Schnorr."""

from __future__ import annotations

import hashlib
from typing import Dict, Optional, Tuple

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

_PUBKEY_CACHE: Dict[int, Tuple[int, bytes]] = {}


def _jac_double(p: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    P = _SECP256K1_P
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(p1: Tuple[int, int, int], p2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    P = _SECP256K1_P
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2_sq * z2) % P
    s2 = (y2 * z1_sq * z1) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h_sq = (h * h) % P
    h_cu = (h_sq * h) % P
    u1_h_sq = (u1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * u1_h_sq) % P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _point_mul(k: int, point: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if point is None or k == 0:
        return None
    res = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while k > 0:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    x, y, z = res
    if z == 0:
        return None
    P = _SECP256K1_P
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv2 * z_inv) % P)


def _lift_x(x: int) -> Optional[Tuple[int, int]]:
    if x < 0 or x >= _SECP256K1_P:
        return None
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y_sq:
        return None
    return (x, y if y % 2 == 0 else _SECP256K1_P - y)


def _point_add_affine(
    p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    P = _SECP256K1_P
    if x1 == x2:
        if y1 == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _bip340_sign(msg32: bytes, secret_key_bytes: bytes, aux_rand: bytes) -> Tuple[str, str]:
    """Assina um digest de 32 bytes segundo BIP-340 Schnorr e retorna (pubkey_hex, sig_hex)."""
    if len(secret_key_bytes) != 32:
        raise ValueError("Chave secreta BIP-340 deve ter exatamente 32 bytes.")
    d0 = int.from_bytes(secret_key_bytes, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("Chave secreta BIP-340 fora do intervalo válido da curva secp256k1.")
    cached = _PUBKEY_CACHE.get(d0)
    if cached is not None:
        d, pk_bytes = cached
    else:
        P = _point_mul(d0, _SECP256K1_G)
        assert P is not None
        d = d0 if (P[1] % 2 == 0) else (_SECP256K1_N - d0)
        pk_bytes = P[0].to_bytes(32, "big")
        _PUBKEY_CACHE[d0] = (d, pk_bytes)

    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), _tagged_hash("BIP0340/aux", aux_rand)))
    rand = _tagged_hash("BIP0340/nonce", t + pk_bytes + msg32)
    k0 = int.from_bytes(rand, "big") % _SECP256K1_N
    if k0 == 0:
        k0 = 1
    R = _point_mul(k0, _SECP256K1_G)
    assert R is not None
    k = k0 if (R[1] % 2 == 0) else (_SECP256K1_N - k0)
    r_bytes = R[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", r_bytes + pk_bytes + msg32), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    sig_bytes = r_bytes + s.to_bytes(32, "big")
    return pk_bytes.hex(), sig_bytes.hex()


def _bip340_verify(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    """Verifica uma assinatura BIP-340 Schnorr sobre um digest de 32 bytes."""
    if len(msg32) != 32:
        return False
    try:
        pk_bytes = bytes.fromhex(pubkey_hex)
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pk_bytes) != 32 or len(sig_bytes) != 64:
        return False
    P = _lift_x(int.from_bytes(pk_bytes, "big"))
    if P is None:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = (
        int.from_bytes(
            _tagged_hash("BIP0340/challenge", sig_bytes[:32] + pk_bytes + msg32),
            "big",
        )
        % _SECP256K1_N
    )
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    R = _point_add_affine(_point_mul(s, _SECP256K1_G), _point_mul(neg_e, P))
    if R is None or R[1] % 2 != 0 or R[0] != r:
        return False
    return True
