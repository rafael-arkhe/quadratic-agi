"""
Mitigações para a ameaça quântica ao Bitcoin.

Três famílias, cada uma com um perfil de risco distinto:

  PACTs (Paradigm, Maio 2026)
    Camada voluntária, opt-in, sem fork. O detentor gera um salt secreto,
    uma prova BIP-322, e ancora o compromisso via OpenTimestamps. Se o
    Bitcoin implementar um sunset soft fork, o detentor submete uma
    STARK proof para resgatar moedas sem revelar chave, endereço ou
    timestamp. Custo: zero. Coerção: zero. Fork: nenhum.

  Hourglass V2 (Hunter Beast, BIP-360)
    Restrição de consenso: 1 gasto P2PK por bloco (144 gastos P2PK/dia,
    ~7.200 BTC/dia na média de 50 BTC). Requer soft fork. Objetivo: impedir
    dump de 300k BTC em um único bloco. Não confisca, não queima. ~236 dias
    (~0,65 ano) para drenar 34.000 UTXOs (1,7M BTC).

  Quantum-Agile (Zenodo, Maio 2026)
    Arquitectura de escolha: múltiplas famílias PQC, múltiplos
    parameter sets. Evita monocultura algorítmica. Migração como
    processo de risco gerido pelo utilizador, não selecção única
    irreversível.

Referências:
  - Paradigm (Maio 2026): PACTs proposal
  - BIP-360: Hourglass spending rules
  - Zenodo (Maio 2026): Quantum-Agile Bitcoin
  - Glassnode (Maio 2026): 30.2% da oferta exposta
"""

import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .epistemic import Assumption, VerificationStatus
from .exposure import ExposureModel
from .verifier import AssumptionVerifier, Falsifier


class MitigationStatus(Enum):
    PROPOSED = "proposed"
    TESTNET = "testnet"
    ACTIVATED = "activated"
    REJECTED = "rejected"


class CoercionLevel(Enum):
    """Grau de coerção que a mitigação impõe ao detentor."""

    NONE = "none"  # PACTs: opt-in puro
    MILD = "mild"  # Hourglass: restringe taxa, não confisca
    HIGH = "high"  # BIP-361: congela fundos não migrados
    CONFISCATORY = "confiscatory"  # Burn: destrói fundos


@dataclass
class Mitigation:
    """
    Uma mitigação com perfil de risco, coerção e falsificadores.

    O campo `adoptable` só é True quando existe pelo menos uma suposição
    e todas as suposições têm status estritamente `VerificationStatus.VERIFIED`.
    Qualquer suposição em `partial`, `conjecture` ou `falsified` bloqueia a adopção.
    """

    name: str
    description: str
    status: MitigationStatus = MitigationStatus.PROPOSED
    coercion: CoercionLevel = CoercionLevel.NONE
    requires_fork: bool = False
    assumptions: list[Assumption] = field(default_factory=list)
    references: list[str] = field(default_factory=list)

    def critical_assumptions(self) -> list[Assumption]:
        """Suposições não verificadas que bloqueiam a adopção da mitigação."""
        return [a for a in self.assumptions if a.status != VerificationStatus.VERIFIED]

    @property
    def adoptable(self) -> bool:
        return len(self.assumptions) > 0 and len(self.critical_assumptions()) == 0

    def report(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "status": self.status.value,
            "coercion": self.coercion.value,
            "requires_fork": self.requires_fork,
            "adoptable": self.adoptable,
            "assumptions": {
                a.name: {
                    "claim": a.claim,
                    "value": a.value,
                    "unit": a.unit,
                    "status": a.status.value,
                    "falsifiers": a.falsifiers,
                    "source": a.source,
                }
                for a in self.assumptions
            },
            "critical_assumptions": [a.name for a in self.critical_assumptions()],
            "references": self.references,
        }


# =====================================================================
# Protocolo plugável de executores de falsificadores com evidência externa
# =====================================================================

_BIP322_TAG = b"BIP0322-signed-message"
_BIP340_CHALLENGE_TAG = b"BIP0340/challenge"
_BIP341_TAPSIGHASH_TAG = b"TapSighash"
_OP_RETURN_OPCODE = 0x6A
_MAX_STANDARD_OP_RETURN_BYTES = 83
_MLDSA65_PK_LEN = 1952
_MLDSA65_SIG_LEN = 3309
BLOCKS_PER_DAY = 144

# Parâmetros da curva secp256k1 para verificação Schnorr BIP-340 (P2TR)
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G: tuple[int, int] = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _sha256d(data: bytes) -> bytes:
    """Calcula double-SHA256 (SHA256d) conforme o protocolo Bitcoin."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _tagged_hash(tag: bytes, msg: bytes) -> bytes:
    """Calcula tagged hash BIP-340/BIP-322: SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    tag_hash = hashlib.sha256(tag).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _encode_compact_size(n: int) -> bytes:
    """Codifica inteiro não negativo no formato CompactSize (varint) do Bitcoin."""
    if n < 0:
        raise ValueError("CompactSize exige inteiro não negativo")
    if n < 0xFD:
        return n.to_bytes(1, "little")
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _rol32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _ripemd160_pure(data: bytes) -> bytes:
    """Fallback determinístico em Python puro para RIPEMD-160."""
    r_l = (
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
        15,
        7,
        4,
        13,
        1,
        10,
        6,
        15,
        3,
        12,
        0,
        9,
        5,
        2,
        14,
        11,
        8,
        3,
        10,
        14,
        4,
        9,
        15,
        8,
        1,
        2,
        7,
        0,
        6,
        13,
        11,
        5,
        12,
        1,
        9,
        11,
        10,
        0,
        8,
        12,
        4,
        13,
        3,
        7,
        15,
        14,
        5,
        6,
        2,
        4,
        0,
        5,
        9,
        7,
        12,
        2,
        10,
        14,
        1,
        3,
        8,
        11,
        6,
        15,
        13,
    )
    r_r = (
        5,
        14,
        7,
        0,
        9,
        2,
        11,
        4,
        13,
        6,
        15,
        8,
        1,
        10,
        3,
        12,
        6,
        11,
        3,
        7,
        0,
        13,
        5,
        10,
        14,
        15,
        8,
        12,
        4,
        9,
        1,
        2,
        15,
        5,
        1,
        3,
        7,
        14,
        6,
        9,
        11,
        8,
        12,
        2,
        10,
        0,
        4,
        13,
        8,
        6,
        4,
        1,
        3,
        11,
        15,
        0,
        5,
        12,
        2,
        13,
        9,
        7,
        10,
        14,
        12,
        15,
        10,
        4,
        1,
        5,
        8,
        7,
        6,
        2,
        13,
        14,
        0,
        3,
        9,
        11,
    )
    s_l = (
        11,
        14,
        15,
        12,
        5,
        8,
        7,
        9,
        11,
        13,
        14,
        15,
        6,
        7,
        9,
        8,
        7,
        6,
        8,
        13,
        11,
        9,
        7,
        15,
        7,
        12,
        15,
        9,
        11,
        7,
        13,
        12,
        11,
        13,
        6,
        7,
        14,
        9,
        13,
        15,
        14,
        8,
        13,
        6,
        5,
        12,
        7,
        5,
        11,
        12,
        14,
        15,
        14,
        15,
        9,
        8,
        9,
        14,
        5,
        6,
        8,
        6,
        5,
        12,
        9,
        15,
        5,
        11,
        6,
        8,
        13,
        12,
        5,
        12,
        13,
        14,
        11,
        8,
        5,
        6,
    )
    s_r = (
        8,
        9,
        9,
        11,
        13,
        15,
        15,
        5,
        7,
        7,
        8,
        11,
        14,
        14,
        12,
        6,
        9,
        13,
        15,
        7,
        12,
        8,
        9,
        11,
        7,
        7,
        12,
        7,
        6,
        15,
        13,
        11,
        9,
        7,
        15,
        11,
        8,
        6,
        6,
        14,
        12,
        13,
        5,
        14,
        13,
        13,
        7,
        5,
        15,
        5,
        8,
        11,
        14,
        14,
        6,
        14,
        6,
        9,
        12,
        9,
        12,
        5,
        15,
        8,
        8,
        5,
        12,
        9,
        12,
        5,
        14,
        6,
        8,
        13,
        6,
        5,
        15,
        13,
        11,
        11,
    )
    k_l = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    k_r = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)

    def _f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | ((~x & 0xFFFFFFFF) & z)
        if j < 48:
            return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64:
            return (x & z) | (y & (~z & 0xFFFFFFFF))
        return x ^ (y | (~z & 0xFFFFFFFF))

    msg = bytearray(data)
    bit_len = len(data) * 8
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0x00)
    msg.extend(bit_len.to_bytes(8, "little"))

    h0 = 0x67452301
    h1 = 0xEFCDAB89
    h2 = 0x98BADCFE
    h3 = 0x10325476
    h4 = 0xC3D2E1F0

    for offset in range(0, len(msg), 64):
        block = msg[offset : offset + 64]
        x = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]

        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4

        for j in range(80):
            rnd = j // 16
            t = (al + _f(j, bl, cl, dl) + x[r_l[j]] + k_l[rnd]) & 0xFFFFFFFF
            t = (_rol32(t, s_l[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, t

            t = (ar + _f(79 - j, br, cr, dr) + x[r_r[j]] + k_r[rnd]) & 0xFFFFFFFF
            t = (_rol32(t, s_r[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, t

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return b"".join(w.to_bytes(4, "little") for w in (h0, h1, h2, h3, h4))


def _ripemd160(data: bytes) -> bytes:
    """Calcula RIPEMD-160 usando OpenSSL quando disponível ou fallback em Python puro."""
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        return _ripemd160_pure(data)


def _hash160(data: bytes) -> bytes:
    """Calcula HASH160 do Bitcoin: RIPEMD160(SHA256(data))."""
    return _ripemd160(hashlib.sha256(data).digest())


def _secp256k1_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _secp256k1_mul(
    point: tuple[int, int] | None,
    scalar: int,
) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _secp256k1_add(result, addend)
        addend = _secp256k1_add(addend, addend)
        k >>= 1
    return result


def _secp256k1_lift_x(x: int) -> tuple[int, int] | None:
    if x < 0 or x >= _SECP256K1_P:
        return None
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if pow(y, 2, _SECP256K1_P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else _SECP256K1_P - y)


def _verify_bip340_schnorr(pubkey_xonly: bytes, msg: bytes, sig: bytes) -> bool:
    """Verifica assinatura Schnorr BIP-340 sobre secp256k1."""
    if len(pubkey_xonly) != 32 or len(sig) != 64:
        return False
    p_point = _secp256k1_lift_x(int.from_bytes(pubkey_xonly, "big"))
    if p_point is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = (
        int.from_bytes(
            _tagged_hash(_BIP340_CHALLENGE_TAG, sig[:32] + pubkey_xonly + msg),
            "big",
        )
        % _SECP256K1_N
    )
    r_point = _secp256k1_add(
        _secp256k1_mul(_SECP256K1_G, s),
        _secp256k1_mul(p_point, (_SECP256K1_N - e) % _SECP256K1_N),
    )
    return r_point is not None and (r_point[1] % 2 == 0) and r_point[0] == r


def _decode_compact_target(nbits: int) -> int | None:
    """Decodifica o campo `nBits` (4 bytes compact target) de um cabeçalho Bitcoin."""
    if nbits <= 0 or nbits > 0xFFFFFFFF:
        return None
    exponent = nbits >> 24
    mantissa = nbits & 0x007FFFFF
    if mantissa == 0 or (nbits & 0x00800000) != 0:
        return None
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    if target <= 0 or target >= (1 << 256):
        return None
    return target


def _verify_secp256k1_script_signature(
    script_pubkey: bytes,
    pubkey: bytes,
    msg_digest: bytes,
    signature: bytes,
) -> bool:
    """
    Valida vínculo exato entre `pubkey` e `script_pubkey` e verifica assinatura
    secp256k1 (ECDSA para P2PK/P2PKH/P2WPKH; Schnorr BIP-340 para P2TR).
    """
    if len(msg_digest) != 32 or not signature:
        return False

    # P2TR: OP_1 PUSH32 <32-byte x-only pubkey>
    if len(script_pubkey) == 34 and script_pubkey[0] == 0x51 and script_pubkey[1] == 0x20:
        if len(pubkey) != 32:
            return False
        if not hmac.compare_digest(pubkey, script_pubkey[2:34]):
            return False
        return _verify_bip340_schnorr(pubkey, msg_digest, signature)

    # P2WPKH: OP_0 PUSH20 <HASH160(compressed pubkey)>
    if len(script_pubkey) == 22 and script_pubkey[0] == 0x00 and script_pubkey[1] == 0x14:
        if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
            return False
        if not hmac.compare_digest(_hash160(pubkey), script_pubkey[2:22]):
            return False
    # P2PKH: OP_DUP OP_HASH160 PUSH20 <HASH160(pubkey)> OP_EQUALVERIFY OP_CHECKSIG
    elif (
        len(script_pubkey) == 25
        and script_pubkey[:3] == b"\x76\xa9\x14"
        and script_pubkey[23:] == b"\x88\xac"
    ):
        if len(pubkey) not in (33, 65):
            return False
        if not hmac.compare_digest(_hash160(pubkey), script_pubkey[3:23]):
            return False
    # P2PK: PUSH33 <compressed pubkey> OP_CHECKSIG ou PUSH65 <uncompressed pubkey> OP_CHECKSIG
    elif (len(script_pubkey) == 35 and script_pubkey[0] == 0x21 and script_pubkey[34] == 0xAC) or (
        len(script_pubkey) == 67 and script_pubkey[0] == 0x41 and script_pubkey[66] == 0xAC
    ):
        if not hmac.compare_digest(pubkey, script_pubkey[1:-1]):
            return False
    else:
        return False

    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pubkey)
        pub.verify(signature, msg_digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (ValueError, InvalidSignature):
        return False
    return True


def bip322_tagged_hash(message: str) -> str:
    """Calcula o tagged hash BIP-322: SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    return _tagged_hash(_BIP322_TAG, message.encode("utf-8")).hex()


def compute_bip322_to_spend_txid(
    message: str,
    script_pubkey_hex: str,
    prevout_txid: str = "00" * 32,
    prevout_vout: int = 0xFFFFFFFF,
) -> str:
    """Calcula o txid da transação virtual BIP-322 `to_spend` conforme especificação."""
    prevout_hash = bytes.fromhex(prevout_txid)
    if len(prevout_hash) != 32:
        raise ValueError("prevout_txid deve ter exatamente 32 bytes")
    if (
        not isinstance(prevout_vout, int)
        or isinstance(prevout_vout, bool)
        or not (0 <= prevout_vout <= 0xFFFFFFFF)
    ):
        raise ValueError("prevout_vout deve ser um inteiro uint32 válido")
    script_bytes = bytes.fromhex(script_pubkey_hex)
    msg_hash = bytes.fromhex(bip322_tagged_hash(message))
    script_sig = b"\x00\x20" + msg_hash  # OP_0 PUSH32 <bip322_tagged_hash>

    tx = b"".join(
        [
            (0).to_bytes(4, "little"),  # nVersion = 0
            b"\x01",  # txin count = 1
            prevout_hash[::-1],  # prevout txid (ordem interna)
            prevout_vout.to_bytes(4, "little"),  # prevout vout = 0xFFFFFFFF
            _encode_compact_size(len(script_sig)),  # scriptSig len = 34
            script_sig,  # scriptSig
            (0).to_bytes(4, "little"),  # nSequence = 0
            b"\x01",  # txout count = 1
            (0).to_bytes(8, "little"),  # nValue = 0
            _encode_compact_size(len(script_bytes)),  # scriptPubKey len
            script_bytes,  # scriptPubKey
            (0).to_bytes(4, "little"),  # nLockTime = 0
        ]
    )
    return _sha256d(tx)[::-1].hex()


def compute_bip322_to_sign_sighash(
    to_spend_txid: str,
    script_pubkey_hex: str,
) -> bytes:
    """
    Calcula o sighash de 32 bytes da transação virtual BIP-322 `to_sign`.

    A transação virtual `to_sign` tem:
      - nVersion = 0
      - 1 entrada gastando `to_spend_txid` (ordem interna) em vout = 0 com nSequence = 0
      - 1 saída de valor 0 com scriptPubKey = OP_RETURN (0x6a)
      - nLockTime = 0

    Algoritmo de sighash conforme o tipo de `script_pubkey`:
      - P2WPKH: BIP-143 `SIGHASH_ALL` (0x01)
      - P2TR: BIP-341 `TapSighash` com `SIGHASH_DEFAULT` (0x00)
      - P2PK / P2PKH: legado `SIGHASH_ALL` (0x01) double-SHA256
    """
    to_spend_hash = bytes.fromhex(to_spend_txid)
    if len(to_spend_hash) != 32:
        raise ValueError("to_spend_txid deve ter exatamente 32 bytes")
    script_pubkey = bytes.fromhex(script_pubkey_hex)
    if not script_pubkey:
        raise ValueError("script_pubkey_hex não pode ser vazio")

    n_version = (0).to_bytes(4, "little")
    prevout_hash_internal = to_spend_hash[::-1]
    outpoint = prevout_hash_internal + (0).to_bytes(4, "little")
    n_sequence = (0).to_bytes(4, "little")
    amount = (0).to_bytes(8, "little")
    txout_bytes = (0).to_bytes(8, "little") + b"\x01\x6a"  # nValue=0, OP_RETURN
    n_locktime = (0).to_bytes(4, "little")

    # P2WPKH: OP_0 PUSH20 <20-byte keyhash> -> BIP-143 SIGHASH_ALL (0x01)
    if len(script_pubkey) == 22 and script_pubkey[0] == 0x00 and script_pubkey[1] == 0x14:
        script_code = b"\x19\x76\xa9\x14" + script_pubkey[2:22] + b"\x88\xac"
        preimage = b"".join([
            n_version,
            _sha256d(outpoint),                 # hashPrevouts
            _sha256d(n_sequence),               # hashSequence
            outpoint,                           # outpoint
            script_code,                        # scriptCode (CompactSize 0x19 + P2PKH)
            amount,                             # value of spent output (0)
            n_sequence,                         # nSequence
            _sha256d(txout_bytes),              # hashOutputs
            n_locktime,                         # nLockTime
            (1).to_bytes(4, "little"),          # nHashType = SIGHASH_ALL (0x01)
        ])
        return _sha256d(preimage)

    # P2TR: OP_1 PUSH32 <32-byte x-only pubkey> -> BIP-341 TapSighash (SIGHASH_DEFAULT = 0x00)
    if len(script_pubkey) == 34 and script_pubkey[0] == 0x51 and script_pubkey[1] == 0x20:
        sigmsg = b"".join([
            b"\x00",                                                        # epoch = 0x00
            b"\x00",                                                        # hash_type = SIGHASH_DEFAULT
            n_version,                                                      # nVersion = 0
            n_locktime,                                                     # nLockTime = 0
            hashlib.sha256(outpoint).digest(),                              # sha_prevouts
            hashlib.sha256(amount).digest(),                                # sha_amounts
            hashlib.sha256(
                _encode_compact_size(len(script_pubkey)) + script_pubkey
            ).digest(),                                                     # sha_scriptpubkeys
            hashlib.sha256(n_sequence).digest(),                            # sha_sequences
            hashlib.sha256(txout_bytes).digest(),                           # sha_outputs
            b"\x00",                                                        # spend_type = 0 (key-path, no annex)
            (0).to_bytes(4, "little"),                                      # input_index = 0
        ])
        return _tagged_hash(_BIP341_TAPSIGHASH_TAG, sigmsg)

    # P2PKH ou P2PK -> legado SIGHASH_ALL (0x01) double-SHA256
    is_p2pkh = (
        len(script_pubkey) == 25
        and script_pubkey[:3] == b"\x76\xa9\x14"
        and script_pubkey[23:] == b"\x88\xac"
    )
    is_p2pk = (
        (len(script_pubkey) == 35 and script_pubkey[0] == 0x21 and script_pubkey[34] == 0xAC)
        or (len(script_pubkey) == 67 and script_pubkey[0] == 0x41 and script_pubkey[66] == 0xAC)
    )
    if is_p2pkh or is_p2pk:
        preimage = b"".join([
            n_version,                                                      # nVersion = 0
            b"\x01",                                                        # txin count = 1
            outpoint,                                                       # prevout (txid internal + vout 0)
            _encode_compact_size(len(script_pubkey)),                       # scriptCode len
            script_pubkey,                                                  # scriptCode
            n_sequence,                                                     # nSequence = 0
            b"\x01",                                                        # txout count = 1
            txout_bytes,                                                    # txout (value 0 + OP_RETURN)
            n_locktime,                                                     # nLockTime = 0
            (1).to_bytes(4, "little"),                                      # nHashType = SIGHASH_ALL (0x01)
        ])
        return _sha256d(preimage)

    raise ValueError("formato de script_pubkey não suportado para BIP-322")


@runtime_checkable
class FalsifierRunner(Protocol):
    """Protocolo plugável para executores de falsificadores com evidências externas."""

    def supports(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        """Retorna True se o executor possui fixture/evidência para este falsificador."""
        ...

    def run(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        """Executa verificação empírica offline sobre a evidência externa."""
        ...


class FixtureFalsifierRunner:
    """
    Executor determinístico offline de falsificadores externos sobre fixtures locais.

    Suporta bundles JSON para:
      - `bip322`: `test_vectors` e `signature_proofs`
      - `opentimestamps`: `merkle_proofs` e `op_return_outputs`
      - `privacy`: `commitment_samples` e `timing_batches`
      - `nist_pqc`: `families` e `benchmarks`

    Falha fechado: quando uma seção de fixture está ausente ou vazia, `supports()`
    retorna False e a suposição permanece em `partial` ou `conjecture`.
    """

    def __init__(self, fixtures: Mapping[str, Any]):
        self.fixtures: dict[str, Any] = dict(fixtures)

    @classmethod
    def from_path(cls, path: str | Path) -> "FixtureFalsifierRunner":
        target = Path(path)
        if target.is_file():
            data = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Arquivo de fixtures deve conter um objeto JSON")
            return cls(data)
        if target.is_dir():
            merged: dict[str, Any] = {}
            for json_file in sorted(target.glob("*.json")):
                content = json.loads(json_file.read_text(encoding="utf-8"))
                if not isinstance(content, dict):
                    raise ValueError(f"Fixture '{json_file.name}' deve conter um objeto JSON")
                merged[json_file.stem] = content
            return cls(merged)
        raise FileNotFoundError(f"Caminho de fixtures não encontrado: {target}")

    def _section(self, domain: str, key: str) -> Any:
        block = self.fixtures.get(domain)
        if not isinstance(block, Mapping):
            return None
        return block.get(key)

    def supports(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        lookup = {
            ("PACTs", "bip322_signing", "bip322_test_vector"): ("bip322", "test_vectors"),
            ("PACTs", "bip322_signing", "signature_verification"): ("bip322", "signature_proofs"),
            ("PACTs", "opentimestamps_anchoring", "opentimestamps_merkle_proof"): (
                "opentimestamps",
                "merkle_proofs",
            ),
            ("PACTs", "opentimestamps_anchoring", "op_return_scan"): (
                "opentimestamps",
                "op_return_outputs",
            ),
            ("PACTs", "privacy_preservation", "correlation_analysis"): (
                "privacy",
                "commitment_samples",
            ),
            ("PACTs", "privacy_preservation", "timing_analysis"): ("privacy", "timing_batches"),
            ("Quantum-Agile", "multiple_pqc_families", "nist_pqc_standards"): (
                "nist_pqc",
                "families",
            ),
            ("Quantum-Agile", "signature_size_overhead", "signature_size_measurement"): (
                "nist_pqc",
                "benchmarks",
            ),
        }
        loc = lookup.get((mitigation_name, assumption_name, falsifier_name))
        if loc is None:
            return False
        data = self._section(*loc)
        if isinstance(data, list):
            return len(data) > 0
        if isinstance(data, Mapping):
            return len(data) > 0
        return False

    def run(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        dispatch = {
            ("PACTs", "bip322_signing", "bip322_test_vector"): self._verify_bip322_vectors,
            ("PACTs", "bip322_signing", "signature_verification"): self._verify_bip322_signatures,
            (
                "PACTs",
                "opentimestamps_anchoring",
                "opentimestamps_merkle_proof",
            ): self._verify_ots_merkle_proofs,
            ("PACTs", "opentimestamps_anchoring", "op_return_scan"): self._verify_op_return_outputs,
            (
                "PACTs",
                "privacy_preservation",
                "correlation_analysis",
            ): self._verify_privacy_correlation,
            ("PACTs", "privacy_preservation", "timing_analysis"): self._verify_privacy_timing,
            (
                "Quantum-Agile",
                "multiple_pqc_families",
                "nist_pqc_standards",
            ): self._verify_nist_pqc_families,
            (
                "Quantum-Agile",
                "signature_size_overhead",
                "signature_size_measurement",
            ): self._verify_pqc_benchmarks,
        }
        handler = dispatch.get((mitigation_name, assumption_name, falsifier_name))
        if handler is None:
            return False
        return handler()

    def _verify_bip322_vectors(self) -> bool:
        vectors = self._section("bip322", "test_vectors")
        if not isinstance(vectors, list) or not vectors:
            return False
        for entry in vectors:
            if not isinstance(entry, Mapping):
                return False
            msg = entry.get("message")
            expected = entry.get("expected_tagged_hash")
            if not isinstance(msg, str) or not isinstance(expected, str) or len(expected) != 64:
                return False
            if not hmac.compare_digest(bip322_tagged_hash(msg), expected.lower()):
                return False
        return True

    def _verify_bip322_signatures(self) -> bool:
        proofs = self._section("bip322", "signature_proofs")
        if not isinstance(proofs, list) or not proofs:
            return False
        for proof in proofs:
            if not isinstance(proof, Mapping):
                return False
            message = proof.get("message")
            script_pubkey_hex = proof.get("script_pubkey_hex")
            prevout_txid = proof.get("prevout_txid")
            prevout_vout = proof.get("prevout_vout")
            to_spend_txid = proof.get("to_spend_txid")
            pk_hex = proof.get("public_key_hex")
            sig_hex = proof.get("signature_hex")

            if (
                not isinstance(message, str)
                or not isinstance(script_pubkey_hex, str)
                or not script_pubkey_hex
            ):
                return False
            if (
                prevout_txid != "00" * 32
                or isinstance(prevout_vout, bool)
                or prevout_vout != 0xFFFFFFFF
            ):
                return False
            if (
                not isinstance(to_spend_txid, str)
                or not isinstance(pk_hex, str)
                or not isinstance(sig_hex, str)
            ):
                return False
            try:
                expected_txid = compute_bip322_to_spend_txid(
                    message=message,
                    script_pubkey_hex=script_pubkey_hex,
                    prevout_txid=prevout_txid,
                    prevout_vout=prevout_vout,
                )
                script_pubkey = bytes.fromhex(script_pubkey_hex)
                pk = bytes.fromhex(pk_hex)
                sig = bytes.fromhex(sig_hex)
                sighash = compute_bip322_to_sign_sighash(
                    to_spend_txid=to_spend_txid,
                    script_pubkey_hex=script_pubkey_hex,
                )
            except ValueError:
                return False
            if not hmac.compare_digest(expected_txid, to_spend_txid.lower()):
                return False
            if not _verify_secp256k1_script_signature(script_pubkey, pk, sighash, sig):
                return False
        return True

    def _verify_ots_merkle_proofs(self) -> bool:
        proofs = self._section("opentimestamps", "merkle_proofs")
        if not isinstance(proofs, list) or not proofs:
            return False
        for proof in proofs:
            if not isinstance(proof, Mapping):
                return False
            commitment_hex = proof.get("commitment_hex")
            expected_root_hex = proof.get("expected_merkle_root_hex")
            block_header_hex = proof.get("block_header_hex")
            path = proof.get("merkle_path")
            block_height = proof.get("block_height")
            if (
                not isinstance(commitment_hex, str)
                or not isinstance(expected_root_hex, str)
                or not isinstance(block_header_hex, str)
                or not isinstance(path, list)
                or not path
                or not isinstance(block_height, int)
                or isinstance(block_height, bool)
                or block_height <= 0
            ):
                return False
            try:
                current = bytes.fromhex(commitment_hex)
                expected_root = bytes.fromhex(expected_root_hex)
                header = bytes.fromhex(block_header_hex)
            except ValueError:
                return False
            if len(current) != 32 or len(expected_root) != 32 or len(header) != 80:
                return False
            for step in path:
                if not isinstance(step, Mapping):
                    return False
                pos = step.get("position")
                sibling_hex = step.get("hash_hex")
                if pos not in ("left", "right") or not isinstance(sibling_hex, str):
                    return False
                try:
                    sibling = bytes.fromhex(sibling_hex)
                except ValueError:
                    return False
                if len(sibling) != 32:
                    return False
                if pos == "left":
                    current = _sha256d(sibling + current)
                else:
                    current = _sha256d(current + sibling)
            if not hmac.compare_digest(current, expected_root):
                return False
            if not hmac.compare_digest(current, header[36:68]):
                return False
            nbits = int.from_bytes(header[72:76], "little")
            target = _decode_compact_target(nbits)
            if target is None:
                return False
            block_hash_int = int.from_bytes(_sha256d(header), "little")
            if block_hash_int > target:
                return False
        return True

    def _verify_op_return_outputs(self) -> bool:
        outputs = self._section("opentimestamps", "op_return_outputs")
        if not isinstance(outputs, list) or not outputs:
            return False
        for out in outputs:
            if not isinstance(out, Mapping):
                return False
            script_hex = out.get("script_pubkey_hex")
            expected_hex = out.get("expected_commitment_hex")
            max_bytes = out.get("max_standard_bytes", _MAX_STANDARD_OP_RETURN_BYTES)
            if (
                not isinstance(script_hex, str)
                or not isinstance(expected_hex, str)
                or not isinstance(max_bytes, int)
                or isinstance(max_bytes, bool)
                or max_bytes <= 0
            ):
                return False
            try:
                script = bytes.fromhex(script_hex)
                expected_commitment = bytes.fromhex(expected_hex)
            except ValueError:
                return False
            if len(expected_commitment) != 32:
                return False
            if len(script) < 34 or len(script) > min(max_bytes, _MAX_STANDARD_OP_RETURN_BYTES):
                return False
            if script[0] != _OP_RETURN_OPCODE or script[1] != 32:
                return False
            if not hmac.compare_digest(script[2:34], expected_commitment):
                return False
        return True

    def _verify_privacy_correlation(self) -> bool:
        samples = self._section("privacy", "commitment_samples")
        if not isinstance(samples, list) or len(samples) < 2:
            return False
        seen_salts = set()
        seen_commitments = set()
        for sample in samples:
            if not isinstance(sample, Mapping):
                return False
            address = sample.get("address")
            salt_hex = sample.get("salt_hex")
            commitment_hex = sample.get("commitment_hex")
            if (
                not isinstance(address, str)
                or not address
                or not isinstance(salt_hex, str)
                or not isinstance(commitment_hex, str)
            ):
                return False
            try:
                salt = bytes.fromhex(salt_hex)
                commitment = bytes.fromhex(commitment_hex)
            except ValueError:
                return False
            if len(salt) < 32 or len(commitment) != 32:
                return False
            expected = hashlib.sha256(address.encode("utf-8") + salt).digest()
            if not hmac.compare_digest(expected, commitment):
                return False
            if salt in seen_salts or commitment in seen_commitments:
                return False
            seen_salts.add(salt)
            seen_commitments.add(commitment)
        return True

    def _verify_privacy_timing(self) -> bool:
        batches = self._section("privacy", "timing_batches")
        if not isinstance(batches, list) or not batches:
            return False
        for batch in batches:
            if not isinstance(batch, Mapping):
                return False
            window = batch.get("window_seconds")
            timestamps = batch.get("commitment_timestamps")
            count = batch.get("commitments_in_batch")
            if (
                not isinstance(window, int)
                or isinstance(window, bool)
                or window <= 0
                or not isinstance(timestamps, list)
                or len(timestamps) < 2
            ):
                return False
            if any(not isinstance(ts, int) or isinstance(ts, bool) or ts <= 0 for ts in timestamps):
                return False
            if max(timestamps) - min(timestamps) > window:
                return False
            if count is not None:
                if (
                    not isinstance(count, int)
                    or isinstance(count, bool)
                    or count < 2
                    or count != len(timestamps)
                ):
                    return False
        return True

    def _verify_nist_pqc_families(self) -> bool:
        families = self._section("nist_pqc", "families")
        if not isinstance(families, list) or not families:
            return False
        distinct_families = set()
        for entry in families:
            if not isinstance(entry, Mapping):
                return False
            family = entry.get("family")
            algorithm = entry.get("algorithm")
            standard = entry.get("standard")
            pk_bytes = entry.get("public_key_bytes")
            sig_bytes = entry.get("signature_bytes")
            if (
                not isinstance(family, str)
                or not family.strip()
                or not isinstance(algorithm, str)
                or not algorithm.strip()
                or not isinstance(standard, str)
                or not standard.strip()
                or not isinstance(pk_bytes, int)
                or isinstance(pk_bytes, bool)
                or pk_bytes <= 0
                or not isinstance(sig_bytes, int)
                or isinstance(sig_bytes, bool)
                or sig_bytes <= 0
            ):
                return False
            if algorithm.upper() == "ML-DSA-65":
                if pk_bytes != _MLDSA65_PK_LEN or sig_bytes != _MLDSA65_SIG_LEN:
                    return False
            distinct_families.add(family.strip().lower())
        return len(distinct_families) >= 3

    def _verify_pqc_benchmarks(self) -> bool:
        benchmarks = self._section("nist_pqc", "benchmarks")
        if not isinstance(benchmarks, Mapping):
            return False
        ecdsa_bytes = benchmarks.get("ecdsa_signature_bytes")
        measurements = benchmarks.get("measurements")
        if (
            not isinstance(ecdsa_bytes, int)
            or isinstance(ecdsa_bytes, bool)
            or ecdsa_bytes <= 0
            or not isinstance(measurements, list)
            or not measurements
        ):
            return False
        for item in measurements:
            if not isinstance(item, Mapping):
                return False
            sig_bytes = item.get("signature_bytes")
            sign_ms = item.get("sign_ms")
            verify_ms = item.get("verify_ms")
            if (
                not isinstance(sig_bytes, int)
                or isinstance(sig_bytes, bool)
                or sig_bytes <= 0
                or not isinstance(sign_ms, (int, float))
                or isinstance(sign_ms, bool)
                or sign_ms <= 0
                or not isinstance(verify_ms, (int, float))
                or isinstance(verify_ms, bool)
                or verify_ms <= 0
            ):
                return False
            ratio = sig_bytes / ecdsa_bytes
            if not (10.0 <= ratio <= 125.0):
                return False
        return True


def register_mitigation_falsifiers(
    mitigation: Mitigation,
    verifier: AssumptionVerifier | None = None,
    prefix: str = "",
    runner: FalsifierRunner | None = None,
) -> AssumptionVerifier:
    """
    Registra as suposições e falsificadores executáveis de uma mitigação.

    Falsificadores que dependem de evidência empírica externa (BIP-322,
    OpenTimestamps, privacidade, benchmarks NIST PQC) só são registrados quando
    um `FalsifierRunner` compatível fornece fixtures locais determinísticos;
    caso contrário, falham fechado mantendo a suposição em `partial` ou `conjecture`.
    """
    v = verifier if verifier is not None else AssumptionVerifier()

    def _key(name: str) -> str:
        return f"{prefix}{name}" if prefix else name

    assumptions_by_name = {a.name: a for a in mitigation.assumptions}
    registered_local: set[tuple[str, str]] = set()
    for assumption in mitigation.assumptions:
        v.declare_assumption(_key(assumption.name), assumption.falsifiers)

    if mitigation.name == "Hourglass V2":
        p2pk_count = assumptions_by_name.get("p2pk_address_count")
        total_p2pk = assumptions_by_name.get("total_p2pk_btc")
        if p2pk_count is not None:
            # chain_analysis_p2pk_census requer evidência externa -> PARTIAL sem fixture.
            def _check_p2pk_rate_math() -> bool:
                if p2pk_count.value is None or p2pk_count.value <= 0:
                    return False
                if total_p2pk is None or total_p2pk.value is None or total_p2pk.value <= 0:
                    return False
                avg_btc = 50.0
                if abs((p2pk_count.value * avg_btc) - total_p2pk.value) >= 1e-6:
                    return False
                drain_days_by_utxo = p2pk_count.value / BLOCKS_PER_DAY
                drain_days_by_btc = total_p2pk.value / (BLOCKS_PER_DAY * avg_btc)
                return (
                    abs(drain_days_by_utxo - drain_days_by_btc) < 1e-6
                    and 235.0 <= drain_days_by_utxo <= 237.0
                )

            v.register(
                Falsifier(
                    name="p2pk_rate_math_check",
                    assumption=_key("p2pk_address_count"),
                    fn=_check_p2pk_rate_math,
                    description=(
                        "Valida consistência entre 34k UTXOs P2PK × 50 BTC = 1,7M BTC, "
                        "144 gastos P2PK/dia (~7.200 BTC/dia) e drenagem em ~236 dias"
                    ),
                )
            )
            registered_local.add(("p2pk_address_count", "p2pk_rate_math_check"))
        if total_p2pk is not None:
            # utxo_set_scan e script_type_census requerem evidência externa -> PARTIAL sem fixture.
            v.register(
                Falsifier(
                    name="p2pk_total_consistency",
                    assumption=_key("total_p2pk_btc"),
                    fn=lambda: (
                        total_p2pk.value is not None
                        and 0 < total_p2pk.value <= ExposureModel().structural_btc
                    ),
                    description="Valida que 1.7M BTC em P2PK não excede a exposição estrutural total",
                )
            )
            registered_local.add(("total_p2pk_btc", "p2pk_total_consistency"))
        # no_confiscation requer inspeção real de regras de consenso -> CONJECTURE sem fixture.

    if runner is not None:
        for assumption in mitigation.assumptions:
            for falsifier_name in assumption.falsifiers:
                if (assumption.name, falsifier_name) in registered_local:
                    continue
                if runner.supports(mitigation.name, assumption.name, falsifier_name):
                    v.register(
                        Falsifier(
                            name=falsifier_name,
                            assumption=_key(assumption.name),
                            fn=(
                                lambda m=mitigation.name, a=assumption.name, f=falsifier_name: (
                                    runner.run(m, a, f)
                                )
                            ),
                            description=(
                                f"Falsificador externo ({falsifier_name}) para "
                                f"{mitigation.name}.{assumption.name}"
                            ),
                        )
                    )

    return v


def verify_mitigation(
    mitigation: Mitigation,
    runner: FalsifierRunner | None = None,
) -> AssumptionVerifier:
    """Executa falsificadores da mitigação e atualiza o estado de cada suposição."""
    v = register_mitigation_falsifiers(mitigation, runner=runner)
    v.run_all()
    for assumption in mitigation.assumptions:
        assumption.status = v.status(assumption.name)
    return v


# =====================================================================
# PACTs — Provable Address-Control Timestamps
# =====================================================================


def make_pacts(runner: FalsifierRunner | None = None) -> Mitigation:
    """
    PACTs: camada voluntária para preservar opção de resgate.

    Mecanismo (Paradigm, Maio 2026):
      1. Detentor gera um salt secreto de 256 bits.
      2. Assina uma mensagem BIP-322 provando controle do scriptPubKey.
      3. Anchora o hash do compromisso via OpenTimestamps (OP_RETURN).
      4. Se o Bitcoin implementar um sunset soft fork, submete uma
         STARK proof para resgatar sem revelar chave, endereço ou data.

    Custo: zero. Fork: nenhum. Coerção: nenhuma.
    """
    mitigation = Mitigation(
        name="PACTs",
        description=(
            "Timestamp de prova de controle de endereço antes da ameaça "
            "quântica. Resgate futuro via STARK proof sem revelar chave."
        ),
        status=MitigationStatus.PROPOSED,
        coercion=CoercionLevel.NONE,
        requires_fork=False,
        assumptions=[
            Assumption(
                name="stark_verification_support",
                claim="O Bitcoin implementará suporte a verificação STARK",
                value=None,
                unit="",
                falsifiers=[],
                source="Requer consenso comunitário futuro",
            ),
            Assumption(
                name="bip322_signing",
                claim="BIP-322 permite assinar prova de controle sem mover fundos",
                value=None,
                unit="",
                falsifiers=["bip322_test_vector", "signature_verification"],
                source="BIP-322 é um standard adoptado",
            ),
            Assumption(
                name="opentimestamps_anchoring",
                claim="OpenTimestamps ancora hashes em OP_RETURN sem revelar conteúdo",
                value=None,
                unit="",
                falsifiers=["opentimestamps_merkle_proof", "op_return_scan"],
                source="OpenTimestamps é um serviço trustless em produção",
            ),
            Assumption(
                name="privacy_preservation",
                claim="O compromisso não revela endereço, montante ou timestamp",
                value=None,
                unit="",
                falsifiers=["correlation_analysis", "timing_analysis"],
                source="Requer análise de privacidade formal",
            ),
        ],
        references=[
            "Paradigm (Maio 2026): PACTs proposal",
            "BIP-322: Generic Signed Message Format",
        ],
    )
    verify_mitigation(mitigation, runner=runner)
    return mitigation


# =====================================================================
# Hourglass V2 — restrição de taxa P2PK
# =====================================================================


def make_hourglass_v2(runner: FalsifierRunner | None = None) -> Mitigation:
    """
    Hourglass V2: 1 gasto P2PK por bloco (144 gastos P2PK/dia, ~7.200 BTC/dia).

    Mecanismo (BIP-360, Hunter Beast):
      - Cada bloco pode incluir no máximo 1 P2PK output como input.
      - Nenhum P2PK output pode ser criado para endereços não gastos.
      - Nenhum P2PK output pode ser criado a partir de outros output types.

    Efeito: 34.000 UTXOs P2PK (1,7M BTC na média de 50 BTC) levam ~236 dias
    (~0,65 ano) para drenar a 144 gastos P2PK/dia (~7.200 BTC/dia).
    Não confisca, não queima. Cria um mercado de taxas para gastos P2PK.

    Requer soft fork.
    """
    mitigation = Mitigation(
        name="Hourglass V2",
        description=(
            "Restrição de consenso: 1 gasto P2PK por bloco (144 gastos P2PK/dia, "
            "~7.200 BTC/dia na média de 50 BTC; ~236 dias ou ~0,65 ano para drenar "
            "34.000 UTXOs). Impede dump de 300k BTC em um único bloco sem confiscar fundos."
        ),
        status=MitigationStatus.PROPOSED,
        coercion=CoercionLevel.MILD,
        requires_fork=True,
        assumptions=[
            Assumption(
                name="p2pk_address_count",
                claim="Existem ~34.000 endereços P2PK com média de 50 BTC",
                value=34_000,
                unit="endereços",
                falsifiers=["p2pk_rate_math_check", "chain_analysis_p2pk_census"],
                source="BIP-360 draft",
            ),
            Assumption(
                name="total_p2pk_btc",
                claim="1.7M BTC em endereços P2PK vulneráveis",
                value=1_700_000,
                unit="BTC",
                falsifiers=["p2pk_total_consistency", "utxo_set_scan", "script_type_census"],
                source="BIP-360, Coinbase Advisory Council",
            ),
            Assumption(
                name="no_confiscation",
                claim="A restrição não confisca nem queima fundos",
                value=None,
                unit="",
                falsifiers=["consensus_rule_inspection"],
                source="A regra limita taxa, não propriedade",
            ),
            Assumption(
                name="fee_market_emerges",
                claim="Múltiplos atacantes competem por slots, criando fee market",
                value=None,
                unit="",
                falsifiers=[],
                source="Game theory: requer análise multi-agente",
            ),
            Assumption(
                name="soft_fork_consensus",
                claim="A comunidade Bitcoin aceitará o soft fork",
                value=None,
                unit="",
                falsifiers=[],
                source="Governança descentralizada, sem prazo",
            ),
        ],
        references=[
            "BIP-360: Hourglass spending rules",
            "Hunter Beast (Março 2026): Hourglass V2 proposal",
        ],
    )
    verify_mitigation(mitigation, runner=runner)
    return mitigation


# =====================================================================
# Quantum-Agile — arquitectura de escolha
# =====================================================================


def make_quantum_agile(runner: FalsifierRunner | None = None) -> Mitigation:
    """
    Quantum-Agile: múltiplas famílias PQC, múltiplos parameter sets.

    Mecanismo (Zenodo, Maio 2026):
      - O protocolo suporta N famílias de assinaturas pós-quânticas.
      - O utilizador escolhe o perfil de segurança proporcional ao valor.
      - Cold storage de alto valor: múltiplas assinaturas heterogéneas.
      - Wallets de alta frequência: opções de menor custo.

    Objectivo: evitar monocultura algorítmica. Se uma família PQC for
    quebrada no futuro, as outras sobrevivem.

    Não requer fork único — requer framework de verificação extensível.
    """
    mitigation = Mitigation(
        name="Quantum-Agile",
        description=(
            "Arquitectura de escolha: múltiplas famílias PQC, múltiplos "
            "parameter sets. Evita monocultura algorítmica."
        ),
        status=MitigationStatus.PROPOSED,
        coercion=CoercionLevel.NONE,
        requires_fork=True,  # requer soft fork para o framework
        assumptions=[
            Assumption(
                name="multiple_pqc_families",
                claim="Existem ≥3 famílias PQC maduras (hash-based, lattice, code-based)",
                value=3,
                unit="famílias",
                falsifiers=["nist_pqc_standards"],
                source="NIST PQC: SLH-DSA, ML-DSA, FN-DSA",
            ),
            Assumption(
                name="signature_size_overhead",
                claim="Assinaturas PQC são 10–120× maiores que ECDSA",
                value=None,
                unit="",
                falsifiers=["signature_size_measurement"],
                source="NIST PQC standard sizes",
            ),
            Assumption(
                name="block_space_impact",
                claim="Assinaturas maiores não sobrecarregam o espaço de blocos",
                value=None,
                unit="",
                falsifiers=["block_space_simulation"],
                source="Requer modelação de taxas e throughput",
            ),
            Assumption(
                name="user_choice_framework",
                claim="O protocolo pode suportar escolha de perfil sem fork por algoritmo",
                value=None,
                unit="",
                falsifiers=[],
                source="Requer extensão do script system",
            ),
        ],
        references=[
            "Zenodo (Maio 2026): Quantum-Agile Bitcoin",
            "NIST PQC: SLH-DSA, ML-DSA, FN-DSA",
        ],
    )
    verify_mitigation(mitigation, runner=runner)
    return mitigation


# =====================================================================
# Catálogo
# =====================================================================


def all_mitigations(runner: FalsifierRunner | None = None) -> dict[str, Mitigation]:
    return {
        "pacts": make_pacts(runner=runner),
        "hourglass_v2": make_hourglass_v2(runner=runner),
        "quantum_agile": make_quantum_agile(runner=runner),
    }


def adoptable_mitigations(runner: FalsifierRunner | None = None) -> dict[str, Mitigation]:
    """Mitigações cujas suposições críticas estão todas verificadas."""
    return {name: m for name, m in all_mitigations(runner=runner).items() if m.adoptable}


def mitigation_report(runner: FalsifierRunner | None = None) -> dict:
    return {name: m.report() for name, m in all_mitigations(runner=runner).items()}
