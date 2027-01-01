"""Núcleo criptográfico puro de verificação de recibos AGI-N1 (biblioteca padrão Python).

Fonte única de verdade off-chain alinhada aos contratos canônicos de `rafael-arkhe/arkhe-chain`:
- `contracts/agievm/src/AgiN1GateFacade.sol` (hash de recibo de 19 campos e evento `AgiN1ReceiptSealed`)
- `contracts/agievm/src/WormGraphReceiptAnchor.sol` (recomputação da raiz MMR em `_appendMmrLeaf`)
- `contracts/agi-n1/N1EpisodeAnchor.sol` (`computeHumanDecisionDigest`)
- `contracts/agievm/src/ECDSAVerifier.sol` (verificação ECDSA secp256k1 low-s)

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente biblioteca padrão Python e NUNCA importa `agi_core.copilot`
nem módulos de rede.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

ZERO_BYTES32: str = "0x" + ("00" * 32)
ZERO_ADDRESS: str = "0x" + ("00" * 20)

# ---------------------------------------------------------------------------
# Contrato canônico cross-language do Effect Ledger (`arkhe.effect-ledger.v1`)
# Alinhado byte-a-byte com `rafael-arkhe/arkhe-chain:orchestration/arkhe-runtime/src/effect_ledger.rs`
# ---------------------------------------------------------------------------

EFFECT_LEDGER_SCHEMA_VERSION: str = "arkhe.effect-ledger.v1"
EFFECT_LEDGER_SCHEMA_DOMAIN: bytes = b"ARKHE:EFFECT_LEDGER:SCHEMA:v1\x00"
EFFECT_LEDGER_TRANSITION_DOMAIN: bytes = b"ARKHE:EFFECT_LEDGER:TRANSITION:v1\x00"


class EffectLedgerError(ValueError):
    """Erro determinístico fail-closed do contrato canônico do Effect Ledger."""

    p2_code: str = "LEDGER_PERSISTENCE_FAILURE"


class EffectLedgerState(StrEnum):
    """Estados canônicos do ciclo de vida do Effect Ledger compartilhados entre Rust e Python."""

    PREPARE = "Prepare"
    EXECUTE = "Execute"
    COMMIT = "Commit"
    COMPENSATE = "Compensate"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"

    @property
    def is_terminal(self) -> bool:
        """Indica se o estado é terminal (sem transições de saída permitidas)."""
        return self in (EffectLedgerState.COMMIT, EffectLedgerState.COMPENSATE)


CANONICAL_EFFECT_STATES: tuple[EffectLedgerState, ...] = (
    EffectLedgerState.PREPARE,
    EffectLedgerState.EXECUTE,
    EffectLedgerState.COMMIT,
    EffectLedgerState.COMPENSATE,
    EffectLedgerState.RECONCILIATION_REQUIRED,
)

CANONICAL_EFFECT_TRANSITIONS: tuple[tuple[EffectLedgerState, EffectLedgerState], ...] = (
    (EffectLedgerState.PREPARE, EffectLedgerState.EXECUTE),
    (EffectLedgerState.PREPARE, EffectLedgerState.COMPENSATE),
    (EffectLedgerState.EXECUTE, EffectLedgerState.COMMIT),
    (EffectLedgerState.EXECUTE, EffectLedgerState.COMPENSATE),
    (EffectLedgerState.EXECUTE, EffectLedgerState.RECONCILIATION_REQUIRED),
    (EffectLedgerState.RECONCILIATION_REQUIRED, EffectLedgerState.COMMIT),
    (EffectLedgerState.RECONCILIATION_REQUIRED, EffectLedgerState.COMPENSATE),
)

_CANONICAL_EFFECT_TRANSITION_SET: frozenset[tuple[EffectLedgerState, EffectLedgerState]] = (
    frozenset(CANONICAL_EFFECT_TRANSITIONS)
)

_EFFECT_STATE_BY_WIRE: dict[str, EffectLedgerState] = {
    state.value: state for state in CANONICAL_EFFECT_STATES
}

_EFFECT_TRANSITION_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "fence",
        "from_state",
        "operation_id",
        "reason",
        "receipt_digest",
        "schema_version",
        "to_state",
    }
)


def _validate_lower_hex_64(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise EffectLedgerError(
            f"FAIL_CLOSED: campo {field_name} inválido no Effect Ledger: "
            "deve conter exatamente 64 caracteres hexadecimais minúsculos"
        )
    if any(ch not in "0123456789abcdef" for ch in value):
        raise EffectLedgerError(
            f"FAIL_CLOSED: campo {field_name} inválido no Effect Ledger: "
            "deve conter exatamente 64 caracteres hexadecimais minúsculos"
        )
    return value


def parse_effect_state(raw: Any) -> EffectLedgerState:
    """Interpreta um estado canônico do Effect Ledger a partir do rótulo wire exato.

    Rejeita em modo fail-closed variações de capitalização, espaços, apelidos legados
    ou valores desconhecidos.
    """
    if isinstance(raw, EffectLedgerState):
        return raw
    if not isinstance(raw, str) or raw not in _EFFECT_STATE_BY_WIRE:
        raise EffectLedgerError(f"FAIL_CLOSED: estado desconhecido do Effect Ledger: {raw!r}")
    return _EFFECT_STATE_BY_WIRE[raw]


def validate_effect_transition(
    from_state: EffectLedgerState | str,
    to_state: EffectLedgerState | str,
) -> tuple[EffectLedgerState, EffectLedgerState]:
    """Valida em modo fail-closed se `from_state -> to_state` pertence à matriz canônica."""
    src = parse_effect_state(from_state)
    dst = parse_effect_state(to_state)
    if (src, dst) not in _CANONICAL_EFFECT_TRANSITION_SET:
        raise EffectLedgerError(
            f"FAIL_CLOSED: transição inválida do Effect Ledger: {src.value} -> {dst.value}"
        )
    return (src, dst)


def canonical_effect_ledger_schema_json() -> str:
    """Serializa o manifesto canônico de estados e transições em JSON determinístico compacto."""
    manifest = {
        "schema_version": EFFECT_LEDGER_SCHEMA_VERSION,
        "states": [state.value for state in CANONICAL_EFFECT_STATES],
        "transitions": [[src.value, dst.value] for src, dst in CANONICAL_EFFECT_TRANSITIONS],
    }
    return json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_effect_ledger_schema_digest() -> str:
    """Calcula o digest `SHA-256` canônico do manifesto de schema do Effect Ledger."""
    payload = canonical_effect_ledger_schema_json().encode("utf-8")
    return hashlib.sha256(EFFECT_LEDGER_SCHEMA_DOMAIN + payload).hexdigest()


@dataclass(frozen=True)
class EffectLedgerTransitionRecord:
    """Registro canônico de transição do Effect Ledger com validação fail-closed."""

    fence: int
    from_state: EffectLedgerState
    operation_id: str
    reason: str | None
    receipt_digest: str | None
    schema_version: str
    to_state: EffectLedgerState

    def __post_init__(self) -> None:
        if self.schema_version != EFFECT_LEDGER_SCHEMA_VERSION:
            raise EffectLedgerError(
                "FAIL_CLOSED: schema_version divergente no Effect Ledger: "
                f"esperado {EFFECT_LEDGER_SCHEMA_VERSION!r}, recebido {self.schema_version!r}"
            )
        if isinstance(self.fence, bool) or not isinstance(self.fence, int) or self.fence < 1:
            raise EffectLedgerError(
                "FAIL_CLOSED: campo fence inválido no Effect Ledger: fence monotônico deve ser >= 1"
            )
        op_id = _validate_lower_hex_64(self.operation_id, "operation_id")
        src, dst = validate_effect_transition(self.from_state, self.to_state)

        object.__setattr__(self, "operation_id", op_id)
        object.__setattr__(self, "from_state", src)
        object.__setattr__(self, "to_state", dst)

        if dst == EffectLedgerState.COMMIT:
            if self.receipt_digest is None:
                raise EffectLedgerError(
                    "FAIL_CLOSED: campo receipt_digest inválido no Effect Ledger: "
                    "transição para Commit exige receipt_digest de 64 hex minúsculos"
                )
            _validate_lower_hex_64(self.receipt_digest, "receipt_digest")
        elif self.receipt_digest is not None:
            raise EffectLedgerError(
                "FAIL_CLOSED: campo receipt_digest inválido no Effect Ledger: "
                "receipt_digest só é permitido quando to_state == Commit"
            )

        if dst == EffectLedgerState.RECONCILIATION_REQUIRED:
            if not isinstance(self.reason, str) or not self.reason.strip():
                raise EffectLedgerError(
                    "FAIL_CLOSED: campo reason inválido no Effect Ledger: "
                    "transição para RECONCILIATION_REQUIRED exige motivo não vazio"
                )
        elif self.reason is not None:
            if not isinstance(self.reason, str) or not self.reason.strip():
                raise EffectLedgerError(
                    "FAIL_CLOSED: campo reason inválido no Effect Ledger: "
                    "motivo opcional não pode ser string vazia ou apenas espaços"
                )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna a projeção canônica em dicionário compatível com o contrato Rust."""
        return {
            "fence": self.fence,
            "from_state": self.from_state.value,
            "operation_id": self.operation_id,
            "reason": self.reason,
            "receipt_digest": self.receipt_digest,
            "schema_version": self.schema_version,
            "to_state": self.to_state.value,
        }

    def to_canonical_json(self) -> str:
        """Serializa o registro em JSON compacto com chaves em ordem lexicográfica."""
        return json.dumps(
            self.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico compartilhado com `arkhe-runtime`."""
        payload = self.to_canonical_json().encode("utf-8")
        return hashlib.sha256(EFFECT_LEDGER_TRANSITION_DOMAIN + payload).hexdigest()


def serialize_effect_ledger_transition_json(record: EffectLedgerTransitionRecord) -> str:
    """Serializa um registro canônico de transição para a fronteira Rust ↔ Python."""
    if not isinstance(record, EffectLedgerTransitionRecord):
        raise EffectLedgerError("FAIL_CLOSED: registro deve ser EffectLedgerTransitionRecord")
    return record.to_canonical_json()


def _strict_json_loads(raw_json: str) -> Any:
    """Desserializa JSON em modo fail-closed (F0.1: NFC, sem chaves duplicadas ou NaN/Infinity)."""

    def _reject_non_finite(token: str) -> Any:
        raise EffectLedgerError(
            f"FAIL_CLOSED: constante JSON não-finita proibida no Effect Ledger: {token!r}"
        )

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            normalized_key = unicodedata.normalize("NFC", key)
            if normalized_key in result:
                raise EffectLedgerError(
                    f"FAIL_CLOSED: chave JSON duplicada ou colisão NFC no Effect Ledger: {key!r}"
                )
            result[normalized_key] = value
        return result

    try:
        return json.loads(
            raw_json,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_reject_non_finite,
        )
    except json.JSONDecodeError as exc:
        raise EffectLedgerError(
            f"FAIL_CLOSED: payload JSON inválido do Effect Ledger: {exc}"
        ) from exc


def parse_effect_ledger_transition_json(raw_json: str) -> EffectLedgerTransitionRecord:
    """Desserializa e valida um registro JSON da fronteira Rust ↔ Python em modo fail-closed."""
    if not isinstance(raw_json, str):
        raise EffectLedgerError("FAIL_CLOSED: payload JSON do Effect Ledger deve ser string")
    parsed = _strict_json_loads(raw_json)

    if not isinstance(parsed, dict):
        raise EffectLedgerError(
            "FAIL_CLOSED: payload JSON do Effect Ledger deve ser um objeto JSON"
        )

    keys = frozenset(parsed.keys())
    unknown = sorted(keys - _EFFECT_TRANSITION_REQUIRED_KEYS)
    missing = sorted(_EFFECT_TRANSITION_REQUIRED_KEYS - keys)
    if unknown:
        raise EffectLedgerError(
            f"FAIL_CLOSED: campos desconhecidos no payload do Effect Ledger: {unknown}"
        )
    if missing:
        raise EffectLedgerError(
            f"FAIL_CLOSED: campos obrigatórios ausentes no payload do Effect Ledger: {missing}"
        )

    return EffectLedgerTransitionRecord(
        fence=parsed["fence"],
        from_state=parse_effect_state(parsed["from_state"]),
        operation_id=parsed["operation_id"],
        reason=parsed["reason"],
        receipt_digest=parsed["receipt_digest"],
        schema_version=str(parsed["schema_version"]),
        to_state=parse_effect_state(parsed["to_state"]),
    )


def validate_effect_ledger_boundary_payload(
    raw_json: str,
    *,
    expected_schema_digest: str | None = None,
) -> EffectLedgerTransitionRecord:
    """Valida em modo fail-closed um payload JSON na fronteira Rust ↔ Python.

    Se `expected_schema_digest` for informado, rejeita imediatamente qualquer drift
    de schema entre o produtor Rust (`arkhe-runtime`) e o consumidor Python (`agi-core`).
    """
    if expected_schema_digest is not None:
        local_digest = canonical_effect_ledger_schema_digest()
        if expected_schema_digest != local_digest:
            raise EffectLedgerError(
                "FAIL_CLOSED: drift de schema detectado na fronteira Rust ↔ Python: "
                f"esperado {expected_schema_digest!r}, local {local_digest!r}"
            )
    return parse_effect_ledger_transition_json(raw_json)


def verify_effect_ledger_transition_for_receipt(
    raw_json: str,
    receipt: AgiN1ReceiptSealed | Mapping[str, Any],
) -> EffectLedgerTransitionRecord:
    """Valida transição canônica `Commit` do Effect Ledger vinculada a um recibo selado AGI-N1."""
    record = parse_effect_ledger_transition_json(raw_json)
    if record.to_state != EffectLedgerState.COMMIT:
        raise EffectLedgerError(
            "FAIL_CLOSED: recibo selado exige transição canônica para Commit, "
            f"recebido {record.to_state.value!r}"
        )
    expected_receipt_hash = rederive_receipt_hash(receipt)
    actual_receipt_hash = "0x" + str(record.receipt_digest)
    if actual_receipt_hash != expected_receipt_hash:
        raise EffectLedgerError(
            "FAIL_CLOSED: receipt_digest do Effect Ledger diverge do recibo selado: "
            f"esperado {expected_receipt_hash}, recebido {actual_receipt_hash}"
        )
    return record


# Constantes do Keccak-f[1600] (Ethereum Keccak-256 com padding 0x01).
_KECCAK_RC: tuple[int, ...] = (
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
_KECCAK_ROT: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64: int = (1 << 64) - 1

# Parâmetros da curva secp256k1 (Ethereum ECDSA).
_SECP256K1_P: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_HALF_N: int = _SECP256K1_N >> 1
_SECP256K1_GX: int = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY: int = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G: tuple[int, int] = (_SECP256K1_GX, _SECP256K1_GY)


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) em biblioteca padrão Python."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : (lane + 1) * 8], "little")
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
                        (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                    )
            state[0] ^= rc

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    """Retorna o resumo Ethereum Keccak-256 em hexadecimal com prefixo `0x`."""
    return "0x" + keccak256(data).hex()


AGI_N1_RECEIPT_SEALED_SIGNATURE: str = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    "uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
AGI_N1_RECEIPT_SEALED_TOPIC0: str = keccak256_hex(AGI_N1_RECEIPT_SEALED_SIGNATURE.encode("utf-8"))
APPROVED_CODE: str = keccak256_hex(b"APPROVED")
SCHEME_ECDSA_SECP256K1: str = keccak256_hex(b"ECDSA_SECP256K1")

HUMAN_DECISION_TYPE_TO_UINT8: dict[str, int] = {
    "APPROVE": 0,
    "EDIT_AND_APPROVE": 1,
    "ESCALATE": 2,
    "REJECT": 3,
}

FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(
    {
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)


_HEX_40_ASCII_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
_HEX_64_ASCII_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_HEX_130_ASCII_RE = re.compile(r"[0-9a-f]{130}", re.ASCII)
_HEX_EVEN_ASCII_RE = re.compile(r"(?:[0-9a-fA-F]{2})*", re.ASCII)


def normalize_bytes32(value: str, name: str = "bytes32") -> str:
    """Normaliza e valida um valor hexadecimal `bytes32` (64 caracteres hex com prefixo `0x`)."""
    if not isinstance(value, str):
        raise ValueError(f"{name} inválido (esperada string hex): {value!r}")
    cleaned = value.lower()[2:] if value.lower().startswith("0x") else value.lower()
    if _HEX_64_ASCII_RE.fullmatch(cleaned) is None:
        raise ValueError(f"{name} inválido (esperados 64 hex chars ASCII estritos): {value!r}")
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def normalize_address(value: str, name: str = "address") -> str:
    """Normaliza e valida um endereço EVM de 20 bytes (40 caracteres hex com prefixo `0x`)."""
    if not isinstance(value, str):
        raise ValueError(f"{name} inválido (esperada string hex): {value!r}")
    cleaned = value.lower()[2:] if value.lower().startswith("0x") else value.lower()
    if _HEX_40_ASCII_RE.fullmatch(cleaned) is None:
        raise ValueError(f"{name} inválido (esperados 40 hex chars ASCII estritos): {value!r}")
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def pad32(data: bytes) -> bytes:
    """Preenche `data` à direita com bytes nulos até o próximo múltiplo de 32 bytes (ABI Solidity)."""
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def encode_uint256(val: int) -> bytes:
    """Codifica um inteiro não negativo em palavra ABI `uint256` (32 bytes big-endian)."""
    int_val = int(val)
    if int_val < 0:
        raise ValueError(f"Inteiro ABI sem sinal não pode ser negativo: {int_val}")
    return int_val.to_bytes(32, "big")


def encode_bool(val: bool) -> bytes:
    """Codifica um booleano em palavra ABI `bool` (32 bytes)."""
    return encode_uint256(1 if val else 0)


def encode_address(addr: str) -> bytes:
    """Codifica um endereço EVM de 20 bytes em palavra ABI `address` (32 bytes)."""
    return (b"\x00" * 12) + bytes.fromhex(normalize_address(addr, "address")[2:])


def encode_bytes32(val: str) -> bytes:
    """Codifica uma string hexadecimal `bytes32` em exatamente 32 bytes ABI."""
    return bytes.fromhex(normalize_bytes32(val, "bytes32")[2:])


def encode_bytes(data: bytes) -> bytes:
    """Codifica `bytes` dinâmicos em ABI Solidity (`uint256(len) || pad32(data)`)."""
    return encode_uint256(len(data)) + pad32(data)


def abi_encode_string(text: str) -> bytes:
    """Codifica `string` UTF-8 em ABI Solidity (`uint256(len) || pad32(utf8)`)."""
    return encode_bytes(text.encode("utf-8"))


def encode_bytes32_array(values: Sequence[str]) -> bytes:
    """Codifica `bytes32[]` dinâmico em ABI Solidity (`uint256(len) || elem_0 || ...`)."""
    return encode_uint256(len(values)) + b"".join(encode_bytes32(v) for v in values)


_pad32 = pad32
_enc_uint = encode_uint256
_enc_bool = encode_bool
_enc_address = encode_address
_enc_bytes32 = encode_bytes32
_enc_bytes = encode_bytes
_enc_string = abi_encode_string
_enc_bytes32_array = encode_bytes32_array


def _abi_encode_fields(fields: Sequence[tuple[bool, bytes]]) -> bytes:
    head_size = 32 * len(fields)
    head: list[bytes] = []
    tail: list[bytes] = []
    offset = head_size
    for is_dynamic, data in fields:
        if is_dynamic:
            head.append(_enc_uint(offset))
            tail.append(data)
            offset += len(data)
        else:
            if len(data) != 32:
                raise ValueError(f"Campo estático ABI deve ter 32 bytes, obtido {len(data)}")
            head.append(data)
    return b"".join(head) + b"".join(tail)


def read_abi_word(buf: bytes, idx: int) -> bytes:
    """Lê uma palavra ABI de 32 bytes em `buf` no índice `idx` em modo fail-closed."""
    if idx < 0:
        raise ValueError(f"Índice ABI negativo na palavra {idx}")
    start = idx * 32
    end = start + 32
    if end > len(buf):
        raise ValueError(f"Log ABI truncado na palavra {idx}")
    return buf[start:end]


def read_abi_uint(buf: bytes, idx: int) -> int:
    """Lê um inteiro sem sinal `uint256` big-endian da palavra ABI `idx`."""
    return int.from_bytes(read_abi_word(buf, idx), "big")


def read_abi_bytes32(buf: bytes, idx: int) -> str:
    """Lê uma palavra ABI `bytes32` como string hexadecimal com prefixo `0x`."""
    return "0x" + read_abi_word(buf, idx).hex()


def read_abi_dynamic_bytes(buf: bytes, offset: int) -> bytes:
    """Lê um campo ABI dinâmico (`bytes`/`string`) a partir de `offset` em modo fail-closed."""
    if offset < 0 or offset + 32 > len(buf):
        raise ValueError("Log ABI truncado no cabeçalho dinâmico")
    length = int.from_bytes(buf[offset : offset + 32], "big")
    start = offset + 32
    end = start + length
    if end > len(buf):
        raise ValueError("Log ABI truncado no corpo dinâmico")
    return buf[start:end]


_read_word = read_abi_word
_read_uint = read_abi_uint
_read_bytes32 = read_abi_bytes32
_read_dynamic_bytes = read_abi_dynamic_bytes


def _normalize_decision_code_bytes32(value: str) -> str:
    """Aceita tanto `bytes32` hex quanto rótulo canônico (ex.: `APPROVED`) convertendo via Keccak-256."""
    text = str(value)
    cleaned = text.lower()[2:] if text.lower().startswith("0x") else text.lower()
    if _HEX_64_ASCII_RE.fullmatch(cleaned) is not None:
        bytes.fromhex(cleaned)
        return "0x" + cleaned
    if not text.strip():
        raise ValueError("decision_code não pode ser vazio")
    return keccak256_hex(text.encode("utf-8"))


@dataclass(frozen=True)
class AgiN1ReceiptSealed:
    """Representação tipada dos 19 campos canônicos selados por `AgiN1GateFacade._finalize`."""

    chain_id: int
    gate_address: str
    proposal_hash: str
    model_id: str
    model_name: str
    model_version: str
    policy_id: str
    policy_version: str
    context_hash: str
    evidence_coverage: int
    risk_score: int
    safety_approved: bool
    safety_reason_code: str
    safety_veto_hash: str
    decision_code: str
    consent_scope: str
    pii_commitment: str
    regulatory_trail_hash: str
    pinned_model_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "chain_id", int(self.chain_id))
        object.__setattr__(
            self, "gate_address", normalize_address(self.gate_address, "gate_address")
        )
        object.__setattr__(
            self, "proposal_hash", normalize_bytes32(self.proposal_hash, "proposal_hash")
        )
        object.__setattr__(self, "model_id", normalize_bytes32(self.model_id, "model_id"))
        object.__setattr__(self, "policy_id", normalize_bytes32(self.policy_id, "policy_id"))
        object.__setattr__(
            self, "context_hash", normalize_bytes32(self.context_hash, "context_hash")
        )
        object.__setattr__(self, "evidence_coverage", int(self.evidence_coverage))
        object.__setattr__(self, "risk_score", int(self.risk_score))
        object.__setattr__(self, "safety_approved", bool(self.safety_approved))
        object.__setattr__(
            self,
            "safety_reason_code",
            _normalize_decision_code_bytes32(self.safety_reason_code),
        )
        object.__setattr__(
            self,
            "safety_veto_hash",
            normalize_bytes32(self.safety_veto_hash, "safety_veto_hash"),
        )
        object.__setattr__(
            self, "decision_code", _normalize_decision_code_bytes32(self.decision_code)
        )
        object.__setattr__(
            self, "consent_scope", normalize_bytes32(self.consent_scope, "consent_scope")
        )
        object.__setattr__(
            self, "pii_commitment", normalize_bytes32(self.pii_commitment, "pii_commitment")
        )
        object.__setattr__(
            self,
            "regulatory_trail_hash",
            normalize_bytes32(self.regulatory_trail_hash, "regulatory_trail_hash"),
        )
        object.__setattr__(
            self, "pinned_model_id", normalize_bytes32(self.pinned_model_id, "pinned_model_id")
        )

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> AgiN1ReceiptSealed:
        """Constrói `AgiN1ReceiptSealed` a partir de um dicionário de recibo."""
        safety = data.get("safety_plane_decision")
        safety_map = safety if isinstance(safety, Mapping) else {}

        if "safety_approved" in data:
            safety_approved = bool(data["safety_approved"])
        elif "approved" in safety_map:
            safety_approved = bool(safety_map["approved"])
        else:
            raise KeyError("Campo obrigatório ausente: safety_approved")

        if "safety_reason_code" in data:
            safety_reason_code = str(data["safety_reason_code"])
        elif "reason_code" in safety_map:
            safety_reason_code = str(safety_map["reason_code"])
        else:
            raise KeyError("Campo obrigatório ausente: safety_reason_code")

        if "safety_veto_hash" in data:
            safety_veto_hash = str(data["safety_veto_hash"])
        elif "veto_hash" in safety_map:
            safety_veto_hash = str(safety_map["veto_hash"])
        else:
            raise KeyError("Campo obrigatório ausente: safety_veto_hash")

        return cls(
            chain_id=int(data["chain_id"]),
            gate_address=str(data["gate_address"]),
            proposal_hash=str(data["proposal_hash"]),
            model_id=str(data["model_id"]),
            model_name=str(data["model_name"]),
            model_version=str(data["model_version"]),
            policy_id=str(data["policy_id"]),
            policy_version=str(data["policy_version"]),
            context_hash=str(data["context_hash"]),
            evidence_coverage=int(data["evidence_coverage"]),
            risk_score=int(data["risk_score"]),
            safety_approved=safety_approved,
            safety_reason_code=safety_reason_code,
            safety_veto_hash=safety_veto_hash,
            decision_code=str(data["decision_code"]),
            consent_scope=str(data["consent_scope"]),
            pii_commitment=str(data["pii_commitment"]),
            regulatory_trail_hash=str(data["regulatory_trail_hash"]),
            pinned_model_id=str(data["pinned_model_id"]),
        )


def abi_encode_receipt_19_fields(receipt: AgiN1ReceiptSealed | Mapping[str, Any]) -> bytes:
    """Codifica em ABI os 19 campos canônicos exatamente conforme `AgiN1GateFacade._finalize`."""
    item = (
        receipt
        if isinstance(receipt, AgiN1ReceiptSealed)
        else AgiN1ReceiptSealed.from_mapping(receipt)
    )
    return _abi_encode_fields(
        [
            (False, _enc_uint(item.chain_id)),
            (False, _enc_address(item.gate_address)),
            (False, _enc_bytes32(item.proposal_hash)),
            (False, _enc_bytes32(item.model_id)),
            (True, _enc_string(item.model_name)),
            (True, _enc_string(item.model_version)),
            (False, _enc_bytes32(item.policy_id)),
            (True, _enc_string(item.policy_version)),
            (False, _enc_bytes32(item.context_hash)),
            (False, _enc_uint(item.evidence_coverage)),
            (False, _enc_uint(item.risk_score)),
            (False, _enc_bool(item.safety_approved)),
            (False, _enc_bytes32(item.safety_reason_code)),
            (False, _enc_bytes32(item.safety_veto_hash)),
            (False, _enc_bytes32(item.decision_code)),
            (False, _enc_bytes32(item.consent_scope)),
            (False, _enc_bytes32(item.pii_commitment)),
            (False, _enc_bytes32(item.regulatory_trail_hash)),
            (False, _enc_bytes32(item.pinned_model_id)),
        ]
    )


def rederive_receipt_hash(receipt: AgiN1ReceiptSealed | Mapping[str, Any]) -> str:
    """Re-deriva `receiptHash` sobre os 19 campos canônicos de `AgiN1GateFacade._finalize`."""
    return keccak256_hex(abi_encode_receipt_19_fields(receipt))


def decode_agi_n1_receipt_sealed_log(log: Mapping[str, Any]) -> dict[str, Any]:
    """Decodifica um log EVM `AgiN1ReceiptSealed` retornado por `eth_getLogs`."""
    topics = [str(t).lower() for t in (log.get("topics") or [])]
    if len(topics) < 4 or topics[0] != AGI_N1_RECEIPT_SEALED_TOPIC0:
        raise ValueError("Log não corresponde ao evento AgiN1ReceiptSealed")

    raw_data = str(log.get("data", "0x"))
    hex_data = raw_data[2:] if raw_data.startswith(("0x", "0X")) else raw_data
    if _HEX_EVEN_ASCII_RE.fullmatch(hex_data) is None:
        raise ValueError("Campo data do log AgiN1ReceiptSealed contém hexadecimal inválido")
    buf = bytes.fromhex(hex_data)

    model_id = _read_bytes32(buf, 0)
    model_name = _read_dynamic_bytes(buf, _read_uint(buf, 1)).decode("utf-8")
    model_version = _read_dynamic_bytes(buf, _read_uint(buf, 2)).decode("utf-8")
    policy_id = _read_bytes32(buf, 3)
    policy_version = _read_dynamic_bytes(buf, _read_uint(buf, 4)).decode("utf-8")
    evidence_coverage = _read_uint(buf, 5)
    risk_score = _read_uint(buf, 6)
    safety_reason_code = _read_bytes32(buf, 7)
    safety_veto_hash = _read_bytes32(buf, 8)
    consent_scope = _read_bytes32(buf, 9)
    pii_commitment = _read_bytes32(buf, 10)
    regulatory_trail_hash = _read_bytes32(buf, 11)
    pinned_model_id = _read_bytes32(buf, 12)

    return {
        "receipt_hash": normalize_bytes32(topics[1], "topics[1]"),
        "proposal_hash": normalize_bytes32(topics[2], "topics[2]"),
        "decision_code": normalize_bytes32(topics[3], "topics[3]"),
        "model_id": model_id,
        "model_name": model_name,
        "model_version": model_version,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "evidence_coverage": evidence_coverage,
        "risk_score": risk_score,
        "safety_reason_code": safety_reason_code,
        "safety_veto_hash": safety_veto_hash,
        "consent_scope": consent_scope,
        "pii_commitment": pii_commitment,
        "regulatory_trail_hash": regulatory_trail_hash,
        "pinned_model_id": pinned_model_id,
    }


def compute_mmr_root(leaves: Sequence[str]) -> str:
    """Recomputa a raiz MMR conforme `WormGraphReceiptAnchor._appendMmrLeaf`."""
    if not leaves:
        raise ValueError("Lista de folhas MMR não pode ser vazia")

    peaks: dict[int, bytes] = {}
    max_peak_height = 0
    for leaf_index, leaf_hex in enumerate(leaves):
        node = _enc_bytes32(leaf_hex)
        height = 0
        idx = leaf_index
        while (idx & 1) == 1:
            left_peak = peaks.pop(height)
            node = keccak256(left_peak + node)
            idx >>= 1
            height += 1
        peaks[height] = node
        if height > max_peak_height:
            max_peak_height = height

    root: bytes | None = None
    for current in range(max_peak_height, -1, -1):
        peak = peaks.get(current)
        if peak is not None:
            root = peak if root is None else keccak256(root + peak)

    return "0x" + (root.hex() if root is not None else ("00" * 32))


def _resolve_decision_type_uint8(decision_type: str | int) -> int:
    if isinstance(decision_type, bool):
        raise ValueError(f"decision_type inválido: {decision_type!r}")
    if isinstance(decision_type, int):
        if not (0 <= decision_type <= 3):
            raise ValueError(f"decision_type fora do intervalo [0, 3]: {decision_type}")
        return decision_type
    key = str(decision_type).strip().upper()
    if key not in HUMAN_DECISION_TYPE_TO_UINT8:
        raise ValueError(f"decision_type desconhecido: {decision_type!r}")
    return HUMAN_DECISION_TYPE_TO_UINT8[key]


def compute_human_decision_digest(
    *,
    chain_id: int,
    anchor_address: str,
    receipt_hash: str,
    proposal_hash: str,
    decision_type: str | int,
    operator_id_hash: str,
    rationale_hash: str,
    consent_scope: str,
    decided_at: int,
) -> str:
    """Calcula o digest canônico de `N1EpisodeAnchor.computeHumanDecisionDigest`."""
    dt_uint8 = _resolve_decision_type_uint8(decision_type)
    encoded = _abi_encode_fields(
        [
            (True, _enc_string("AGI_N1_HUMAN_DECISION")),
            (False, _enc_uint(int(chain_id))),
            (False, _enc_address(anchor_address)),
            (False, _enc_bytes32(receipt_hash)),
            (False, _enc_bytes32(proposal_hash)),
            (False, _enc_uint(dt_uint8)),
            (False, _enc_bytes32(operator_id_hash)),
            (False, _enc_bytes32(rationale_hash)),
            (False, _enc_bytes32(consent_scope)),
            (False, _enc_uint(int(decided_at))),
        ]
    )
    return keccak256_hex(encoded)


# ---------------------------------------------------------------------------
# Aritmética secp256k1 em Python puro (assinatura determinística e ecrecover)
# ---------------------------------------------------------------------------


def _jacobian_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    p_mod = _SECP256K1_P
    y1_sq = (y1 * y1) % p_mod
    s = (4 * x1 * y1_sq) % p_mod
    m = (3 * x1 * x1) % p_mod
    x3 = (m * m - 2 * s) % p_mod
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % p_mod
    z3 = (2 * y1 * z1) % p_mod
    return (x3, y3, z3)


def _jacobian_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p_mod = _SECP256K1_P
    z1_sq = (z1 * z1) % p_mod
    z2_sq = (z2 * z2) % p_mod
    u1 = (x1 * z2_sq) % p_mod
    u2 = (x2 * z1_sq) % p_mod
    s1 = (y1 * z2 * z2_sq) % p_mod
    s2 = (y2 * z1 * z1_sq) % p_mod
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jacobian_double(p1)
    h = (u2 - u1) % p_mod
    r = (s2 - s1) % p_mod
    h_sq = (h * h) % p_mod
    h_cu = (h * h_sq) % p_mod
    u1_h_sq = (u1 * h_sq) % p_mod
    x3 = (r * r - h_cu - 2 * u1_h_sq) % p_mod
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % p_mod
    z3 = (h * z1 * z2) % p_mod
    return (x3, y3, z3)


def _point_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    scalar = k % _SECP256K1_N
    if scalar == 0:
        return None
    result = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while scalar > 0:
        if scalar & 1:
            result = _jacobian_add(result, addend)
        addend = _jacobian_double(addend)
        scalar >>= 1
    rx, ry, rz = result
    if rz == 0:
        return None
    z_inv = pow(rz, -1, _SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % _SECP256K1_P
    return ((rx * z_inv2) % _SECP256K1_P, (ry * z_inv2 * z_inv) % _SECP256K1_P)


def _point_add_affine(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    rx, ry, rz = _jacobian_add((p1[0], p1[1], 1), (p2[0], p2[1], 1))
    if rz == 0:
        return None
    z_inv = pow(rz, -1, _SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % _SECP256K1_P
    return ((rx * z_inv2) % _SECP256K1_P, (ry * z_inv2 * z_inv) % _SECP256K1_P)


def private_key_to_address(private_key_hex: str) -> str:
    """Deriva o endereço Ethereum de 20 bytes a partir da chave privada secp256k1."""
    cleaned = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    priv_int = int(cleaned, 16)
    if not (1 <= priv_int < _SECP256K1_N):
        raise ValueError("Chave privada secp256k1 fora do intervalo válido")
    pub = _point_mul(priv_int, _SECP256K1_G)
    if pub is None:
        raise ValueError("Falha ao derivar ponto público secp256k1")
    pub_bytes = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return "0x" + keccak256(pub_bytes)[-20:].hex()


def _rfc6979_nonce(private_key_int: int, digest_bytes: bytes) -> int:
    x_bytes = private_key_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x_bytes + digest_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x_bytes + digest_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < _SECP256K1_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest_secp256k1(private_key_hex: str, digest_hex: str) -> str:
    """Assina um digest de 32 bytes em secp256k1 low-s retornando `0x` + 65 bytes (`r || s || v`)."""
    cleaned_pk = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    priv_int = int(cleaned_pk, 16)
    if not (1 <= priv_int < _SECP256K1_N):
        raise ValueError("Chave privada secp256k1 inválida")
    digest_bytes = _enc_bytes32(digest_hex)
    z = int.from_bytes(digest_bytes, "big")
    k = _rfc6979_nonce(priv_int, digest_bytes)
    point = _point_mul(k, _SECP256K1_G)
    if point is None:
        raise RuntimeError("Ponto efêmero inválido na assinatura ECDSA")
    rx, ry = point
    r = rx % _SECP256K1_N
    if r == 0:
        raise RuntimeError("Componente r nulo na assinatura ECDSA")
    s = (pow(k, -1, _SECP256K1_N) * (z + r * priv_int)) % _SECP256K1_N
    if s == 0:
        raise RuntimeError("Componente s nulo na assinatura ECDSA")
    rec_id = (ry & 1) | (2 if rx >= _SECP256K1_N else 0)
    if s > _SECP256K1_HALF_N:
        s = _SECP256K1_N - s
        rec_id ^= 1
    v = 27 + (rec_id & 1)
    return "0x" + (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])).hex()


def ecrecover_secp256k1(digest_hex: str, signature: str | bytes) -> str | None:
    """Recupera o endereço EVM signatário exigindo `v in {27, 28}` e `s <= N/2` (OpenZeppelin ECDSA)."""
    try:
        digest_bytes = _enc_bytes32(digest_hex)
    except ValueError:
        return None

    if isinstance(signature, bytes):
        sig_bytes = signature
    elif isinstance(signature, str):
        cleaned = signature.lower()[2:] if signature.lower().startswith("0x") else signature.lower()
        if _HEX_130_ASCII_RE.fullmatch(cleaned) is None:
            return None
        sig_bytes = bytes.fromhex(cleaned)
    else:
        return None

    if len(sig_bytes) != 65:
        return None

    r = int.from_bytes(sig_bytes[0:32], "big")
    s = int.from_bytes(sig_bytes[32:64], "big")
    v = sig_bytes[64]

    if v not in (27, 28):
        return None
    if not (1 <= r < _SECP256K1_N):
        return None
    # Rejeição estrita de maleabilidade ECDSA (low-s, igual a OpenZeppelin ECDSA / ECDSAVerifier.sol).
    if not (1 <= s <= _SECP256K1_HALF_N):
        return None

    x = r
    if x >= _SECP256K1_P:
        return None

    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y_sq:
        return None

    rec_parity = v - 27
    if (y & 1) != rec_parity:
        y = _SECP256K1_P - y

    r_point = (x, y)
    z = int.from_bytes(digest_bytes, "big")
    r_inv = pow(r, -1, _SECP256K1_N)
    u1 = (-z * r_inv) % _SECP256K1_N
    u2 = (s * r_inv) % _SECP256K1_N

    pub_point = _point_add_affine(_point_mul(u1, _SECP256K1_G), _point_mul(u2, r_point))
    if pub_point is None:
        return None

    pub_bytes = pub_point[0].to_bytes(32, "big") + pub_point[1].to_bytes(32, "big")
    return "0x" + keccak256(pub_bytes)[-20:].hex()


def verify_human_decision_signature(
    *,
    chain_id: int,
    anchor_address: str,
    receipt_hash: str,
    proposal_hash: str,
    decision_type: str | int,
    operator_id_hash: str,
    rationale_hash: str,
    consent_scope: str,
    decided_at: int,
    operator_pubkey: str,
    signature: str | bytes,
    signature_scheme: str = SCHEME_ECDSA_SECP256K1,
) -> bool:
    """Verifica criptograficamente assinatura ECDSA secp256k1 low-s de `HumanDecision`."""
    try:
        scheme = normalize_bytes32(signature_scheme, "signature_scheme")
        if scheme != SCHEME_ECDSA_SECP256K1:
            return False
        expected_signer = normalize_address(operator_pubkey, "operator_pubkey")
        if expected_signer == ZERO_ADDRESS:
            return False
        digest = compute_human_decision_digest(
            chain_id=chain_id,
            anchor_address=anchor_address,
            receipt_hash=receipt_hash,
            proposal_hash=proposal_hash,
            decision_type=decision_type,
            operator_id_hash=operator_id_hash,
            rationale_hash=rationale_hash,
            consent_scope=consent_scope,
            decided_at=decided_at,
        )
    except (TypeError, ValueError):
        return False

    recovered = ecrecover_secp256k1(digest, signature)
    return recovered is not None and recovered == expected_signer


# ---------------------------------------------------------------------------
# Contrato obrigatório de `workload_id` em recibos atestados e guarda de TCB
# ---------------------------------------------------------------------------

WORKLOAD_ATTESTED_RECEIPT_DOMAIN: str = "AGI_N1_WORKLOAD_ATTESTED_RECEIPT_V1"
FORBIDDEN_PROPOSAL_GENERATOR_PREFIXES: tuple[str, ...] = (
    "agi_core.copilot",
    "agi_n1_copilot",
    "arkhe_runtime",
    "arkhe",
)
ALLOWED_RECEIPT_KERNEL_MODULES: frozenset[str] = frozenset(
    {
        "agi_core",
        "agi_core.receipt_kernel",
    }
)
ERR_MISSING_WORKLOAD_ID: str = "MISSING_OR_INVALID_WORKLOAD_ID"
ERR_TCB_ISOLATION_VIOLATION: str = "TCB_ISOLATION_VIOLATION"


class ReceiptWorkloadError(ValueError):
    """Erro determinístico fail-closed para `workload_id` ausente, inválido ou assinatura divergente."""


class TcbIsolationError(AssertionError):
    """Erro determinístico fail-closed quando módulos do gerador de propostas vazam no TCB."""


@dataclass(frozen=True)
class WorkloadAttestedReceipt:
    """Contrato canônico de recibo atestado com `workload_id` obrigatório e vinculação criptográfica."""

    receipt: AgiN1ReceiptSealed
    workload_id: str
    signer: str
    signature: str
    signature_scheme: str = SCHEME_ECDSA_SECP256K1

    def __post_init__(self) -> None:
        if not isinstance(self.receipt, AgiN1ReceiptSealed):
            raise ReceiptWorkloadError(
                "FAIL_CLOSED: campo receipt deve ser uma instância de AgiN1ReceiptSealed"
            )
        wid = normalize_workload_id(self.workload_id, "workload_id")
        try:
            signer_norm = normalize_address(self.signer, "signer")
        except (TypeError, ValueError) as exc:
            raise ReceiptWorkloadError(f"FAIL_CLOSED: campo signer inválido: {exc}") from exc
        if signer_norm == ZERO_ADDRESS:
            raise ReceiptWorkloadError("FAIL_CLOSED: campo signer não pode ser ZERO_ADDRESS")

        try:
            scheme_norm = normalize_bytes32(self.signature_scheme, "signature_scheme")
        except (TypeError, ValueError) as exc:
            raise ReceiptWorkloadError(
                f"FAIL_CLOSED: campo signature_scheme inválido: {exc}"
            ) from exc
        if scheme_norm != SCHEME_ECDSA_SECP256K1:
            raise ReceiptWorkloadError(
                f"FAIL_CLOSED: signature_scheme não suportado: {scheme_norm}"
            )

        if not isinstance(self.signature, str) or not self.signature:
            raise ReceiptWorkloadError("FAIL_CLOSED: campo signature obrigatório ausente ou vazio")
        sig_cleaned = self.signature.lower()
        sig_hex = sig_cleaned[2:] if sig_cleaned.startswith("0x") else sig_cleaned
        if _HEX_130_ASCII_RE.fullmatch(sig_hex) is None:
            raise ReceiptWorkloadError(
                "FAIL_CLOSED: campo signature inválido (esperados 65 bytes / 130 hex chars ASCII estritos)"
            )
        bytes.fromhex(sig_hex)

        object.__setattr__(self, "workload_id", wid)
        object.__setattr__(self, "signer", signer_norm)
        object.__setattr__(self, "signature", "0x" + sig_hex)
        object.__setattr__(self, "signature_scheme", scheme_norm)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> WorkloadAttestedReceipt:
        """Constrói `WorkloadAttestedReceipt` exigindo `workload_id` obrigatório em modo fail-closed."""
        if not isinstance(data, Mapping):
            raise ReceiptWorkloadError(
                "FAIL_CLOSED: payload do recibo atestado deve ser um mapeamento"
            )
        wid = normalize_workload_id(data.get("workload_id"), "workload_id")
        try:
            sealed = AgiN1ReceiptSealed.from_mapping(data)
        except (KeyError, TypeError, ValueError) as exc:
            raise ReceiptWorkloadError(
                f"FAIL_CLOSED: campos canônicos do recibo selado ausentes ou inválidos: {exc}"
            ) from exc

        signer = data.get("signer")
        if not isinstance(signer, str) or not signer.strip():
            raise ReceiptWorkloadError("FAIL_CLOSED: campo obrigatório ausente ou vazio: signer")

        signature = data.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            raise ReceiptWorkloadError("FAIL_CLOSED: campo obrigatório ausente ou vazio: signature")

        signature_scheme = data.get("signature_scheme", SCHEME_ECDSA_SECP256K1)
        if not isinstance(signature_scheme, str) or not signature_scheme.strip():
            raise ReceiptWorkloadError(
                "FAIL_CLOSED: campo signature_scheme inválido no recibo atestado"
            )

        return cls(
            receipt=sealed,
            workload_id=wid,
            signer=signer,
            signature=signature,
            signature_scheme=signature_scheme,
        )


def normalize_workload_id(value: Any, name: str = "workload_id") -> str:
    """Normaliza e valida `workload_id` como `bytes32` obrigatório e estritamente não-nulo."""
    if not isinstance(value, str) or not value.strip():
        raise ReceiptWorkloadError(
            f"FAIL_CLOSED [{ERR_MISSING_WORKLOAD_ID}]: campo obrigatório {name} ausente ou vazio"
        )
    try:
        normalized = normalize_bytes32(value.strip(), name)
    except ValueError as exc:
        raise ReceiptWorkloadError(f"FAIL_CLOSED [{ERR_MISSING_WORKLOAD_ID}]: {exc}") from exc
    if normalized == ZERO_BYTES32:
        raise ReceiptWorkloadError(
            f"FAIL_CLOSED [{ERR_MISSING_WORKLOAD_ID}]: campo {name} não pode ser ZERO_BYTES32"
        )
    return normalized


def find_forbidden_proposal_generator_modules(
    loaded_modules: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    """Retorna módulos carregados do gerador de propostas que violam a fronteira de TCB."""
    modules = sys.modules if loaded_modules is None else loaded_modules
    leaked: list[str] = []
    for mod in sorted(modules.keys()):
        if any(
            mod == prefix or mod.startswith(f"{prefix}.")
            for prefix in FORBIDDEN_PROPOSAL_GENERATOR_PREFIXES
        ):
            leaked.append(mod)
            continue
        if (mod == "agi_core" or mod.startswith("agi_core.")) and (
            mod not in ALLOWED_RECEIPT_KERNEL_MODULES
        ):
            leaked.append(mod)
    return tuple(leaked)


def assert_receipt_kernel_tcb_isolated(
    loaded_modules: Mapping[str, Any] | None = None,
) -> None:
    """Enforça em modo fail-closed o isolamento de TCB de `receipt_kernel` contra geradores de propostas."""
    leaked = find_forbidden_proposal_generator_modules(loaded_modules)
    if leaked:
        raise TcbIsolationError(
            f"FAIL_CLOSED [{ERR_TCB_ISOLATION_VIOLATION}]: violação de isolamento de TCB "
            f"em receipt_kernel; módulos proibidos carregados: {list(leaked)}"
        )


def compute_workload_receipt_digest(
    receipt: AgiN1ReceiptSealed | Mapping[str, Any],
    workload_id: str,
) -> str:
    """Calcula o digest Keccak-256 com separação de domínio vinculando `receiptHash` e `workload_id`."""
    normalized_wid = normalize_workload_id(workload_id, "workload_id")
    receipt_hash = rederive_receipt_hash(receipt)
    encoded = _abi_encode_fields(
        [
            (True, _enc_string(WORKLOAD_ATTESTED_RECEIPT_DOMAIN)),
            (False, _enc_bytes32(receipt_hash)),
            (False, _enc_bytes32(normalized_wid)),
        ]
    )
    return keccak256_hex(encoded)


def sign_workload_receipt(
    private_key_hex: str,
    receipt: AgiN1ReceiptSealed | Mapping[str, Any],
    workload_id: str,
) -> str:
    """Assina em secp256k1 low-s o payload canônico vinculando `receiptHash` e `workload_id`."""
    digest = compute_workload_receipt_digest(receipt, workload_id)
    return sign_digest_secp256k1(private_key_hex, digest)


def verify_workload_receipt(
    receipt: WorkloadAttestedReceipt | Mapping[str, Any],
    *,
    expected_workload_id: str | None = None,
    loaded_modules: Mapping[str, Any] | None = None,
) -> str:
    """Verifica isolamento de TCB, obrigatoriedade de `workload_id` e assinatura criptográfica do recibo."""
    assert_receipt_kernel_tcb_isolated(loaded_modules=loaded_modules)

    declared_receipt_hash: Any = None
    if isinstance(receipt, WorkloadAttestedReceipt):
        attested = receipt
    elif isinstance(receipt, Mapping):
        attested = WorkloadAttestedReceipt.from_mapping(receipt)
        declared_receipt_hash = receipt.get("receipt_hash")
    else:
        raise ReceiptWorkloadError(
            "FAIL_CLOSED: recibo deve ser WorkloadAttestedReceipt ou mapeamento compatível"
        )

    if expected_workload_id is not None:
        pinned_wid = normalize_workload_id(expected_workload_id, "expected_workload_id")
        if attested.workload_id != pinned_wid:
            raise ReceiptWorkloadError(
                "FAIL_CLOSED: divergência de workload_id fixado: "
                f"esperado={pinned_wid}, recebido={attested.workload_id}"
            )

    if declared_receipt_hash is not None:
        try:
            declared_norm = normalize_bytes32(str(declared_receipt_hash), "receipt_hash")
        except ValueError as exc:
            raise ReceiptWorkloadError(
                f"FAIL_CLOSED: receipt_hash declarado inválido: {exc}"
            ) from exc
        rederived = rederive_receipt_hash(attested.receipt)
        if declared_norm != rederived:
            raise ReceiptWorkloadError(
                "FAIL_CLOSED: receipt_hash declarado diverge dos 19 campos selados: "
                f"declarado={declared_norm}, rederivado={rederived}"
            )

    digest = compute_workload_receipt_digest(attested.receipt, attested.workload_id)
    recovered = ecrecover_secp256k1(digest, attested.signature)
    if recovered is None or recovered != attested.signer:
        raise ReceiptWorkloadError(
            "FAIL_CLOSED: assinatura ECDSA secp256k1 low-s inválida ou divergente "
            f"para workload_id={attested.workload_id}"
        )
    return digest


# ---------------------------------------------------------------------------
# Normalização Unicode anti-evasão para detecção de PII (LGPD / UTS #39)
# ---------------------------------------------------------------------------

_PII_INVISIBLE_AND_BIDI_CHARS: frozenset[str] = frozenset(
    {
        "\u00ad",  # SOFT HYPHEN
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u061c",  # ARABIC LETTER MARK
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u17b4",  # KHMER VOWEL INHERENT AQ
        "\u17b5",  # KHMER VOWEL INHERENT AA
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2060",  # WORD JOINER
        "\u2061",  # FUNCTION APPLICATION
        "\u2062",  # INVISIBLE TIMES
        "\u2063",  # INVISIBLE SEPARATOR
        "\u2064",  # INVISIBLE PLUS
        "\u2065",  # UNASSIGNED INVISIBLE FORMAT
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\u206a",  # INHIBIT SYMMETRIC SWAPPING
        "\u206b",  # ACTIVATE SYMMETRIC SWAPPING
        "\u206c",  # INHIBIT ARABIC FORM SHAPING
        "\u206d",  # ACTIVATE ARABIC FORM SHAPING
        "\u206e",  # NATIONAL DIGIT SHAPES
        "\u206f",  # NOMINAL DIGIT SHAPES
        "\u2800",  # BRAILLE PATTERN BLANK
        "\u3164",  # HANGUL FILLER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        *(chr(cp) for cp in range(0xFE00, 0xFE10)),  # VARIATION SELECTORS
        *(chr(cp) for cp in range(0xE0000, 0xE0080)),  # TAGS
        *(chr(cp) for cp in range(0xE0100, 0xE01F0)),  # VARIATION SELECTORS SUPPLEMENT
    }
)

# Tabela determinística de folding de homóglifos UTS #39 (cirílico, grego e pontuação confusável -> ASCII).
_PII_UTS39_HOMOGLYPH_MAP: Mapping[str, str] = {
    # Cirílico maiúsculo
    "\u0410": "A",
    "\u0412": "B",
    "\u0421": "C",
    "\u0415": "E",
    "\u041d": "H",
    "\u0406": "I",
    "\u0407": "I",
    "\u04c0": "I",
    "\u0408": "J",
    "\u041a": "K",
    "\u041c": "M",
    "\u041e": "O",
    "\u0420": "P",
    "\u051a": "Q",
    "\u0405": "S",
    "\u0422": "T",
    "\u0474": "V",
    "\u051c": "W",
    "\u0425": "X",
    "\u0423": "Y",
    "\u04ae": "Y",
    # Cirílico minúsculo
    "\u0430": "a",
    "\u0432": "b",
    "\u0441": "c",
    "\u0501": "d",
    "\u0435": "e",
    "\u04bd": "e",
    "\u043d": "h",
    "\u04bb": "h",
    "\u0456": "i",
    "\u0457": "i",
    "\u0458": "j",
    "\u043a": "k",
    "\u04cf": "l",
    "\u043c": "m",
    "\u043e": "o",
    "\u0440": "p",
    "\u051b": "q",
    "\u0455": "s",
    "\u0442": "t",
    "\u0475": "v",
    "\u051d": "w",
    "\u0445": "x",
    "\u0443": "y",
    "\u04af": "y",
    # Grego maiúsculo
    "\u0391": "A",
    "\u0392": "B",
    "\u03f9": "C",
    "\u0395": "E",
    "\u0397": "H",
    "\u0399": "I",
    "\u037f": "J",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u0396": "Z",
    # Grego minúsculo
    "\u03b1": "a",
    "\u03b2": "b",
    "\u03c2": "c",
    "\u03f2": "c",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03f3": "j",
    "\u03ba": "k",
    "\u03bc": "m",
    "\u03b7": "n",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03bd": "v",
    "\u03c7": "x",
    "\u03b6": "z",
    # Pontuação confusável (UTS #39 -> ASCII)
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
    "\u2024": ".",
    "\u3002": ".",
    "\u2044": "/",
    "\u2215": "/",
}

_PII_INVISIBLE_TRANSLATION_TABLE: dict[int, None] = {
    ord(ch): None for ch in _PII_INVISIBLE_AND_BIDI_CHARS
}

_PII_NORMALIZATION_TRANSLATION_TABLE: dict[int, str | None] = {
    **_PII_INVISIBLE_TRANSLATION_TABLE,
    **{ord(src): dst for src, dst in _PII_UTS39_HOMOGLYPH_MAP.items()},
}


def normalize_for_pii_detection(text: str) -> str:
    """Normaliza texto somente para leitura na detecção de PII (invisíveis/fillers/bidi/Cf + NFKC + UTS #39 + strip `Mn`)."""
    cleaned = text.translate(_PII_INVISIBLE_TRANSLATION_TABLE)
    folded = unicodedata.normalize("NFKC", cleaned).translate(_PII_NORMALIZATION_TRANSLATION_TABLE)
    nfd = unicodedata.normalize("NFD", folded)
    return "".join(ch for ch in nfd if unicodedata.category(ch) not in ("Mn", "Cf"))


__all__ = [
    "AGI_N1_RECEIPT_SEALED_SIGNATURE",
    "AGI_N1_RECEIPT_SEALED_TOPIC0",
    "ALLOWED_RECEIPT_KERNEL_MODULES",
    "APPROVED_CODE",
    "CANONICAL_EFFECT_STATES",
    "CANONICAL_EFFECT_TRANSITIONS",
    "EFFECT_LEDGER_SCHEMA_DOMAIN",
    "EFFECT_LEDGER_SCHEMA_VERSION",
    "EFFECT_LEDGER_TRANSITION_DOMAIN",
    "ERR_MISSING_WORKLOAD_ID",
    "ERR_TCB_ISOLATION_VIOLATION",
    "FORBIDDEN_MODEL_ALIASES",
    "FORBIDDEN_PROPOSAL_GENERATOR_PREFIXES",
    "HUMAN_DECISION_TYPE_TO_UINT8",
    "SCHEME_ECDSA_SECP256K1",
    "WORKLOAD_ATTESTED_RECEIPT_DOMAIN",
    "ZERO_ADDRESS",
    "ZERO_BYTES32",
    "AgiN1ReceiptSealed",
    "EffectLedgerError",
    "EffectLedgerState",
    "EffectLedgerTransitionRecord",
    "ReceiptWorkloadError",
    "TcbIsolationError",
    "WorkloadAttestedReceipt",
    "abi_encode_receipt_19_fields",
    "abi_encode_string",
    "assert_receipt_kernel_tcb_isolated",
    "canonical_effect_ledger_schema_digest",
    "canonical_effect_ledger_schema_json",
    "compute_human_decision_digest",
    "compute_mmr_root",
    "compute_workload_receipt_digest",
    "decode_agi_n1_receipt_sealed_log",
    "ecrecover_secp256k1",
    "encode_address",
    "encode_bool",
    "encode_bytes",
    "encode_bytes32",
    "encode_bytes32_array",
    "encode_uint256",
    "find_forbidden_proposal_generator_modules",
    "keccak256",
    "keccak256_hex",
    "normalize_address",
    "normalize_bytes32",
    "normalize_for_pii_detection",
    "normalize_workload_id",
    "pad32",
    "parse_effect_ledger_transition_json",
    "parse_effect_state",
    "private_key_to_address",
    "read_abi_bytes32",
    "read_abi_dynamic_bytes",
    "read_abi_uint",
    "read_abi_word",
    "rederive_receipt_hash",
    "serialize_effect_ledger_transition_json",
    "sign_digest_secp256k1",
    "sign_workload_receipt",
    "validate_effect_ledger_boundary_payload",
    "validate_effect_transition",
    "verify_effect_ledger_transition_for_receipt",
    "verify_human_decision_signature",
    "verify_workload_receipt",
]
