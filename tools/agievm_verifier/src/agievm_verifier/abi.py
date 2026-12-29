"""Codec ABI canônico em Python puro (zero-web3) derivado do manifesto `agievm-abi-v1`.

Deriva seletores de função e tópicos de evento diretamente dos artefatos JSON
sincronizados de `rafael-arkhe/arkhe-chain/contracts/agievm/abi/manifest.json`:
- `IChatModel`: `Answer(bytes read, bytes reply, bytes32 seed)`, `chat(bytes)`,
  `replay(bytes,bytes32)`, `card()`.
- `ModelRegistry`: `resolve(bytes32)`, `setModel(bytes32,address)`.
- `ActionGate`: `computeMessageHash`, `computeTypedMessageHash`, `executeAction`
  (8 e 10 campos), `executeTypedAction` (11 campos), `GateResult`, `ReceiptAnchored`,
  `ActionReceiptAnchored` e getters imutáveis.
- `SafetyPlane`: `evaluateAction(bytes32,bytes32,bytes32)`, `isActionAllowed(bytes32,bytes32)`,
  `recordSignedSafetyVeto`, `getSignedSafetyVeto`.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

from .agi_n1_receipt_canon import loads_strict_json_object

try:
    from eth_hash.auto import keccak as _eth_hash_keccak
except ModuleNotFoundError:
    _eth_hash_keccak = None

EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"

ACTION_TYPE_CHAT = 0
ACTION_TYPE_TOOL_CALL = 1
ACTION_TYPE_STATE_TRANSITION = 2
VALID_ACTION_TYPES: tuple[int, ...] = (
    ACTION_TYPE_CHAT,
    ACTION_TYPE_TOOL_CALL,
    ACTION_TYPE_STATE_TRANSITION,
)
ACTION_TYPE_NAMES: dict[int, str] = {
    ACTION_TYPE_CHAT: "CHAT",
    ACTION_TYPE_TOOL_CALL: "TOOL_CALL",
    ACTION_TYPE_STATE_TRANSITION: "STATE_TRANSITION",
}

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


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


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
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                )
        state[0] ^= rc


def _keccak256_pure(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) apenas com biblioteca padrão Python."""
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
        _keccak_f1600(state)

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


class AbiError(ValueError):
    """Erro de codificação ou decodificação ABI canônica."""


class AbiEncodingError(AbiError):
    """Erro ao codificar argumentos no formato ABI do Solidity."""


class AbiDecodingError(AbiError):
    """Erro ao decodificar retorno ou evento no formato ABI do Solidity."""


def keccak256(data: bytes) -> bytes:
    """Calcula o hash Keccak-256 de 32 bytes (usa `eth_hash` quando disponível, senão stdlib)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("keccak256 espera bytes")
    raw = bytes(data)
    if _eth_hash_keccak is not None:
        return bytes(_eth_hash_keccak(raw))
    return _keccak256_pure(raw)


def function_selector(signature: str) -> bytes:
    """Retorna o seletor ABI de 4 bytes (`keccak256(signature)[:4]`)."""
    return keccak256(signature.encode("utf-8"))[:4]


def event_topic(signature: str) -> bytes:
    """Retorna o topic0 de 32 bytes de um evento Solidity."""
    return keccak256(signature.encode("utf-8"))


# ---------------------------------------------------------------------------
# Carregador orientado a manifesto (`agievm-abi-v1`, zero-web3)
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def load_abi_manifest() -> dict[str, Any]:
    """Carrega o manifesto `agievm-abi-v1` empacotado no verificador."""
    manifest_file = resources.files("agievm_verifier").joinpath("abi", "manifest.json")
    try:
        return loads_strict_json_object(
            manifest_file.read_text(encoding="utf-8"),
            context="manifesto ABI",
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise AbiError(f"FAIL_CLOSED: manifesto ABI inválido: {exc}") from exc


@lru_cache(maxsize=32)
def load_contract_abi(contract_name: str) -> list[dict[str, Any]]:
    """Carrega a lista ABI JSON de um contrato listado no manifesto `agievm-abi-v1`."""
    manifest = load_abi_manifest()
    contracts = manifest.get("contracts", {})
    if contract_name not in contracts:
        raise FileNotFoundError(
            f"Contrato {contract_name!r} não encontrado no manifesto {EXPECTED_ABI_SCHEMA_VERSION}"
        )
    filename = contracts[contract_name]["file"]
    abi_file = resources.files("agievm_verifier").joinpath("abi", filename)
    try:
        artifact = loads_strict_json_object(
            abi_file.read_text(encoding="utf-8"),
            context=f"artefato ABI {filename}",
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise AbiError(f"FAIL_CLOSED: artefato ABI {filename} inválido: {exc}") from exc
    abi = artifact.get("abi")
    if not isinstance(abi, list):
        raise AbiError(f"Campo 'abi' inválido no artefato {filename}")
    return abi


def verify_pinned_abis() -> dict[str, tuple[str, str]]:
    """Valida todos os artefatos `agievm-abi-v1` empacotados contra `manifest.json`."""
    manifest = load_abi_manifest()
    if manifest.get("schema_version") != EXPECTED_ABI_SCHEMA_VERSION:
        raise AbiError(
            f"schema_version inválido: esperado {EXPECTED_ABI_SCHEMA_VERSION!r}, "
            f"obtido {manifest.get('schema_version')!r}"
        )
    verified: dict[str, tuple[str, str]] = {}
    for contract_name, expected in manifest["contracts"].items():
        abi_file = resources.files("agievm_verifier").joinpath("abi", expected["file"])
        raw_bytes = abi_file.read_bytes()
        file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            artifact = loads_strict_json_object(
                raw_bytes.decode("utf-8"),
                context=f"artefato ABI {expected['file']}",
            )
        except (UnicodeDecodeError, ValueError) as exc:
            raise AbiError(f"FAIL_CLOSED: artefato ABI {expected['file']} inválido: {exc}") from exc
        abi_entries = artifact.get("abi")
        if not isinstance(abi_entries, list):
            raise AbiError(f"FAIL_CLOSED: campo 'abi' inválido no artefato {expected['file']}")
        canonical = json.dumps(
            abi_entries, separators=(",", ":"), sort_keys=True, allow_nan=False
        ).encode("utf-8")
        abi_sha256 = hashlib.sha256(canonical).hexdigest()
        if (
            file_sha256 != expected["file_sha256"]
            or abi_sha256 != expected["abi_sha256"]
            or artifact.get("abi_sha256") != expected["abi_sha256"]
        ):
            raise AbiError(
                f"Divergência de hash na ABI fixada {contract_name}: "
                f"obtido=(abi={abi_sha256}, file={file_sha256}), "
                f"esperado=(abi={expected['abi_sha256']}, file={expected['file_sha256']})"
            )
        verified[contract_name] = (abi_sha256, file_sha256)
    return verified


def canonical_abi_type(param: dict[str, Any]) -> str:
    """Formata o tipo ABI canônico de um parâmetro (incluindo tuplas aninhadas)."""
    param_type = str(param["type"])
    if param_type == "tuple":
        inner = ",".join(canonical_abi_type(c) for c in param.get("components", []))
        return f"({inner})"
    if param_type.startswith("tuple["):
        suffix = param_type[len("tuple") :]
        inner = ",".join(canonical_abi_type(c) for c in param.get("components", []))
        return f"({inner}){suffix}"
    return param_type


def canonical_signature(entry: dict[str, Any]) -> str:
    """Constrói a assinatura Solidity canônica de uma entrada `function` ou `event`."""
    input_types = ",".join(canonical_abi_type(inp) for inp in entry.get("inputs", []))
    return f"{entry['name']}({input_types})"


def _resolve_abi_signature(
    contract_name: str,
    entry_type: str,
    name: str,
    input_types: tuple[str, ...] | None = None,
) -> str:
    abi = load_contract_abi(contract_name)
    matches = [
        entry for entry in abi if entry.get("type") == entry_type and entry.get("name") == name
    ]
    if input_types is not None:
        target = f"{name}({','.join(input_types)})"
        matches = [entry for entry in matches if canonical_signature(entry) == target]
    if not matches:
        raise AbiError(
            f"{entry_type} {name!r} (inputs={input_types}) não encontrado na ABI de {contract_name}"
        )
    if len(matches) > 1:
        sigs = [canonical_signature(m) for m in matches]
        raise AbiError(
            f"{entry_type} {name!r} ambíguo em {contract_name}; especifique input_types entre {sigs}"
        )
    return canonical_signature(matches[0])


def signature_from_abi(
    contract_name: str,
    entry_type: str,
    name: str,
    *,
    input_types: tuple[str, ...] | None = None,
) -> str:
    """Retorna a assinatura Solidity canônica derivada do artefato JSON `agievm-abi-v1`."""
    return _resolve_abi_signature(contract_name, entry_type, name, input_types)


def selector_from_abi(
    contract_name: str,
    function_name: str,
    *,
    input_types: tuple[str, ...] | None = None,
) -> bytes:
    """Deriva o seletor de 4 bytes de uma função a partir do artefato JSON `agievm-abi-v1`."""
    return function_selector(
        _resolve_abi_signature(contract_name, "function", function_name, input_types)
    )


def event_topic_from_abi(
    contract_name: str,
    event_name: str,
    *,
    input_types: tuple[str, ...] | None = None,
) -> bytes:
    """Deriva o topic0 de 32 bytes de um evento a partir do artefato JSON `agievm-abi-v1`."""
    return event_topic(_resolve_abi_signature(contract_name, "event", event_name, input_types))


_STRICT_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _decode_strict_hex(
    clean_hex: str,
    *,
    expected_len: int | None = None,
    allow_empty: bool = False,
    pad_odd: bool = False,
    field_name: str = "hex",
) -> bytes:
    """Valida dígitos hexadecimais ASCII estritos em O(L) antes de `bytes.fromhex()`."""
    if not clean_hex:
        if not allow_empty:
            raise ValueError(f"{field_name} hexadecimal vazio")
        raw = b""
    else:
        if _STRICT_HEX_RE.fullmatch(clean_hex) is None:
            raise ValueError(f"{field_name} hexadecimal inválido: {clean_hex!r}")
        normalized = ("0" + clean_hex) if (pad_odd and len(clean_hex) % 2 != 0) else clean_hex
        if len(normalized) % 2 != 0:
            raise ValueError(f"{field_name} hexadecimal inválido: {clean_hex!r}")
        raw = bytes.fromhex(normalized)
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(
            f"{field_name} deve ter exatamente {expected_len} bytes (obtido {len(raw)})"
        )
    return raw


def hex_to_bytes(value: str | bytes, expected_len: int | None = None) -> bytes:
    """Converte string hexadecimal (com ou sem `0x`) ou `bytes` para `bytes`."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    elif isinstance(value, str):
        cleaned = value[2:] if value.startswith(("0x", "0X")) else value
        try:
            raw = _decode_strict_hex(
                cleaned,
                allow_empty=True,
                pad_odd=True,
                field_name="hex",
            )
        except ValueError as exc:
            raise AbiError(f"Hexadecimal inválido: {value!r}") from exc
    else:
        raise TypeError(f"Esperado bytes ou str hexadecimal, obtido {type(value).__name__}")

    if expected_len is not None and len(raw) != expected_len:
        raise AbiError(f"Tamanho inválido: esperado {expected_len} bytes, obtido {len(raw)}")
    return raw


def bytes_to_hex(value: bytes) -> str:
    """Formata bytes como string hexadecimal prefixada com `0x`."""
    return "0x" + value.hex()


# ---------------------------------------------------------------------------
# Códigos canônicos de decisão e esquemas de assinatura (ReasonCodes.sol)
# ---------------------------------------------------------------------------


# Raiz SHA-256 canônica de `formal/constitutional_invariants.json` (INV-ARKHE-01..18).
CANONICAL_CONSTITUTIONAL_ROOT: bytes = bytes.fromhex(
    "c5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e"
)


class ReasonCodes:
    """Constantes `bytes32` canônicas de `ReasonCodes.sol`."""

    APPROVED: bytes = keccak256(b"APPROVED")
    SAFETY_VETO: bytes = keccak256(b"SAFETY_VETO")
    REJECTED_SAFETY_PLANE: bytes = keccak256(b"REJECTED_SAFETY_PLANE")
    REJECTED_INDETERMINATE: bytes = keccak256(b"REJECTED_INDETERMINATE")
    REJECTED_UNSUPPORTED_SIGNATURE_SCHEME: bytes = keccak256(
        b"REJECTED_UNSUPPORTED_SIGNATURE_SCHEME"
    )
    REJECTED_INVALID_SIGNATURE: bytes = keccak256(b"REJECTED_INVALID_SIGNATURE")
    REJECTED_REPLAY_NONCE: bytes = keccak256(b"REJECTED_REPLAY_NONCE")
    REJECTED_UNKNOWN_MODEL: bytes = keccak256(b"REJECTED_UNKNOWN_MODEL")
    REJECTED_UNPINNED_SKILL: bytes = keccak256(b"REJECTED_UNPINNED_SKILL")
    REJECTED_REVOKED_SKILL: bytes = keccak256(b"REJECTED_REVOKED_SKILL")
    REJECTED_SKILL_HASH_MISMATCH: bytes = keccak256(b"REJECTED_SKILL_HASH_MISMATCH")
    REJECTED_POLICY_SCOPE_MISMATCH: bytes = keccak256(b"REJECTED_POLICY_SCOPE_MISMATCH")
    REJECTED_STALE_POLICY_EPOCH: bytes = keccak256(b"REJECTED_STALE_POLICY_EPOCH")
    REJECTED_GAS_LIMIT_EXCEEDED: bytes = keccak256(b"REJECTED_GAS_LIMIT_EXCEEDED")
    REJECTED_WORKLOAD_ID_MISMATCH: bytes = keccak256(b"REJECTED_WORKLOAD_ID_MISMATCH")
    WARDEN_HOLD: bytes = keccak256(b"WARDEN_HOLD")
    REJECTED_AXIOMATIC_INVARIANT: bytes = keccak256(b"REJECTED_AXIOMATIC_INVARIANT")
    REJECTED_SEAM_S6_UNAVAILABLE: bytes = keccak256(b"REJECTED_SEAM_S6_UNAVAILABLE")

    SCHEME_ECDSA_SECP256K1: bytes = keccak256(b"ECDSA_SECP256K1")
    SCHEME_ED25519: bytes = keccak256(b"ED25519")


# ---------------------------------------------------------------------------
# Seletores de função e tópicos de evento derivados de `agievm-abi-v1`
# ---------------------------------------------------------------------------

# IChatModel
SELECTOR_CHAT: bytes = selector_from_abi("IChatModel", "chat")
SELECTOR_REPLAY: bytes = selector_from_abi("IChatModel", "replay")
SELECTOR_CARD: bytes = selector_from_abi("IChatModel", "card")

# ModelRegistry
SELECTOR_RESOLVE: bytes = selector_from_abi("ModelRegistry", "resolve")
SELECTOR_SET_MODEL: bytes = selector_from_abi("ModelRegistry", "setModel")

# ActionGate (Stage 0 + V2 consolidado no manifesto; legados Stage 3 preservados por assinatura)
SELECTOR_COMPUTE_MESSAGE_HASH: bytes = selector_from_abi(
    "ActionGate",
    "computeMessageHash",
    input_types=("bytes32", "bytes32", "uint256", "bytes", "uint64"),
)
SELECTOR_COMPUTE_REQUEST_V2_MESSAGE_HASH: bytes = selector_from_abi(
    "ActionGate", "computeRequestV2MessageHash"
)
SELECTOR_COMPUTE_SKILL_MESSAGE_HASH: bytes = function_selector(
    "computeMessageHash(bytes32,bytes32,uint256,bytes,bytes32,bytes32)"
)
SELECTOR_COMPUTE_TYPED_MESSAGE_HASH: bytes = function_selector(
    "computeTypedMessageHash(bytes32,bytes32,uint256,bytes,uint8,string,bytes32)"
)
SELECTOR_EXECUTE_ACTION: bytes = selector_from_abi(
    "ActionGate",
    "executeAction",
    input_types=("bytes32", "bytes32", "uint256", "bytes", "bytes", "bytes", "bytes32", "uint64"),
)
SELECTOR_EXECUTE_REQUEST_V2: bytes = selector_from_abi("ActionGate", "executeRequestV2")
SELECTOR_EXECUTE_SKILL_ACTION: bytes = function_selector(
    "executeAction(bytes32,bytes32,uint256,bytes,bytes32,bytes32,bytes,bytes,bytes32)"
)
SELECTOR_EXECUTE_TYPED_ACTION: bytes = function_selector(
    "executeTypedAction((bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint8,string,bytes32))"
)
SELECTOR_SAFETY_PLANE: bytes = selector_from_abi("ActionGate", "safetyPlane")
SELECTOR_SIGNATURE_VERIFIER: bytes = selector_from_abi("ActionGate", "signatureVerifier")
SELECTOR_MODEL_REGISTRY: bytes = selector_from_abi("ActionGate", "modelRegistry")
SELECTOR_GATE_VERSION: bytes = selector_from_abi("ActionGate", "gateVersion")
SELECTOR_POLICY_ID: bytes = selector_from_abi("ActionGate", "policyId")
SELECTOR_LAST_NONCE: bytes = selector_from_abi("ActionGate", "lastNonce")

# SafetyPlane (ISafetyPlane)
SELECTOR_EVALUATE_ACTION: bytes = selector_from_abi(
    "SafetyPlane",
    "evaluateAction",
    input_types=("bytes32", "bytes32", "bytes32"),
)
SELECTOR_EVALUATE_ACTION_SCOPED: bytes = function_selector(
    "evaluateAction(bytes32,bytes32,bytes32,bytes32)"
)
SELECTOR_RECORD_SIGNED_SAFETY_VETO: bytes = selector_from_abi(
    "SafetyPlane", "recordSignedSafetyVeto"
)
SELECTOR_GET_SIGNED_SAFETY_VETO: bytes = selector_from_abi("SafetyPlane", "getSignedSafetyVeto")

# ISeamS6 (Camada L7 constitucional)
SELECTOR_EVALUATE_SEAM_S6: bytes = selector_from_abi("ISeamS6", "evaluateSeamS6")

# ISignatureVerifier (contrato externo fora dos 7 artefatos do manifesto)
SELECTOR_VERIFY: bytes = function_selector("verify(bytes32,bytes,bytes,bytes32)")

# Eventos (ActionGate + WormGraphReceiptAnchor)
RECEIPT_ANCHORED_SIGNATURE: str = signature_from_abi("ActionGate", "event", "ReceiptAnchored")
RECEIPT_ANCHORED_TOPIC: bytes = event_topic_from_abi("ActionGate", "ReceiptAnchored")
ACTION_RECEIPT_V2_ANCHORED_SIGNATURE: str = signature_from_abi(
    "ActionGate", "event", "ActionReceiptV2Anchored"
)
ACTION_RECEIPT_V2_ANCHORED_TOPIC: bytes = event_topic_from_abi(
    "ActionGate", "ActionReceiptV2Anchored"
)
ACTION_RECEIPT_ANCHORED_SIGNATURE: str = "ActionReceiptAnchored(bytes32,bytes32,bytes32,uint8,string,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
ACTION_RECEIPT_ANCHORED_TOPIC: bytes = event_topic(ACTION_RECEIPT_ANCHORED_SIGNATURE)
WORMGRAPH_RECEIPT_ANCHORED_SIGNATURE: str = (
    "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)"
)
WORMGRAPH_RECEIPT_ANCHORED_TOPIC: bytes = event_topic(WORMGRAPH_RECEIPT_ANCHORED_SIGNATURE)


# ---------------------------------------------------------------------------
# Primitivas ABI canônicas (alinhadas em palavras de 32 bytes)
# ---------------------------------------------------------------------------


def _require_word(data: bytes, offset: int) -> bytes:
    if offset < 0 or offset + 32 > len(data):
        raise AbiDecodingError(
            f"Buffer ABI truncado ao ler palavra em offset={offset} (tamanho={len(data)})"
        )
    return data[offset : offset + 32]


def encode_uint256(value: int) -> bytes:
    """Codifica `uint256` em 32 bytes big-endian."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise AbiEncodingError(f"uint256 requer int, obtido {type(value).__name__}")
    if value < 0 or value >= (1 << 256):
        raise AbiEncodingError(f"uint256 fora dos limites: {value}")
    return value.to_bytes(32, "big")


def decode_uint256(data: bytes, offset: int = 0) -> int:
    """Decodifica `uint256` em 32 bytes big-endian."""
    return int.from_bytes(_require_word(data, offset), "big")


def encode_uint64(value: int) -> bytes:
    """Codifica `uint64` em palavra ABI de 32 bytes big-endian."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise AbiEncodingError(f"uint64 requer int, obtido {type(value).__name__}")
    if value < 0 or value >= (1 << 64):
        raise AbiEncodingError(f"uint64 fora dos limites: {value}")
    return value.to_bytes(32, "big")


def decode_uint64(data: bytes, offset: int = 0) -> int:
    """Decodifica `uint64` estritamente verificando os limites de 64 bits."""
    raw = decode_uint256(data, offset)
    if raw >= (1 << 64):
        raise AbiDecodingError(f"uint64 ABI fora dos limites: {raw}")
    return raw


def encode_bool(value: bool) -> bytes:
    """Codifica `bool` como palavra de 32 bytes (0 ou 1)."""
    if not isinstance(value, bool):
        raise AbiEncodingError(f"bool requer bool, obtido {type(value).__name__}")
    return encode_uint256(1 if value else 0)


def decode_bool(data: bytes, offset: int = 0) -> bool:
    """Decodifica `bool` estritamente (0 ou 1)."""
    raw = decode_uint256(data, offset)
    if raw not in (0, 1):
        raise AbiDecodingError(f"Valor booleano ABI inválido: {raw}")
    return raw == 1


def encode_address(address: str | bytes) -> bytes:
    """Codifica `address` (20 bytes) preenchido à esquerda com 12 bytes zero."""
    raw = hex_to_bytes(address, expected_len=20)
    return (b"\x00" * 12) + raw


def decode_address(data: bytes, offset: int = 0) -> str:
    """Decodifica `address` verificando os 12 bytes superiores zerados."""
    word = _require_word(data, offset)
    if word[:12] != b"\x00" * 12:
        raise AbiDecodingError("Endereço ABI inválido: bytes superiores não zerados")
    return "0x" + word[12:].hex()


def encode_bytes32(value: bytes | str) -> bytes:
    """Codifica `bytes32` garantindo exatamente 32 bytes."""
    return hex_to_bytes(value, expected_len=32)


def decode_bytes32(data: bytes, offset: int = 0) -> bytes:
    """Decodifica `bytes32` em `offset`."""
    return _require_word(data, offset)


def encode_bytes_tail(value: bytes) -> bytes:
    """Codifica a cauda dinâmica de `bytes`: tamanho `uint256` + dados preenchidos à direita."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise AbiEncodingError(f"bytes requer bytes, obtido {type(value).__name__}")
    raw = bytes(value)
    pad_len = (32 - (len(raw) % 32)) % 32
    return encode_uint256(len(raw)) + raw + (b"\x00" * pad_len)


def decode_bytes_at(data: bytes, offset: int) -> bytes:
    """Decodifica campo dinâmico `bytes` iniciando em `offset`."""
    length = decode_uint256(data, offset)
    start = offset + 32
    end = start + length
    if end > len(data):
        raise AbiDecodingError(
            f"Campo dinâmico bytes truncado: offset={offset}, length={length}, total={len(data)}"
        )
    return data[start:end]


def encode_string_tail(value: str) -> bytes:
    """Codifica a cauda dinâmica de `string` UTF-8."""
    if not isinstance(value, str):
        raise AbiEncodingError(f"string requer str, obtido {type(value).__name__}")
    return encode_bytes_tail(value.encode("utf-8"))


def decode_string_at(data: bytes, offset: int) -> str:
    """Decodifica campo dinâmico `string` UTF-8 iniciando em `offset`."""
    raw = decode_bytes_at(data, offset)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AbiDecodingError("String ABI UTF-8 inválida") from exc


# ---------------------------------------------------------------------------
# Estruturas de domínio do Stage 0
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Answer:
    """Espelho canônico de `IChatModel.Answer(bytes read, bytes reply, bytes32 seed)`."""

    read: bytes
    reply: bytes
    seed: bytes

    def __post_init__(self) -> None:
        if len(self.seed) != 32:
            raise AbiError(f"Answer.seed deve ter 32 bytes, obtido {len(self.seed)}")


@dataclass(frozen=True)
class GateResult:
    """Espelho canônico de `ActionGate.GateResult`."""

    approved: bool
    reason_code: bytes
    receipt_hash: bytes
    chat_seed: bytes
    reply_hash: bytes
    reply: bytes


@dataclass(frozen=True)
class ReceiptAnchoredEvent:
    """Espelho canônico do evento `ActionGate.ReceiptAnchored` (9 campos, incluindo `gasUsed`)."""

    receipt_hash: bytes
    proposal_hash: bytes
    model_id: bytes
    chat_seed: bytes
    reply_hash: bytes
    gate_version: bytes
    policy_id: bytes
    signature_scheme: bytes
    gas_used: int = 0
    emitter: str | None = None


@dataclass(frozen=True)
class ActionReceiptAnchoredEvent:
    """Espelho canônico do evento Stage 3 `ActionGate.ActionReceiptAnchored` (11 campos)."""

    receipt_hash: bytes
    proposal_hash: bytes
    model_id: bytes
    action_type: int
    dapp_name: str
    skill_hash: bytes
    chat_seed: bytes
    reply_hash: bytes
    gate_version: bytes
    policy_id: bytes
    signature_scheme: bytes
    emitter: str | None = None


@dataclass(frozen=True)
class ActionReceiptV2AnchoredEvent:
    """Espelho canônico do evento V2 `ActionGate.ActionReceiptV2Anchored` (22 parâmetros, incluindo `gasUsed`)."""

    receipt_hash: bytes
    proposal_hash: bytes
    model_id: bytes
    nonce: int
    chat_seed: bytes
    reply_hash: bytes
    gate_version: bytes
    policy_id: bytes
    signature_scheme: bytes
    capability_flags: int
    action_type: int
    dapp_name: str
    skill_id: bytes
    skill_hash: bytes
    proof_scheme_id: bytes
    proof_digest: bytes
    gas_used: int = 0
    plan_id: bytes = b"\x00" * 32
    step_index: int = 0
    parent_receipt_hash: bytes = b"\x00" * 32
    constitutional_root: bytes = b"\x00" * 32
    quorum_digest: bytes = b"\x00" * 32
    emitter: str | None = None


@dataclass(frozen=True)
class WormGraphReceiptAnchoredEvent:
    """Espelho canônico do evento Stage 1 `WormGraphReceiptAnchor.ReceiptAnchored` (6 campos)."""

    receipt_hash: bytes
    parent_hash: bytes
    model_id: bytes
    chat_seed: bytes
    sequence: int
    mmr_root: bytes
    emitter: str | None = None
    block_number: int | None = None
    tx_hash: str | None = None


# ---------------------------------------------------------------------------
# IChatModel: chat(bytes), replay(bytes,bytes32), card(), Answer
# ---------------------------------------------------------------------------


def encode_chat(prompt: bytes) -> bytes:
    """Codifica calldata para `IChatModel.chat(bytes)`."""
    return SELECTOR_CHAT + encode_uint256(32) + encode_bytes_tail(prompt)


def encode_replay(prompt: bytes, seed: bytes | str) -> bytes:
    """Codifica calldata para `IChatModel.replay(bytes,bytes32)`."""
    seed_bytes = encode_bytes32(seed)
    return SELECTOR_REPLAY + encode_uint256(64) + seed_bytes + encode_bytes_tail(prompt)


def encode_card() -> bytes:
    """Codifica calldata para `IChatModel.card()`."""
    return SELECTOR_CARD


def encode_answer(answer: Answer) -> bytes:
    """Codifica retorno ABI de `returns (Answer memory)`."""
    read_tail = encode_bytes_tail(answer.read)
    reply_tail = encode_bytes_tail(answer.reply)
    # Cabeçalho da tupla dinâmica: [offset(read)=96, offset(reply)=96+len(read_tail), seed]
    read_offset = 96
    reply_offset = read_offset + len(read_tail)
    tuple_body = (
        encode_uint256(read_offset)
        + encode_uint256(reply_offset)
        + encode_bytes32(answer.seed)
        + read_tail
        + reply_tail
    )
    # Retorno único de tupla dinâmica possui ponteiro externo 0x20.
    return encode_uint256(32) + tuple_body


def decode_answer(data: bytes) -> Answer:
    """Decodifica retorno ABI de `returns (Answer memory)`."""
    tuple_offset = decode_uint256(data, 0)
    if tuple_offset + 96 > len(data):
        raise AbiDecodingError("Tupla Answer truncada no retorno ABI")
    read_rel = decode_uint256(data, tuple_offset)
    reply_rel = decode_uint256(data, tuple_offset + 32)
    seed = decode_bytes32(data, tuple_offset + 64)
    read_bytes = decode_bytes_at(data, tuple_offset + read_rel)
    reply_bytes = decode_bytes_at(data, tuple_offset + reply_rel)
    return Answer(read=read_bytes, reply=reply_bytes, seed=seed)


def encode_card_return(card_text: str) -> bytes:
    """Codifica retorno ABI de `card() returns (string memory)`."""
    return encode_uint256(32) + encode_string_tail(card_text)


def decode_card(data: bytes) -> str:
    """Decodifica retorno ABI de `card() returns (string memory)`."""
    str_offset = decode_uint256(data, 0)
    return decode_string_at(data, str_offset)


# ---------------------------------------------------------------------------
# ModelRegistry: resolve(bytes32), setModel(bytes32,address)
# ---------------------------------------------------------------------------


def encode_resolve(model_id: bytes | str) -> bytes:
    """Codifica calldata para `ModelRegistry.resolve(bytes32)`."""
    return SELECTOR_RESOLVE + encode_bytes32(model_id)


def decode_resolve(data: bytes) -> str:
    """Decodifica retorno ABI de `ModelRegistry.resolve(bytes32)`."""
    return decode_address(data, 0)


def encode_set_model(model_id: bytes | str, model_address: str | bytes) -> bytes:
    """Codifica calldata para `ModelRegistry.setModel(bytes32,address)`."""
    return SELECTOR_SET_MODEL + encode_bytes32(model_id) + encode_address(model_address)


# ---------------------------------------------------------------------------
# ActionGate: computeMessageHash, executeAction, GateResult, ReceiptAnchored
# ---------------------------------------------------------------------------


def compute_message_hash_local(
    chain_id: int,
    gate_address: str | bytes,
    gate_version: bytes | str,
    policy_id: bytes | str,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    policy_epoch: int = 0,
) -> bytes:
    """Calcula localmente o digest canônico equivalente a `ActionGate.computeMessageHash`."""
    payload = (
        encode_uint256(chain_id)
        + encode_address(gate_address)
        + encode_bytes32(gate_version)
        + encode_bytes32(policy_id)
        + encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + keccak256(prompt)
        + encode_uint64(policy_epoch)
    )
    return keccak256(payload)


def compute_receipt_hash(
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
) -> bytes:
    """Calcula localmente `receiptHash` idêntico ao ancorado em `ActionGate.executeAction` (8 campos)."""
    payload = (
        encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + encode_bytes32(chat_seed)
        + encode_bytes32(reply_hash)
        + encode_bytes32(gate_version)
        + encode_bytes32(policy_id)
        + encode_bytes32(signature_scheme)
    )
    return keccak256(payload)


def compute_skill_bound_receipt_hash(
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    skill_id: bytes | str,
    skill_hash: bytes | str,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
) -> bytes:
    """Calcula `receiptHash` Stage 3 skill-bound (10 campos) de `ActionGate.executeAction`."""
    payload = (
        encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + encode_bytes32(skill_id)
        + encode_bytes32(skill_hash)
        + encode_bytes32(chat_seed)
        + encode_bytes32(reply_hash)
        + encode_bytes32(gate_version)
        + encode_bytes32(policy_id)
        + encode_bytes32(signature_scheme)
    )
    return keccak256(payload)


def compute_typed_receipt_hash(
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
    action_type: int,
    dapp_name: str,
    skill_hash: bytes | str,
) -> bytes:
    """Calcula `receiptHash` Stage 3 tipado (11 campos) de `ActionGate.executeTypedAction`."""
    payload = (
        encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + encode_bytes32(chat_seed)
        + encode_bytes32(reply_hash)
        + encode_bytes32(gate_version)
        + encode_bytes32(policy_id)
        + encode_bytes32(signature_scheme)
        + encode_uint256(int(action_type))
        + keccak256(dapp_name.encode("utf-8"))
        + encode_bytes32(skill_hash)
    )
    return keccak256(payload)


def compute_receipt_hash_v2(
    *,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
    capability_flags: int = 0,
    action_type: int = 0,
    dapp_name: str = "",
    skill_id: bytes | str = b"\x00" * 32,
    skill_hash: bytes | str = b"\x00" * 32,
    proof_scheme_id: bytes | str = b"\x00" * 32,
    proof_digest: bytes | str = b"\x00" * 32,
    constitutional_root: bytes | str = b"\x00" * 32,
    quorum_digest: bytes | str = b"\x00" * 32,
    action_scope: bytes | str = b"\x00" * 32,
    plan_id: bytes | str = b"\x00" * 32,
    step_index: int = 0,
    parent_receipt_hash: bytes | str = b"\x00" * 32,
) -> bytes:
    """Calcula `receiptHash` V2 canônico (com Seam S6 e HTN opcionais) idêntico a `ActionGate._computeReceiptHashV2`."""
    s6_root = encode_bytes32(constitutional_root)
    s6_quorum = encode_bytes32(quorum_digest)
    scope_b32 = encode_bytes32(action_scope)
    plan_b32 = encode_bytes32(plan_id)
    parent_b32 = encode_bytes32(parent_receipt_hash)
    zero32 = b"\x00" * 32
    payload = (
        encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + encode_bytes32(chat_seed)
        + encode_bytes32(reply_hash)
        + encode_bytes32(gate_version)
        + encode_bytes32(policy_id)
        + encode_bytes32(signature_scheme)
        + encode_uint256(capability_flags)
        + encode_uint256(int(action_type))
        + keccak256(dapp_name.encode("utf-8"))
        + encode_bytes32(skill_id)
        + encode_bytes32(skill_hash)
        + encode_bytes32(proof_scheme_id)
        + encode_bytes32(proof_digest)
    )
    if s6_root != zero32 or s6_quorum != zero32:
        payload += s6_root + s6_quorum
    if scope_b32 != zero32 or plan_b32 != zero32 or step_index != 0 or parent_b32 != zero32:
        htn_digest = keccak256(scope_b32 + plan_b32 + encode_uint256(step_index) + parent_b32)
        payload += htn_digest
    return keccak256(payload)


def encode_compute_message_hash(
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    policy_epoch: int = 0,
) -> bytes:
    """Codifica calldata para `ActionGate.computeMessageHash(bytes32,bytes32,uint256,bytes,uint64)`."""
    # 5 argumentos no cabeçalho -> 5 * 32 = 160 bytes (0xa0)
    return (
        SELECTOR_COMPUTE_MESSAGE_HASH
        + encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + encode_uint256(160)
        + encode_uint64(policy_epoch)
        + encode_bytes_tail(prompt)
    )


def encode_execute_action(
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: bytes | str,
    policy_epoch: int = 0,
) -> bytes:
    """Codifica calldata para `ActionGate.executeAction(...,uint64)`."""
    prompt_tail = encode_bytes_tail(prompt)
    sig_tail = encode_bytes_tail(signature)
    pubkey_tail = encode_bytes_tail(pubkey)

    # 8 argumentos no cabeçalho -> 8 * 32 = 256 bytes (0x100)
    prompt_offset = 256
    sig_offset = prompt_offset + len(prompt_tail)
    pubkey_offset = sig_offset + len(sig_tail)

    return (
        SELECTOR_EXECUTE_ACTION
        + encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + encode_uint256(prompt_offset)
        + encode_uint256(sig_offset)
        + encode_uint256(pubkey_offset)
        + encode_bytes32(signature_scheme)
        + encode_uint64(policy_epoch)
        + prompt_tail
        + sig_tail
        + pubkey_tail
    )


def decode_execute_action_calldata(calldata: bytes) -> dict[str, Any]:
    """Decodifica calldata de `ActionGate.executeAction(...,uint64)`."""
    if len(calldata) < 4 + 256 or calldata[:4] != SELECTOR_EXECUTE_ACTION:
        raise AbiDecodingError("Calldata inválida para ActionGate.executeAction")
    body = calldata[4:]
    proposal_hash = decode_bytes32(body, 0)
    model_id = decode_bytes32(body, 32)
    nonce = decode_uint256(body, 64)
    prompt_offset = decode_uint256(body, 96)
    sig_offset = decode_uint256(body, 128)
    pubkey_offset = decode_uint256(body, 160)
    signature_scheme = decode_bytes32(body, 192)
    policy_epoch = decode_uint64(body, 224)
    return {
        "proposal_hash": proposal_hash,
        "model_id": model_id,
        "nonce": nonce,
        "prompt": decode_bytes_at(body, prompt_offset),
        "signature": decode_bytes_at(body, sig_offset),
        "pubkey": decode_bytes_at(body, pubkey_offset),
        "signature_scheme": signature_scheme,
        "policy_epoch": policy_epoch,
    }


def encode_gate_result(result: GateResult) -> bytes:
    """Codifica retorno ABI de `returns (GateResult memory)`."""
    reply_tail = encode_bytes_tail(result.reply)
    # 6 campos no cabeçalho da tupla -> 6 * 32 = 192 bytes (0xc0)
    tuple_body = (
        encode_bool(result.approved)
        + encode_bytes32(result.reason_code)
        + encode_bytes32(result.receipt_hash)
        + encode_bytes32(result.chat_seed)
        + encode_bytes32(result.reply_hash)
        + encode_uint256(192)
        + reply_tail
    )
    return encode_uint256(32) + tuple_body


def decode_gate_result(data: bytes) -> GateResult:
    """Decodifica retorno ABI de `returns (GateResult memory)`."""
    tuple_offset = decode_uint256(data, 0)
    if tuple_offset + 192 > len(data):
        raise AbiDecodingError("Tupla GateResult truncada no retorno ABI")
    approved = decode_bool(data, tuple_offset)
    reason_code = decode_bytes32(data, tuple_offset + 32)
    receipt_hash = decode_bytes32(data, tuple_offset + 64)
    chat_seed = decode_bytes32(data, tuple_offset + 96)
    reply_hash = decode_bytes32(data, tuple_offset + 128)
    reply_rel = decode_uint256(data, tuple_offset + 160)
    reply = decode_bytes_at(data, tuple_offset + reply_rel)
    return GateResult(
        approved=approved,
        reason_code=reason_code,
        receipt_hash=receipt_hash,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        reply=reply,
    )


def encode_receipt_anchored_log(event: ReceiptAnchoredEvent, emitter: str) -> dict[str, Any]:
    """Constrói um log JSON-RPC canônico correspondente ao evento `ReceiptAnchored` (192 bytes)."""
    data = (
        encode_bytes32(event.chat_seed)
        + encode_uint256(event.gas_used)
        + encode_bytes32(event.reply_hash)
        + encode_bytes32(event.gate_version)
        + encode_bytes32(event.policy_id)
        + encode_bytes32(event.signature_scheme)
    )
    return {
        "address": emitter.lower(),
        "topics": [
            bytes_to_hex(RECEIPT_ANCHORED_TOPIC),
            bytes_to_hex(event.receipt_hash),
            bytes_to_hex(event.proposal_hash),
            bytes_to_hex(event.model_id),
        ],
        "data": bytes_to_hex(data),
    }


def decode_receipt_anchored_log(log: dict[str, Any]) -> ReceiptAnchoredEvent:
    """Decodifica um log JSON-RPC de `ReceiptAnchored` (6 palavras = 192 bytes)."""
    topics = log.get("topics")
    if not isinstance(topics, list) or len(topics) != 4:
        raise AbiDecodingError("Log ReceiptAnchored deve possuir exatamente 4 tópicos")
    topic0 = hex_to_bytes(topics[0], expected_len=32)
    if topic0 != RECEIPT_ANCHORED_TOPIC:
        raise AbiDecodingError("topic0 não corresponde ao evento ReceiptAnchored")

    receipt_hash = hex_to_bytes(topics[1], expected_len=32)
    proposal_hash = hex_to_bytes(topics[2], expected_len=32)
    model_id = hex_to_bytes(topics[3], expected_len=32)

    data = hex_to_bytes(log.get("data", "0x"))
    if len(data) != 192:
        raise AbiDecodingError(
            f"Dados do evento ReceiptAnchored inválidos: esperado 192 bytes, obtido {len(data)}"
        )

    emitter = log.get("address")
    return ReceiptAnchoredEvent(
        receipt_hash=receipt_hash,
        proposal_hash=proposal_hash,
        model_id=model_id,
        chat_seed=decode_bytes32(data, 0),
        gas_used=decode_uint256(data, 32),
        reply_hash=decode_bytes32(data, 64),
        gate_version=decode_bytes32(data, 96),
        policy_id=decode_bytes32(data, 128),
        signature_scheme=decode_bytes32(data, 160),
        emitter=str(emitter).lower() if emitter is not None else None,
    )


def encode_action_receipt_anchored_log(
    event: ActionReceiptAnchoredEvent, emitter: str
) -> dict[str, Any]:
    """Constrói um log JSON-RPC canônico correspondente a `ActionReceiptAnchored` (Stage 3)."""
    dapp_tail = encode_string_tail(event.dapp_name)
    # 8 palavras no cabeçalho (8 * 32 = 256 bytes); campo 1 (`dappName`) é dinâmico.
    data = (
        encode_uint256(int(event.action_type))
        + encode_uint256(256)
        + encode_bytes32(event.skill_hash)
        + encode_bytes32(event.chat_seed)
        + encode_bytes32(event.reply_hash)
        + encode_bytes32(event.gate_version)
        + encode_bytes32(event.policy_id)
        + encode_bytes32(event.signature_scheme)
        + dapp_tail
    )
    return {
        "address": emitter.lower(),
        "topics": [
            bytes_to_hex(ACTION_RECEIPT_ANCHORED_TOPIC),
            bytes_to_hex(event.receipt_hash),
            bytes_to_hex(event.proposal_hash),
            bytes_to_hex(event.model_id),
        ],
        "data": bytes_to_hex(data),
    }


def decode_action_receipt_anchored_log(log: dict[str, Any]) -> ActionReceiptAnchoredEvent:
    """Decodifica um log JSON-RPC do evento Stage 3 `ActionReceiptAnchored`."""
    topics = log.get("topics")
    if not isinstance(topics, list) or len(topics) != 4:
        raise AbiDecodingError("Log ActionReceiptAnchored deve possuir exatamente 4 tópicos")
    topic0 = hex_to_bytes(topics[0], expected_len=32)
    if topic0 != ACTION_RECEIPT_ANCHORED_TOPIC:
        raise AbiDecodingError("topic0 não corresponde ao evento ActionReceiptAnchored")

    receipt_hash = hex_to_bytes(topics[1], expected_len=32)
    proposal_hash = hex_to_bytes(topics[2], expected_len=32)
    model_id = hex_to_bytes(topics[3], expected_len=32)

    data = hex_to_bytes(log.get("data", "0x"))
    if len(data) < 256:
        raise AbiDecodingError(
            f"Dados do evento ActionReceiptAnchored truncados: mínimo 256 bytes, obtido {len(data)}"
        )

    action_type = decode_uint256(data, 0)
    if action_type not in VALID_ACTION_TYPES:
        raise AbiDecodingError(
            f"actionType fora do enum ActionGate.ActionType {VALID_ACTION_TYPES}: {action_type}"
        )
    dapp_offset = decode_uint256(data, 32)
    skill_hash = decode_bytes32(data, 64)
    chat_seed = decode_bytes32(data, 96)
    reply_hash = decode_bytes32(data, 128)
    gate_version = decode_bytes32(data, 160)
    policy_id = decode_bytes32(data, 192)
    signature_scheme = decode_bytes32(data, 224)
    dapp_name = decode_string_at(data, dapp_offset)

    emitter = log.get("address")
    return ActionReceiptAnchoredEvent(
        receipt_hash=receipt_hash,
        proposal_hash=proposal_hash,
        model_id=model_id,
        action_type=action_type,
        dapp_name=dapp_name,
        skill_hash=skill_hash,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=gate_version,
        policy_id=policy_id,
        signature_scheme=signature_scheme,
        emitter=str(emitter).lower() if emitter is not None else None,
    )


def encode_action_receipt_v2_anchored_log(
    event: ActionReceiptV2AnchoredEvent, emitter: str
) -> dict[str, Any]:
    """Constrói um log JSON-RPC canônico correspondente a `ActionReceiptV2Anchored` (22 parâmetros)."""
    dapp_tail = encode_string_tail(event.dapp_name)
    # 19 palavras no cabeçalho (19 * 32 = 608 bytes); campo 9 (`dappName`) é dinâmico.
    data = (
        encode_uint256(event.nonce)
        + encode_bytes32(event.chat_seed)
        + encode_uint256(event.gas_used)
        + encode_bytes32(event.reply_hash)
        + encode_bytes32(event.gate_version)
        + encode_bytes32(event.policy_id)
        + encode_bytes32(event.signature_scheme)
        + encode_uint256(event.capability_flags)
        + encode_uint256(int(event.action_type))
        + encode_uint256(608)
        + encode_bytes32(event.skill_id)
        + encode_bytes32(event.skill_hash)
        + encode_bytes32(event.proof_scheme_id)
        + encode_bytes32(event.proof_digest)
        + encode_bytes32(event.plan_id)
        + encode_uint256(event.step_index)
        + encode_bytes32(event.parent_receipt_hash)
        + encode_bytes32(event.constitutional_root)
        + encode_bytes32(event.quorum_digest)
        + dapp_tail
    )
    return {
        "address": emitter.lower(),
        "topics": [
            bytes_to_hex(ACTION_RECEIPT_V2_ANCHORED_TOPIC),
            bytes_to_hex(event.receipt_hash),
            bytes_to_hex(event.proposal_hash),
            bytes_to_hex(event.model_id),
        ],
        "data": bytes_to_hex(data),
    }


def decode_action_receipt_v2_anchored_log(log: dict[str, Any]) -> ActionReceiptV2AnchoredEvent:
    """Decodifica um log JSON-RPC do evento V2 canônico `ActionReceiptV2Anchored` (19 palavras)."""
    topics = log.get("topics")
    if not isinstance(topics, list) or len(topics) != 4:
        raise AbiDecodingError("Log ActionReceiptV2Anchored deve possuir exatamente 4 tópicos")
    topic0 = hex_to_bytes(topics[0], expected_len=32)
    if topic0 != ACTION_RECEIPT_V2_ANCHORED_TOPIC:
        raise AbiDecodingError("topic0 não corresponde ao evento ActionReceiptV2Anchored")

    receipt_hash = hex_to_bytes(topics[1], expected_len=32)
    proposal_hash = hex_to_bytes(topics[2], expected_len=32)
    model_id = hex_to_bytes(topics[3], expected_len=32)

    data = hex_to_bytes(log.get("data", "0x"))
    if len(data) < 608:
        raise AbiDecodingError(
            f"Dados do evento ActionReceiptV2Anchored truncados: mínimo 608 bytes, obtido {len(data)}"
        )

    nonce = decode_uint256(data, 0)
    chat_seed = decode_bytes32(data, 32)
    gas_used = decode_uint256(data, 64)
    reply_hash = decode_bytes32(data, 96)
    gate_version = decode_bytes32(data, 128)
    policy_id = decode_bytes32(data, 160)
    signature_scheme = decode_bytes32(data, 192)
    capability_flags = decode_uint256(data, 224)
    action_type = decode_uint256(data, 256)
    if action_type not in VALID_ACTION_TYPES:
        raise AbiDecodingError(
            f"actionType fora do enum ActionGate.ActionType {VALID_ACTION_TYPES}: {action_type}"
        )
    dapp_offset = decode_uint256(data, 288)
    if dapp_offset != 608 or dapp_offset + 32 > len(data):
        raise AbiDecodingError(
            f"Offset ABI inválido para dappName em ActionReceiptV2Anchored: "
            f"esperado 608 dentro de {len(data)} bytes, obtido {dapp_offset}"
        )
    skill_id = decode_bytes32(data, 320)
    skill_hash = decode_bytes32(data, 352)
    proof_scheme_id = decode_bytes32(data, 384)
    proof_digest = decode_bytes32(data, 416)
    plan_id = decode_bytes32(data, 448)
    step_index = decode_uint256(data, 480)
    parent_receipt_hash = decode_bytes32(data, 512)
    constitutional_root = decode_bytes32(data, 544)
    quorum_digest = decode_bytes32(data, 576)
    dapp_name = decode_string_at(data, dapp_offset)

    emitter = log.get("address")
    return ActionReceiptV2AnchoredEvent(
        receipt_hash=receipt_hash,
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        chat_seed=chat_seed,
        gas_used=gas_used,
        reply_hash=reply_hash,
        gate_version=gate_version,
        policy_id=policy_id,
        signature_scheme=signature_scheme,
        capability_flags=capability_flags,
        action_type=action_type,
        dapp_name=dapp_name,
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=proof_digest,
        plan_id=plan_id,
        step_index=step_index,
        parent_receipt_hash=parent_receipt_hash,
        constitutional_root=constitutional_root,
        quorum_digest=quorum_digest,
        emitter=str(emitter).lower() if emitter is not None else None,
    )


def _parse_optional_block_number(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith(("0x", "0X")) else int(value)
    raise AbiDecodingError(f"blockNumber inválido: {value!r}")


def encode_wormgraph_receipt_log(
    event: WormGraphReceiptAnchoredEvent, emitter: str
) -> dict[str, Any]:
    """Constrói um log JSON-RPC canônico para `WormGraphReceiptAnchor.ReceiptAnchored`."""
    data = (
        encode_bytes32(event.chat_seed)
        + encode_uint256(event.sequence)
        + encode_bytes32(event.mmr_root)
    )
    payload: dict[str, Any] = {
        "address": emitter.lower(),
        "topics": [
            bytes_to_hex(WORMGRAPH_RECEIPT_ANCHORED_TOPIC),
            bytes_to_hex(event.receipt_hash),
            bytes_to_hex(event.parent_hash),
            bytes_to_hex(event.model_id),
        ],
        "data": bytes_to_hex(data),
    }
    if event.block_number is not None:
        payload["blockNumber"] = hex(event.block_number)
    if event.tx_hash is not None:
        payload["transactionHash"] = event.tx_hash
    return payload


def decode_wormgraph_receipt_log(log: dict[str, Any]) -> WormGraphReceiptAnchoredEvent:
    """Decodifica um log JSON-RPC Stage 1 de `WormGraphReceiptAnchor.ReceiptAnchored`."""
    topics = log.get("topics")
    if not isinstance(topics, list) or len(topics) != 4:
        raise AbiDecodingError("Log Stage 1 ReceiptAnchored deve possuir exatamente 4 tópicos")
    topic0 = hex_to_bytes(topics[0], expected_len=32)
    if topic0 != WORMGRAPH_RECEIPT_ANCHORED_TOPIC:
        raise AbiDecodingError("topic0 não corresponde ao evento Stage 1 ReceiptAnchored")

    receipt_hash = hex_to_bytes(topics[1], expected_len=32)
    parent_hash = hex_to_bytes(topics[2], expected_len=32)
    model_id = hex_to_bytes(topics[3], expected_len=32)

    data = hex_to_bytes(log.get("data", "0x"))
    if len(data) != 96:
        raise AbiDecodingError(
            f"Dados do evento Stage 1 ReceiptAnchored inválidos: esperado 96 bytes, obtido {len(data)}"
        )

    emitter = log.get("address")
    tx_hash = log.get("transactionHash")
    return WormGraphReceiptAnchoredEvent(
        receipt_hash=receipt_hash,
        parent_hash=parent_hash,
        model_id=model_id,
        chat_seed=decode_bytes32(data, 0),
        sequence=decode_uint256(data, 32),
        mmr_root=decode_bytes32(data, 64),
        emitter=str(emitter).lower() if emitter is not None else None,
        block_number=_parse_optional_block_number(log.get("blockNumber")),
        tx_hash=str(tx_hash).lower() if tx_hash is not None else None,
    )


# ---------------------------------------------------------------------------
# SafetyPlane (ISafetyPlane) e ISignatureVerifier
# ---------------------------------------------------------------------------


def encode_evaluate_action(
    proposal_hash: bytes | str,
    model_id: bytes | str,
    signer_key: bytes | str,
) -> bytes:
    """Codifica calldata para `ISafetyPlane.evaluateAction(bytes32,bytes32,bytes32)`."""
    return (
        SELECTOR_EVALUATE_ACTION
        + encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_bytes32(signer_key)
    )


def decode_bool_and_reason(data: bytes) -> tuple[bool, bytes]:
    """Decodifica retorno `(bool, bytes32)` de `evaluateAction` ou `verify`."""
    return decode_bool(data, 0), decode_bytes32(data, 32)


def encode_verify(
    message_hash: bytes | str,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: bytes | str,
) -> bytes:
    """Codifica calldata para `ISignatureVerifier.verify(bytes32,bytes,bytes,bytes32)`."""
    sig_tail = encode_bytes_tail(signature)
    pubkey_tail = encode_bytes_tail(pubkey)
    sig_offset = 128
    pubkey_offset = sig_offset + len(sig_tail)
    return (
        SELECTOR_VERIFY
        + encode_bytes32(message_hash)
        + encode_uint256(sig_offset)
        + encode_uint256(pubkey_offset)
        + encode_bytes32(signature_scheme)
        + sig_tail
        + pubkey_tail
    )
