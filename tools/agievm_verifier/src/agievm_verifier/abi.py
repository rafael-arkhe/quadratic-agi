"""Codec ABI canônico em Python puro para os contratos AGIEVM Stage 0.

Cobre exatamente as assinaturas do Stage 0 definidas em `rafael-arkhe/arkhe-chain`:
- `IChatModel`: `Answer(bytes read, bytes reply, bytes32 seed)`, `chat(bytes)`,
  `replay(bytes,bytes32)`, `card()`.
- `ModelRegistry`: `resolve(bytes32)`, `setModel(bytes32,address)`.
- `ActionGate`: `computeMessageHash`, `executeAction`, `GateResult`,
  `ReceiptAnchored` e getters imutáveis.
- `SafetyPlaneStub`: `isActionAllowed(bytes32,bytes32)`.
- `ECDSAVerifier`: `verify(bytes32,bytes,bytes,bytes32)`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from eth_hash.auto import keccak


class AbiError(ValueError):
    """Erro de codificação ou decodificação ABI canônica."""


class AbiEncodingError(AbiError):
    """Erro ao codificar argumentos no formato ABI do Solidity."""


class AbiDecodingError(AbiError):
    """Erro ao decodificar retorno ou evento no formato ABI do Solidity."""


def keccak256(data: bytes) -> bytes:
    """Calcula o hash Keccak-256 de 32 bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("keccak256 espera bytes")
    return bytes(keccak(bytes(data)))


def function_selector(signature: str) -> bytes:
    """Retorna o seletor ABI de 4 bytes (`keccak256(signature)[:4]`)."""
    return keccak256(signature.encode("utf-8"))[:4]


def event_topic(signature: str) -> bytes:
    """Retorna o topic0 de 32 bytes de um evento Solidity."""
    return keccak256(signature.encode("utf-8"))


def hex_to_bytes(value: str | bytes, expected_len: int | None = None) -> bytes:
    """Converte string hexadecimal (com ou sem `0x`) ou `bytes` para `bytes`."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    elif isinstance(value, str):
        cleaned = value[2:] if value.startswith(("0x", "0X")) else value
        if len(cleaned) % 2 != 0:
            cleaned = "0" + cleaned
        try:
            raw = bytes.fromhex(cleaned)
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


class ReasonCodes:
    """Constantes `bytes32` canônicas de `ReasonCodes.sol`."""

    APPROVED: bytes = keccak256(b"APPROVED")
    REJECTED_SAFETY_PLANE: bytes = keccak256(b"REJECTED_SAFETY_PLANE")
    REJECTED_UNSUPPORTED_SIGNATURE_SCHEME: bytes = keccak256(
        b"REJECTED_UNSUPPORTED_SIGNATURE_SCHEME"
    )
    REJECTED_INVALID_SIGNATURE: bytes = keccak256(b"REJECTED_INVALID_SIGNATURE")
    REJECTED_REPLAY_NONCE: bytes = keccak256(b"REJECTED_REPLAY_NONCE")
    REJECTED_UNKNOWN_MODEL: bytes = keccak256(b"REJECTED_UNKNOWN_MODEL")

    SCHEME_ECDSA_SECP256K1: bytes = keccak256(b"ECDSA_SECP256K1")
    SCHEME_ED25519: bytes = keccak256(b"ED25519")


# ---------------------------------------------------------------------------
# Seletores de função e tópicos de evento canônicos (Stage 0)
# ---------------------------------------------------------------------------

# IChatModel
SELECTOR_CHAT: bytes = function_selector("chat(bytes)")
SELECTOR_REPLAY: bytes = function_selector("replay(bytes,bytes32)")
SELECTOR_CARD: bytes = function_selector("card()")

# ModelRegistry
SELECTOR_RESOLVE: bytes = function_selector("resolve(bytes32)")
SELECTOR_SET_MODEL: bytes = function_selector("setModel(bytes32,address)")

# ActionGate
SELECTOR_COMPUTE_MESSAGE_HASH: bytes = function_selector(
    "computeMessageHash(bytes32,bytes32,uint256,bytes)"
)
SELECTOR_EXECUTE_ACTION: bytes = function_selector(
    "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32)"
)
SELECTOR_SAFETY_PLANE: bytes = function_selector("safetyPlane()")
SELECTOR_SIGNATURE_VERIFIER: bytes = function_selector("signatureVerifier()")
SELECTOR_MODEL_REGISTRY: bytes = function_selector("modelRegistry()")
SELECTOR_GATE_VERSION: bytes = function_selector("gateVersion()")
SELECTOR_POLICY_ID: bytes = function_selector("policyId()")
SELECTOR_LAST_NONCE: bytes = function_selector("lastNonce(bytes32)")

# SafetyPlaneStub
SELECTOR_IS_ACTION_ALLOWED: bytes = function_selector("isActionAllowed(bytes32,bytes32)")

# ECDSAVerifier / ISignatureVerifier
SELECTOR_VERIFY: bytes = function_selector("verify(bytes32,bytes,bytes,bytes32)")

# Eventos
RECEIPT_ANCHORED_SIGNATURE: str = (
    "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
RECEIPT_ANCHORED_TOPIC: bytes = event_topic(RECEIPT_ANCHORED_SIGNATURE)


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
    """Espelho canônico do evento `ActionGate.ReceiptAnchored`."""

    receipt_hash: bytes
    proposal_hash: bytes
    model_id: bytes
    chat_seed: bytes
    reply_hash: bytes
    gate_version: bytes
    policy_id: bytes
    signature_scheme: bytes
    emitter: str | None = None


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
    """Calcula localmente `receiptHash` idêntico ao ancorado em `ActionGate.executeAction`."""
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


def encode_compute_message_hash(
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
) -> bytes:
    """Codifica calldata para `ActionGate.computeMessageHash(bytes32,bytes32,uint256,bytes)`."""
    return (
        SELECTOR_COMPUTE_MESSAGE_HASH
        + encode_bytes32(proposal_hash)
        + encode_bytes32(model_id)
        + encode_uint256(nonce)
        + encode_uint256(128)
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
) -> bytes:
    """Codifica calldata para `ActionGate.executeAction(...)`."""
    prompt_tail = encode_bytes_tail(prompt)
    sig_tail = encode_bytes_tail(signature)
    pubkey_tail = encode_bytes_tail(pubkey)

    # 7 argumentos no cabeçalho -> 7 * 32 = 224 bytes (0xe0)
    prompt_offset = 224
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
        + prompt_tail
        + sig_tail
        + pubkey_tail
    )


def decode_execute_action_calldata(calldata: bytes) -> dict[str, Any]:
    """Decodifica calldata de `ActionGate.executeAction(...)`."""
    if len(calldata) < 4 + 224 or calldata[:4] != SELECTOR_EXECUTE_ACTION:
        raise AbiDecodingError("Calldata inválida para ActionGate.executeAction")
    body = calldata[4:]
    proposal_hash = decode_bytes32(body, 0)
    model_id = decode_bytes32(body, 32)
    nonce = decode_uint256(body, 64)
    prompt_offset = decode_uint256(body, 96)
    sig_offset = decode_uint256(body, 128)
    pubkey_offset = decode_uint256(body, 160)
    signature_scheme = decode_bytes32(body, 192)
    return {
        "proposal_hash": proposal_hash,
        "model_id": model_id,
        "nonce": nonce,
        "prompt": decode_bytes_at(body, prompt_offset),
        "signature": decode_bytes_at(body, sig_offset),
        "pubkey": decode_bytes_at(body, pubkey_offset),
        "signature_scheme": signature_scheme,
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
    """Constrói um log JSON-RPC canônico correspondente ao evento `ReceiptAnchored`."""
    data = (
        encode_bytes32(event.chat_seed)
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
    """Decodifica um log JSON-RPC de `ReceiptAnchored`."""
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
    if len(data) != 160:
        raise AbiDecodingError(
            f"Dados do evento ReceiptAnchored inválidos: esperado 160 bytes, obtido {len(data)}"
        )

    emitter = log.get("address")
    return ReceiptAnchoredEvent(
        receipt_hash=receipt_hash,
        proposal_hash=proposal_hash,
        model_id=model_id,
        chat_seed=decode_bytes32(data, 0),
        reply_hash=decode_bytes32(data, 32),
        gate_version=decode_bytes32(data, 64),
        policy_id=decode_bytes32(data, 96),
        signature_scheme=decode_bytes32(data, 128),
        emitter=str(emitter).lower() if emitter is not None else None,
    )


# ---------------------------------------------------------------------------
# SafetyPlaneStub e ECDSAVerifier
# ---------------------------------------------------------------------------


def encode_is_action_allowed(proposal_hash: bytes | str, model_id: bytes | str) -> bytes:
    """Codifica calldata para `SafetyPlaneStub.isActionAllowed(bytes32,bytes32)`."""
    return SELECTOR_IS_ACTION_ALLOWED + encode_bytes32(proposal_hash) + encode_bytes32(model_id)


def decode_bool_and_reason(data: bytes) -> tuple[bool, bytes]:
    """Decodifica retorno `(bool, bytes32)` de `isActionAllowed` ou `verify`."""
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
