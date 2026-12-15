"""Relayer off-chain de ancoragem de recibos EVM (`ActionGate`) para Juno (`ReceiptAnchor`).

Responsabilidades:
1. Observar eventos `ReceiptAnchored` emitidos pelo `ActionGate` / `WormGraphReceiptAnchor` em EVM.
2. Normalizar assinaturas `ECDSA_SECP256K1` para forma canônica low-`s` (`1 <= s <= SECP256K1_HALF_N`).
3. Validar em modo fail-closed a declaração de confiança Axelar GMP (50 validadores,
   `quadratic_voting`, quórum 2/3 e `cw_hooks_enabled = False`).
4. Construir, submeter e acompanhar payloads Axelar GMP para `ReceiptAnchor` na Juno com
   suporte a `x/feepay` (`--fees 0ujuno` e `wallet_limit = 100`), tratando esgotamento de
   patrocínio em modo fail-closed (`REJECTED_SPONSOR_EXHAUSTED`).
5. Expor telemetria estruturada de rejeições para auditoria operacional.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import logging
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

LOGGER = logging.getLogger(__name__)

# Parâmetros canônicos da curva secp256k1.
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N >> 1
SECP256K1_N_DIV_2 = SECP256K1_HALF_N
COMPACT_SIGNATURE_LENGTH = 64

ZERO_BYTES32_HEX = "0x" + ("00" * 32)
DEFAULT_CHAIN_ID = "uni-7"
DEFAULT_JUNOD_BIN = "junod"
DEFAULT_NODE = "https://rpc.uni.junonetwork.io:443"
DEFAULT_GAS = "auto"
DEFAULT_BROADCAST_MODE = "sync"
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BACKOFF_SECONDS = 1.0
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_FEEPAY_WALLET_LIMIT = 100
DEFAULT_FEEPAY_ZERO_FEE = "0ujuno"
FEEPAY_ZERO_FEE = DEFAULT_FEEPAY_ZERO_FEE
DEFAULT_AXELAR_VALIDATOR_SET_SIZE = 50
SPONSOR_EXHAUSTED_MARKERS: tuple[str, ...] = (
    "sponsor exhausted",
    "out of gas",
)

# Códigos canônicos de rejeição alinhados com contracts/cosmwasm/receipt-anchor/src/error.rs.
REJECTED_UNAUTHORIZED_RELAYER = "REJECTED_UNAUTHORIZED_RELAYER"
REJECTED_UNAUTHORIZED_ADMIN = "REJECTED_UNAUTHORIZED_ADMIN"
REJECTED_UNKNOWN_EMITTER = "REJECTED_UNKNOWN_EMITTER"
REJECTED_HIGH_S_SIGNATURE = "REJECTED_HIGH_S_SIGNATURE"
REJECTED_INVALID_SIGNATURE = "REJECTED_INVALID_SIGNATURE"
REJECTED_RATE_LIMIT_EXCEEDED = "REJECTED_RATE_LIMIT_EXCEEDED"
REJECTED_INVALID_RATE_LIMIT = "REJECTED_INVALID_RATE_LIMIT"
REJECTED_AXELAR_NOT_CONFIGURED = "REJECTED_AXELAR_NOT_CONFIGURED"
REJECTED_UNAUTHORIZED_AXELAR_SOURCE = "REJECTED_UNAUTHORIZED_AXELAR_SOURCE"
REJECTED_INVALID_TRUST_DECLARATION = "REJECTED_INVALID_TRUST_DECLARATION"
REJECTED_INVALID_AXELAR_PAYLOAD = "REJECTED_INVALID_AXELAR_PAYLOAD"
REJECTED_EMPTY_ALLOWLIST = "REJECTED_EMPTY_ALLOWLIST"
REJECTED_EMPTY_EMITTER_ALLOWLIST = "REJECTED_EMPTY_EMITTER_ALLOWLIST"
REJECTED_INVALID_EMITTER_PUBKEY = "REJECTED_INVALID_EMITTER_PUBKEY"
REJECTED_INVALID_INPUT = "REJECTED_INVALID_INPUT"
REJECTED_DUPLICATE_RECEIPT = "REJECTED_DUPLICATE_RECEIPT"
REJECTED_UNEXPECTED_FUNDS = "REJECTED_UNEXPECTED_FUNDS"
REJECTED_SPONSOR_EXHAUSTED = "REJECTED_SPONSOR_EXHAUSTED"

FAIL_CLOSED_REJECTION_CODES: tuple[str, ...] = (
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_UNAUTHORIZED_ADMIN,
    REJECTED_UNKNOWN_EMITTER,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_INVALID_RATE_LIMIT,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_UNAUTHORIZED_AXELAR_SOURCE,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_INVALID_AXELAR_PAYLOAD,
    REJECTED_EMPTY_ALLOWLIST,
    REJECTED_EMPTY_EMITTER_ALLOWLIST,
    REJECTED_INVALID_EMITTER_PUBKEY,
    REJECTED_INVALID_INPUT,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_UNEXPECTED_FUNDS,
)

CANONICAL_REJECTION_CODES: frozenset[str] = frozenset(FAIL_CLOSED_REJECTION_CODES) | {
    REJECTED_SPONSOR_EXHAUSTED,
}


# ---------------------------------------------------------------------------
# Keccak-256 determinístico (Ethereum/Solidity) em Python puro (sem deps C).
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
    return "0x" + keccak256(data).hex()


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
# Normalização e validação low-s secp256k1.
# ---------------------------------------------------------------------------


def is_low_s(signature: bytes, *, allow_recovery_byte: bool = False) -> bool:
    """Retorna True se `signature` possuir `1 <= r < SECP256K1_N` e `1 <= s <= SECP256K1_HALF_N`."""
    if not isinstance(signature, (bytes, bytearray)):
        return False
    valid_lengths = (64, 65) if allow_recovery_byte else (COMPACT_SIGNATURE_LENGTH,)
    if len(signature) not in valid_lengths:
        return False
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    return 1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_HALF_N


def normalize_low_s(
    signature: bytes,
    *,
    normalize: bool = True,
    allow_recovery_byte: bool = False,
) -> tuple[bytes, bool]:
    """Normaliza uma assinatura secp256k1 compacta (64 bytes) para forma canônica low-`s`.

    Valida estritamente `1 <= r < SECP256K1_N` e `1 <= s < SECP256K1_N`.
    Com `normalize=False`, rejeita assinaturas high-`s` com `REJECTED_HIGH_S_SIGNATURE`.
    Retorna `(assinatura_compacta_64b_low_s, foi_normalizada)`.
    """
    if not isinstance(signature, (bytes, bytearray)):
        raise TypeError("Assinatura secp256k1 deve ser bytes.")
    raw = bytes(signature)
    valid_lengths = (64, 65) if allow_recovery_byte else (COMPACT_SIGNATURE_LENGTH,)
    if len(raw) not in valid_lengths:
        raise ValueError(
            f"assinatura secp256k1 deve ter {COMPACT_SIGNATURE_LENGTH} bytes; obtidos {len(raw)} bytes"
        )
    r = int.from_bytes(raw[0:32], "big")
    s = int.from_bytes(raw[32:64], "big")
    if not (1 <= r < SECP256K1_N) or not (1 <= s < SECP256K1_N):
        raise ValueError("componentes r ou s fora do intervalo válido [1, n - 1]")

    normalized = False
    if s > SECP256K1_HALF_N:
        if not normalize:
            raise ValueError(
                f"{REJECTED_HIGH_S_SIGNATURE}: assinatura secp256k1 com s alto (s > N/2)."
            )
        s = SECP256K1_N - s
        normalized = True

    compact = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return compact, normalized


def normalize_compact_low_s(sig_bytes: bytes, *, normalize: bool = True) -> bytes:
    """Valida e normaliza assinatura compacta de 64 bytes, retornando apenas os 64 bytes low-`s`."""
    compact, _ = normalize_low_s(sig_bytes, normalize=normalize, allow_recovery_byte=False)
    return compact


def to_high_s(signature: bytes) -> bytes:
    """Converte uma assinatura low-`s` de 64 bytes na variante maleável high-`s` (uso em testes)."""
    if len(signature) != 64:
        raise ValueError("esperada assinatura compacta de 64 bytes")
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    high_s = SECP256K1_N - s
    return r.to_bytes(32, "big") + high_s.to_bytes(32, "big")


def canonical_receipt_digest(source_chain: str, receipt_hash: str, timestamp: int) -> bytes:
    """Calcula `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` igual ao contrato CosmWasm."""
    payload = f"{source_chain}:{receipt_hash}:{timestamp}".encode()
    return hashlib.sha256(payload).digest()


def compute_anchor_receipt_digest(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
) -> bytes:
    """Alias nomeado de `canonical_receipt_digest` para compatibilidade com consumidores diretos."""
    return canonical_receipt_digest(source_chain, receipt_hash, timestamp)


def sign_receipt_low_s(
    private_key_int: int,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
) -> tuple[str, bytes]:
    """Assina o payload canônico em secp256k1 low-`s` usando `cryptography`.

    Retorna `(pubkey_comprimida_hex, assinatura_compacta_64b_low_s)`.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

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


# ---------------------------------------------------------------------------
# Validação da declaração de confiança Axelar GMP.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustDeclarationValidationResult:
    valid: bool
    reason_code: str | None = None
    details: str = ""


def validate_trust_declaration(declaration: Mapping[str, Any]) -> TrustDeclarationValidationResult:
    """Valida em modo fail-closed o manifesto canônico `axelar-trust-declaration.v1.json`.

    Exige `target_network` (`testnet_chain_id == "uni-7"`, `mainnet_chain_id == "juno-1"`,
    `feepay_wallet_limit == 100`), `axelar_gmp_profile` (`validator_set_size == 50`,
    `voting_mechanism == "quadratic_voting"`, `threshold == 2/3`) e mantém `cw-hooks`
    fora de escopo (falha fechada se `cw_hooks_enabled` não for ausente/`False`).
    """
    if not isinstance(declaration, Mapping):
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details="declaração de confiança deve ser um mapeamento JSON válido",
        )

    cw_hooks_enabled = declaration.get("cw_hooks_enabled")
    if cw_hooks_enabled not in (None, False):
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details="cw_hooks_enabled deve ser False ou omitido (cw-hooks fora de escopo)",
        )

    target_network = declaration.get("target_network")
    if not isinstance(target_network, Mapping):
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details="bloco target_network ausente",
        )

    if target_network.get("testnet_chain_id") != DEFAULT_CHAIN_ID:
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details=(
                f"target_network.testnet_chain_id deve ser '{DEFAULT_CHAIN_ID}'; "
                f"obtido {target_network.get('testnet_chain_id')!r}"
            ),
        )

    if target_network.get("mainnet_chain_id") != "juno-1":
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details=(
                "target_network.mainnet_chain_id deve ser 'juno-1'; "
                f"obtido {target_network.get('mainnet_chain_id')!r}"
            ),
        )

    feepay_limit = target_network.get("feepay_wallet_limit")
    if isinstance(feepay_limit, bool) or feepay_limit != DEFAULT_FEEPAY_WALLET_LIMIT:
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details=(
                f"target_network.feepay_wallet_limit deve ser {DEFAULT_FEEPAY_WALLET_LIMIT}; "
                f"obtido {feepay_limit!r}"
            ),
        )

    profile = declaration.get("axelar_gmp_profile")
    if not isinstance(profile, Mapping):
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details="bloco axelar_gmp_profile ausente",
        )

    validator_set_size = profile.get("validator_set_size")
    if (
        isinstance(validator_set_size, bool)
        or validator_set_size != DEFAULT_AXELAR_VALIDATOR_SET_SIZE
    ):
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details=(
                f"axelar_gmp_profile.validator_set_size deve ser {DEFAULT_AXELAR_VALIDATOR_SET_SIZE}; "
                f"obtido {validator_set_size!r}"
            ),
        )

    if profile.get("voting_mechanism") != "quadratic_voting":
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details=(
                "axelar_gmp_profile.voting_mechanism deve ser 'quadratic_voting'; "
                f"obtido {profile.get('voting_mechanism')!r}"
            ),
        )

    threshold = profile.get("threshold")
    if (
        not isinstance(threshold, Mapping)
        or isinstance(threshold.get("numerator"), bool)
        or isinstance(threshold.get("denominator"), bool)
        or threshold.get("numerator") != 2
        or threshold.get("denominator") != 3
    ):
        return TrustDeclarationValidationResult(
            valid=False,
            reason_code=REJECTED_INVALID_TRUST_DECLARATION,
            details="axelar_gmp_profile.threshold deve ser 2/3",
        )

    return TrustDeclarationValidationResult(valid=True, details="ok")


# ---------------------------------------------------------------------------
# Estruturas de eventos EVM, telemetria e protocolos de transporte.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvmReceiptEvent:
    """Evento `ReceiptAnchored` decodificado de um log EVM do `ActionGate`."""

    source_chain: str
    source_address: str
    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    evm_sequence: int
    evm_mmr_root: str
    block_number: int
    tx_hash: str
    timestamp: int


@dataclass(frozen=True)
class RejectionEvent:
    """Registro estruturado de telemetria para qualquer rejeição do relayer ou contrato."""

    timestamp_secs: int
    reason_code: str
    receipt_hash: str
    source_chain: str
    relayer_address: str
    details: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_secs": self.timestamp_secs,
            "reason_code": self.reason_code,
            "receipt_hash": self.receipt_hash,
            "source_chain": self.source_chain,
            "relayer_address": self.relayer_address,
            "details": self.details,
        }


class RelayerTelemetry:
    """Coletor de telemetria estruturada de ancoragens e rejeições."""

    def __init__(self) -> None:
        self.anchored_total: int = 0
        self.normalized_low_s_total: int = 0
        self.rejection_counts: Counter[str] = Counter()
        self.rejection_events: list[RejectionEvent] = []

    def record_anchored(self) -> None:
        self.anchored_total += 1

    def record_low_s_normalized(self) -> None:
        self.normalized_low_s_total += 1

    def record_rejection(
        self,
        *,
        reason_code: str,
        receipt_hash: str,
        source_chain: str,
        relayer_address: str,
        details: str,
    ) -> RejectionEvent:
        self.rejection_counts[reason_code] += 1
        event = RejectionEvent(
            timestamp_secs=int(time.time()),
            reason_code=reason_code,
            receipt_hash=receipt_hash,
            source_chain=source_chain,
            relayer_address=relayer_address,
            details=details,
        )
        self.rejection_events.append(event)
        return event

    def snapshot(self) -> dict[str, Any]:
        return {
            "anchored_total": self.anchored_total,
            "normalized_low_s_total": self.normalized_low_s_total,
            "rejection_counts": dict(self.rejection_counts),
            "recent_rejections": [e.to_dict() for e in self.rejection_events[-50:]],
        }


@dataclass(frozen=True)
class RelaySubmissionResult:
    """Resultado determinístico da submissão de um recibo ao `ReceiptAnchor` na Juno."""

    status: str  # "ANCHORED" | "REJECTED" | "PENDING_SPONSOR"
    receipt_hash: str
    juno_tx_hash: str | None = None
    juno_sequence: int | None = None
    juno_mmr_root: str | None = None
    reason_code: str | None = None
    details: str = ""
    fee_paid: str = DEFAULT_FEEPAY_ZERO_FEE


class JunoAxelarTransport(Protocol):
    """Protocolo de transporte para submissão Axelar GMP e consultas no `ReceiptAnchor` na Juno."""

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::ExecuteAxelarGmp` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetAnchorState {}` no contrato `ReceiptAnchor`."""
        ...

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetReceipt { receipt_hash }` no contrato `ReceiptAnchor`."""
        ...


class JunoTransport(JunoAxelarTransport, Protocol):
    """Protocolo compartilhado suportando `ExecuteMsg::AnchorReceipt` direto e `ExecuteAxelarGmp`."""

    def submit_anchor_receipt(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::AnchorReceipt` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...


# ---------------------------------------------------------------------------
# Observador de eventos EVM `ActionGate` / `WormGraphReceiptAnchor`.
# ---------------------------------------------------------------------------


def decode_receipt_anchored_log(
    log: Mapping[str, Any],
    *,
    source_chain: str,
    timestamp: int,
) -> EvmReceiptEvent:
    """Decodifica um log bruto `ReceiptAnchored` retornado por `eth_getLogs`."""
    topics = log.get("topics") or []
    if len(topics) < 4:
        raise ValueError("log ReceiptAnchored inválido: esperado ao menos 4 tópicos")
    if str(topics[0]).lower() != RECEIPT_ANCHORED_TOPIC0.lower():
        raise ValueError(f"topic0 incompatível: obtido {topics[0]}")

    raw_data = str(log.get("data", "0x"))
    data_hex = raw_data[2:] if raw_data.startswith("0x") else raw_data
    data_bytes = bytes.fromhex(data_hex)
    if len(data_bytes) != 96:
        raise ValueError(
            f"dados do log ReceiptAnchored devem ter 96 bytes; obtidos {len(data_bytes)}"
        )

    chat_seed = "0x" + data_bytes[0:32].hex()
    evm_sequence = int.from_bytes(data_bytes[32:64], "big")
    evm_mmr_root = "0x" + data_bytes[64:96].hex()

    block_raw = log.get("blockNumber", "0x0")
    block_number = int(block_raw, 16) if isinstance(block_raw, str) else int(block_raw)

    return EvmReceiptEvent(
        source_chain=source_chain.strip().lower(),
        source_address=str(log.get("address", "")).strip().lower(),
        receipt_hash=str(topics[1]).lower(),
        parent_hash=str(topics[2]).lower(),
        model_id=str(topics[3]).lower(),
        chat_seed=chat_seed,
        evm_sequence=evm_sequence,
        evm_mmr_root=evm_mmr_root,
        block_number=block_number,
        tx_hash=str(log.get("transactionHash", "")).lower(),
        timestamp=int(timestamp),
    )


class ActionGateEventWatcher:
    """Observador incremental de eventos `ReceiptAnchored` via JSON-RPC EVM."""

    def __init__(
        self,
        *,
        rpc_url: str,
        source_chain: str,
        anchor_contract_address: str,
        rpc_call: Callable[[str, list[Any]], Any] | None = None,
        start_block: int = 0,
    ) -> None:
        self.rpc_url = rpc_url
        self.source_chain = source_chain.strip().lower()
        self.anchor_contract_address = anchor_contract_address.strip().lower()
        self._rpc_call = rpc_call or self._default_json_rpc
        self.last_processed_block = start_block
        self._seen_receipt_hashes: set[str] = set()

    def _default_json_rpc(self, method: str, params: list[Any]) -> Any:
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            separators=(",", ":"),
        ).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        if body.get("error") is not None:
            raise RuntimeError(f"erro JSON-RPC {method}: {body['error']}")
        return body.get("result")

    def poll_new_events(
        self, *, to_block: int | str = "latest", default_timestamp: int | None = None
    ) -> list[EvmReceiptEvent]:
        """Consulta `eth_getLogs` e retorna novos eventos `ReceiptAnchored` ainda não vistos."""
        from_hex = hex(self.last_processed_block)
        to_param = hex(to_block) if isinstance(to_block, int) else to_block
        logs = self._rpc_call(
            "eth_getLogs",
            [
                {
                    "address": self.anchor_contract_address,
                    "topics": [RECEIPT_ANCHORED_TOPIC0],
                    "fromBlock": from_hex,
                    "toBlock": to_param,
                }
            ],
        )
        events: list[EvmReceiptEvent] = []
        ts = int(time.time()) if default_timestamp is None else int(default_timestamp)
        for log in logs or []:
            event = decode_receipt_anchored_log(
                log,
                source_chain=self.source_chain,
                timestamp=int(log.get("timestamp", ts)),
            )
            if event.receipt_hash in self._seen_receipt_hashes:
                continue
            self._seen_receipt_hashes.add(event.receipt_hash)
            if event.block_number >= self.last_processed_block:
                self.last_processed_block = event.block_number + 1
            events.append(event)
        return events


# ---------------------------------------------------------------------------
# Relayer principal Axelar GMP + x/feepay.
# ---------------------------------------------------------------------------


@dataclass
class AnchorRelayerConfig:
    juno_contract_address: str
    relayer_address: str
    trust_declaration: Mapping[str, Any]
    juno_chain_id: str = DEFAULT_CHAIN_ID
    transport_mode: str = "axelar_gmp"  # "direct" | "axelar_gmp"
    feepay_wallet_limit: int = DEFAULT_FEEPAY_WALLET_LIMIT
    auto_normalize_low_s: bool = True
    require_zero_fee_feepay: bool = True


def _extract_rejection_code(error_message: str) -> str:
    for code in sorted(CANONICAL_REJECTION_CODES, key=len, reverse=True):
        if code in error_message:
            return code
    lowered = error_message.lower()
    if (
        "wallet limit" in lowered
        or "feepay" in lowered
        or "insufficient sponsor" in lowered
        or "sponsor exhausted" in lowered
        or "out of gas" in lowered
    ):
        return REJECTED_SPONSOR_EXHAUSTED
    return REJECTED_INVALID_SIGNATURE


class AnchorRelayer:
    """Relayer off-chain (direto `AnchorReceipt` ou Axelar GMP) com normalização low-`s`,
    suporte `x/feepay` e telemetria estruturada."""

    def __init__(
        self,
        *,
        config: AnchorRelayerConfig,
        transport: JunoTransport | JunoAxelarTransport,
        telemetry: RelayerTelemetry | None = None,
    ) -> None:
        validation = validate_trust_declaration(config.trust_declaration)
        if not validation.valid:
            raise ValueError(f"{validation.reason_code}: {validation.details}")
        if config.transport_mode not in ("direct", "axelar_gmp"):
            raise ValueError(
                f"transport_mode inválido: {config.transport_mode!r} (esperado 'direct' ou 'axelar_gmp')"
            )
        if config.feepay_wallet_limit < 1 or config.feepay_wallet_limit > 1_000_000:
            raise ValueError(
                f"feepay_wallet_limit fora do intervalo [1, 1000000]: {config.feepay_wallet_limit}"
            )
        self.config = config
        self.transport = transport
        self.telemetry = telemetry or RelayerTelemetry()
        self.feepay_tx_count: int = 0
        self.pending_queue: list[tuple[EvmReceiptEvent, str, bytes]] = []
        self.tracked_receipts: dict[str, RelaySubmissionResult] = {}

    def build_anchor_receipt_execute_msg(
        self,
        *,
        event: EvmReceiptEvent,
        emitter_pubkey_hex: str,
        signature_64b: bytes,
    ) -> dict[str, Any]:
        """Monta `ExecuteMsg::AnchorReceipt` no formato exato de `contracts/cosmwasm/receipt-anchor/src/msg.rs`."""
        return {
            "anchor_receipt": {
                "source_chain": event.source_chain,
                "receipt_hash": event.receipt_hash,
                "timestamp": event.timestamp,
                "emitter_address": emitter_pubkey_hex,
                "signature": base64.b64encode(signature_64b).decode("ascii"),
                "model_id": event.model_id,
                "chat_seed": event.chat_seed,
            }
        }

    def build_axelar_gmp_execute_msg(
        self,
        *,
        event: EvmReceiptEvent,
        emitter_pubkey_hex: str,
        signature_64b: bytes,
    ) -> dict[str, Any]:
        """Monta o `ExecuteMsg::ExecuteAxelarGmp` no formato exato esperado pelo `ReceiptAnchor`."""
        inner_payload = {
            "receipt_hash": event.receipt_hash,
            "timestamp": event.timestamp,
            "emitter_address": emitter_pubkey_hex,
            "signature": base64.b64encode(signature_64b).decode("ascii"),
            "model_id": event.model_id,
            "chat_seed": event.chat_seed,
        }
        payload_bytes = json.dumps(inner_payload, separators=(",", ":")).encode("utf-8")
        return {
            "execute_axelar_gmp": {
                "source_chain": event.source_chain,
                "source_address": event.source_address,
                "payload": base64.b64encode(payload_bytes).decode("ascii"),
            }
        }

    def relay_event(
        self,
        *,
        event: EvmReceiptEvent,
        emitter_pubkey_hex: str,
        signature: bytes,
    ) -> RelaySubmissionResult:
        """Normaliza/valida a assinatura, respeita o `wallet_limit` do `x/feepay` e submete à Juno."""
        # 1. Verificação/normalização low-s antes de submeter.
        if not is_low_s(signature):
            if self.config.auto_normalize_low_s:
                try:
                    signature, was_normalized = normalize_low_s(signature)
                    if was_normalized:
                        self.telemetry.record_low_s_normalized()
                except ValueError as exc:
                    self.telemetry.record_rejection(
                        reason_code=REJECTED_INVALID_SIGNATURE,
                        receipt_hash=event.receipt_hash,
                        source_chain=event.source_chain,
                        relayer_address=self.config.relayer_address,
                        details=str(exc),
                    )
                    res = RelaySubmissionResult(
                        status="REJECTED",
                        receipt_hash=event.receipt_hash,
                        reason_code=REJECTED_INVALID_SIGNATURE,
                        details=str(exc),
                    )
                    self.tracked_receipts[event.receipt_hash] = res
                    return res
            else:
                self.telemetry.record_rejection(
                    reason_code=REJECTED_HIGH_S_SIGNATURE,
                    receipt_hash=event.receipt_hash,
                    source_chain=event.source_chain,
                    relayer_address=self.config.relayer_address,
                    details="assinatura high-s rejeitada localmente antes do envio",
                )
                res = RelaySubmissionResult(
                    status="REJECTED",
                    receipt_hash=event.receipt_hash,
                    reason_code=REJECTED_HIGH_S_SIGNATURE,
                    details="assinatura high-s rejeitada localmente antes do envio",
                )
                self.tracked_receipts[event.receipt_hash] = res
                return res
        elif len(signature) == 65:
            signature = signature[:64]

        # 2. Proteção local contra esgotamento de `wallet_limit` do `x/feepay` (fail-closed, sem fallback silencioso).
        if (
            self.config.require_zero_fee_feepay
            and self.feepay_tx_count >= self.config.feepay_wallet_limit
        ):
            details = (
                f"limite x/feepay atingido ({self.feepay_tx_count}/{self.config.feepay_wallet_limit}); "
                "recibo preservado na fila pendente em modo fail-closed"
            )
            self.pending_queue.append((event, emitter_pubkey_hex, signature))
            self.telemetry.record_rejection(
                reason_code=REJECTED_SPONSOR_EXHAUSTED,
                receipt_hash=event.receipt_hash,
                source_chain=event.source_chain,
                relayer_address=self.config.relayer_address,
                details=details,
            )
            res = RelaySubmissionResult(
                status="PENDING_SPONSOR",
                receipt_hash=event.receipt_hash,
                reason_code=REJECTED_SPONSOR_EXHAUSTED,
                details=details,
            )
            self.tracked_receipts[event.receipt_hash] = res
            return res

        # 3. Submeter em modo direto (`AnchorReceipt`) ou Axelar GMP com `--fees 0ujuno`.
        try:
            if self.config.transport_mode == "direct":
                execute_msg = self.build_anchor_receipt_execute_msg(
                    event=event,
                    emitter_pubkey_hex=emitter_pubkey_hex,
                    signature_64b=signature,
                )
                submit_direct = getattr(self.transport, "submit_anchor_receipt", None)
                if submit_direct is None:
                    raise RuntimeError("transporte não implementa submit_anchor_receipt")
                tx_resp = submit_direct(
                    contract_address=self.config.juno_contract_address,
                    sender_address=self.config.relayer_address,
                    execute_msg=execute_msg,
                    fee=DEFAULT_FEEPAY_ZERO_FEE,
                )
            else:
                execute_msg = self.build_axelar_gmp_execute_msg(
                    event=event,
                    emitter_pubkey_hex=emitter_pubkey_hex,
                    signature_64b=signature,
                )
                tx_resp = self.transport.submit_axelar_gmp(
                    contract_address=self.config.juno_contract_address,
                    sender_address=self.config.relayer_address,
                    execute_msg=execute_msg,
                    fee=DEFAULT_FEEPAY_ZERO_FEE,
                )
        except Exception as exc:
            err_msg = str(exc)
            reason_code = _extract_rejection_code(err_msg)
            self.telemetry.record_rejection(
                reason_code=reason_code,
                receipt_hash=event.receipt_hash,
                source_chain=event.source_chain,
                relayer_address=self.config.relayer_address,
                details=err_msg,
            )
            if reason_code == REJECTED_SPONSOR_EXHAUSTED:
                self.pending_queue.append((event, emitter_pubkey_hex, signature))
                status = "PENDING_SPONSOR"
            else:
                status = "REJECTED"
            res = RelaySubmissionResult(
                status=status,
                receipt_hash=event.receipt_hash,
                reason_code=reason_code,
                details=err_msg,
            )
            self.tracked_receipts[event.receipt_hash] = res
            return res

        self.feepay_tx_count += 1
        self.telemetry.record_anchored()

        state = self.transport.query_anchor_state(
            contract_address=self.config.juno_contract_address
        )
        res = RelaySubmissionResult(
            status="ANCHORED",
            receipt_hash=event.receipt_hash,
            juno_tx_hash=str(tx_resp.get("tx_hash", "")),
            juno_sequence=int(state.get("sequence", 0)),
            juno_mmr_root=str(state.get("mmr_root", "")),
            fee_paid=DEFAULT_FEEPAY_ZERO_FEE,
        )
        self.tracked_receipts[event.receipt_hash] = res
        return res


# ---------------------------------------------------------------------------
# Submissão direta via `junod` + verificação LCD (`ExecuteMsg::AnchorReceipt`).
# ---------------------------------------------------------------------------


class CommandResult(Protocol):
    """Protocolo mínimo compatível com `subprocess.CompletedProcess`."""

    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> str | bytes | None: ...

    @property
    def stderr(self) -> str | bytes | None: ...


CommandRunner = Callable[[Sequence[str], float], CommandResult]


def _prepare_signature_b64(signature: str, *, normalize: bool = True) -> tuple[str, bool]:
    """Decodifica base64, valida 64 bytes (`1 <= r < N`, `1 <= s <= N/2`) e normaliza low-`s`."""
    stripped = signature.strip()
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Assinatura base64 malformada: {exc}") from exc

    normalized_bytes, was_normalized = normalize_low_s(
        decoded,
        normalize=normalize,
        allow_recovery_byte=False,
    )
    encoded = base64.b64encode(normalized_bytes).decode("ascii")
    return encoded, was_normalized


@dataclass(frozen=True)
class AnchorReceiptPayload:
    """Payload canônico para execução direta de `ExecuteMsg::AnchorReceipt` no `ReceiptAnchor`."""

    source_chain: str
    receipt_hash: str
    timestamp: int
    emitter_address: str
    signature: str

    def __post_init__(self) -> None:
        if not isinstance(self.source_chain, str) or not self.source_chain.strip():
            raise ValueError("source_chain deve ser uma string não vazia.")
        if not isinstance(self.receipt_hash, str) or not self.receipt_hash.strip():
            raise ValueError("receipt_hash deve ser uma string não vazia.")
        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, int)
            or self.timestamp < 0
        ):
            raise ValueError("timestamp deve ser um inteiro não negativo.")
        if not isinstance(self.emitter_address, str) or not self.emitter_address.strip():
            raise ValueError("emitter_address deve ser uma string não vazia.")
        if not isinstance(self.signature, str) or not self.signature.strip():
            raise ValueError("signature deve ser uma string não vazia.")

    def to_execute_msg(self) -> dict[str, dict[str, Any]]:
        """Serializa o payload no formato esperado por `ExecuteMsg::AnchorReceipt`."""
        return {
            "anchor_receipt": {
                "source_chain": self.source_chain,
                "receipt_hash": self.receipt_hash,
                "timestamp": self.timestamp,
                "emitter_address": self.emitter_address,
                "signature": self.signature,
            }
        }


@dataclass(frozen=True)
class JunoRelayerConfig:
    """Configuração de submissão direta do relayer de ancoragem na Juno (`x/feepay`)."""

    contract_address: str
    from_key: str
    chain_id: str = DEFAULT_CHAIN_ID
    node: str = DEFAULT_NODE
    junod_bin: str = DEFAULT_JUNOD_BIN
    gas: str = DEFAULT_GAS
    broadcast_mode: str = DEFAULT_BROADCAST_MODE
    keyring_backend: str | None = None
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    normalize_signature: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.contract_address, str) or not self.contract_address.strip():
            raise ValueError("contract_address deve ser uma string não vazia.")
        if not isinstance(self.from_key, str) or not self.from_key.strip():
            raise ValueError("from_key deve ser uma string não vazia.")
        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 0
        ):
            raise ValueError("max_retries deve ser um inteiro >= 0.")
        if self.retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds deve ser >= 0.")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser > 0.")


def build_anchor_receipt_msg(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str,
) -> dict[str, dict[str, Any]]:
    """Constrói e valida a mensagem JSON `anchor_receipt` para o `ReceiptAnchor`."""
    return AnchorReceiptPayload(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
    ).to_execute_msg()


def build_junod_execute_cmd(
    config: JunoRelayerConfig,
    msg: Mapping[str, Any],
) -> list[str]:
    """Monta o comando `junod tx wasm execute` com `--fees 0ujuno` (`x/feepay`)."""
    encoded_msg = json.dumps(msg, separators=(",", ":"), sort_keys=True)
    cmd = [
        config.junod_bin,
        "tx",
        "wasm",
        "execute",
        config.contract_address,
        encoded_msg,
        "--from",
        config.from_key,
        "--chain-id",
        config.chain_id,
        "--node",
        config.node,
        "--fees",
        FEEPAY_ZERO_FEE,
        "--gas",
        config.gas,
        "--broadcast-mode",
        config.broadcast_mode,
        "--output",
        "json",
        "-y",
    ]
    if config.keyring_backend:
        cmd.extend(["--keyring-backend", config.keyring_backend])
    return cmd


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def is_sponsor_exhausted(text: str) -> bool:
    """Retorna `True` se o texto indicar esgotamento do patrocinador `x/feepay`."""
    normalized = text.lower()
    return any(marker in normalized for marker in SPONSOR_EXHAUSTED_MARKERS)


def classify_fail_closed_rejection(text: str) -> str | None:
    """Classifica todos os códigos canônicos `REJECTED_*` como fail-closed (sem retry)."""
    normalized = text.lower()
    for code in sorted(FAIL_CLOSED_REJECTION_CODES, key=len, reverse=True):
        if code.lower() in normalized:
            return code
    if REJECTED_SPONSOR_EXHAUSTED.lower() in normalized or is_sponsor_exhausted(text):
        return REJECTED_SPONSOR_EXHAUSTED
    return None


def _missing_emitter_fields(
    *,
    emitter_address: str | None,
    signature: str | None,
) -> list[str]:
    missing: list[str] = []
    if not isinstance(emitter_address, str) or not emitter_address.strip():
        missing.append("emitter_address")
    if not isinstance(signature, str) or not signature.strip():
        missing.append("signature")
    return missing


def _extract_exception_text(exc: BaseException) -> str:
    parts = [str(exc)]
    stdout = getattr(exc, "stdout", None)
    stderr = getattr(exc, "stderr", None)
    if stdout:
        parts.append(_coerce_text(stdout))
    if stderr:
        parts.append(_coerce_text(stderr))
    return "\n".join(part for part in parts if part)


def _parse_json_object(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _default_runner(cmd: Sequence[str], timeout_seconds: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )


class JunoReceiptAnchorClient:
    """Transporte concreto Juno (`junod` + LCD REST) compatível com `JunoTransport`."""

    def __init__(
        self,
        *,
        lcd_url: str,
        rpc_url: str,
        contract_address: str,
        chain_id: str = DEFAULT_CHAIN_ID,
        relayer_key_name: str = "arkhe-relayer",
        junod_bin: str = DEFAULT_JUNOD_BIN,
        gas: str = "250000",
        timeout_secs: float = 15.0,
        http_get: Callable[[str, float], dict[str, Any]] | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.lcd_url = lcd_url.rstrip("/")
        self.rpc_url = rpc_url.rstrip("/")
        self.contract_address = contract_address
        self.chain_id = chain_id
        self.relayer_key_name = relayer_key_name
        self.junod_bin = junod_bin
        self.gas = gas
        self.timeout_secs = timeout_secs
        self._http_get = http_get or self._default_http_get
        self._runner = runner or _default_runner

    @staticmethod
    def _default_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _execute_via_junod(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> dict[str, Any]:
        cfg = JunoRelayerConfig(
            contract_address=contract_address or self.contract_address,
            from_key=sender_address or self.relayer_key_name,
            chain_id=self.chain_id,
            node=self.rpc_url,
            junod_bin=self.junod_bin,
            gas=self.gas,
            timeout_seconds=self.timeout_secs,
        )
        cmd = build_junod_execute_cmd(cfg, execute_msg)
        if fee != FEEPAY_ZERO_FEE:
            cmd[cmd.index("--fees") + 1] = fee
        result = self._runner(cmd, self.timeout_secs)
        stdout = _coerce_text(result.stdout)
        stderr = _coerce_text(result.stderr)
        combined = "\n".join(part for part in (stdout, stderr) if part).strip()
        if result.returncode != 0:
            raise RuntimeError(combined or f"junod failed with returncode={result.returncode}")
        parsed = _parse_json_object(stdout)
        if parsed is None:
            raise RuntimeError(f"resposta JSON inválida do junod: {combined}")
        code = parsed.get("code", 0)
        if code not in (0, "0", None):
            raise RuntimeError(str(parsed.get("raw_log", combined)))
        return {"tx_hash": str(parsed.get("txhash", "")), "contract": cfg.contract_address}

    def submit_anchor_receipt(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str = DEFAULT_FEEPAY_ZERO_FEE,
    ) -> Mapping[str, Any]:
        return self._execute_via_junod(
            contract_address=contract_address,
            sender_address=sender_address,
            execute_msg=execute_msg,
            fee=fee,
        )

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str = DEFAULT_FEEPAY_ZERO_FEE,
    ) -> Mapping[str, Any]:
        return self._execute_via_junod(
            contract_address=contract_address,
            sender_address=sender_address,
            execute_msg=execute_msg,
            fee=fee,
        )

    def smart_query(
        self, query_msg: Mapping[str, Any], *, contract_address: str | None = None
    ) -> dict[str, Any]:
        """Executa consulta smart CosmWasm via Juno LCD REST API."""
        target = contract_address or self.contract_address
        encoded = base64.b64encode(
            json.dumps(query_msg, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        quoted = urllib.parse.quote(encoded, safe="")
        url = f"{self.lcd_url}/cosmwasm/wasm/v1/contract/{target}/smart/{quoted}"
        body = self._http_get(url, self.timeout_secs)
        return dict(body.get("data", body))

    def query_anchor_state(self, *, contract_address: str | None = None) -> Mapping[str, Any]:
        return self.smart_query({"get_anchor_state": {}}, contract_address=contract_address)

    def query_receipt(
        self, *, contract_address: str | None = None, receipt_hash: str
    ) -> Mapping[str, Any]:
        return self.smart_query(
            {"get_receipt": {"receipt_hash": receipt_hash}},
            contract_address=contract_address,
        )


class JunoAnchorRelayer:
    """Relayer direto fail-closed para ancoragem de recibos na Juno via `x/feepay`."""

    def __init__(
        self,
        config: JunoRelayerConfig,
        *,
        runner: CommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config
        self._runner = runner or _default_runner
        self._sleep = sleep_fn
        self._logger = logger or LOGGER

    def submit_receipt(self, payload: AnchorReceiptPayload) -> bool:
        """Submete `AnchorReceiptPayload` ao contrato `ReceiptAnchor` na Juno."""
        missing = _missing_emitter_fields(
            emitter_address=getattr(payload, "emitter_address", None),
            signature=getattr(payload, "signature", None),
        )
        if missing:
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos obrigatórios ausentes ou vazios: %s",
                getattr(payload, "receipt_hash", ""),
                getattr(payload, "source_chain", ""),
                ", ".join(missing),
            )
            return False

        try:
            prepared_sig, was_normalized = _prepare_signature_b64(
                payload.signature,
                normalize=self.config.normalize_signature,
            )
        except ValueError as exc:
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): assinatura inválida: %s",
                payload.receipt_hash,
                payload.source_chain,
                exc,
            )
            return False

        if was_normalized:
            self._logger.info(
                "Assinatura high-S normalizada para forma canônica low-S antes do "
                "broadcast para o recibo %s (source_chain=%s).",
                payload.receipt_hash,
                payload.source_chain,
            )

        effective_payload = (
            replace(payload, signature=prepared_sig)
            if prepared_sig != payload.signature
            else payload
        )
        msg = effective_payload.to_execute_msg()
        cmd = build_junod_execute_cmd(self.config, msg)
        total_attempts = 1 + self.config.max_retries

        for attempt in range(1, total_attempts + 1):
            try:
                result = self._runner(cmd, self.config.timeout_seconds)
            except Exception as exc:
                detail = _extract_exception_text(exc)
                rejection = classify_fail_closed_rejection(detail)
                if rejection is not None:
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        rejection,
                        payload.receipt_hash,
                        payload.source_chain,
                        detail,
                    )
                    return False

                self._logger.warning(
                    "Erro transitório na tentativa %d/%d ao ancorar recibo %s: %s",
                    attempt,
                    total_attempts,
                    payload.receipt_hash,
                    detail,
                )
            else:
                outcome, detail = self._evaluate_result(result)
                if outcome == "ok":
                    self._logger.info(
                        "Recibo %s ancorado com sucesso na Juno (source_chain=%s, tentativa=%d/%d).",
                        payload.receipt_hash,
                        payload.source_chain,
                        attempt,
                        total_attempts,
                    )
                    return True

                if outcome != "transient":
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        outcome,
                        payload.receipt_hash,
                        payload.source_chain,
                        detail,
                    )
                    return False

                self._logger.warning(
                    "Falha transitória na tentativa %d/%d ao ancorar recibo %s: %s",
                    attempt,
                    total_attempts,
                    payload.receipt_hash,
                    detail,
                )

            if attempt < total_attempts and self.config.retry_backoff_seconds > 0:
                backoff = self.config.retry_backoff_seconds * (2 ** (attempt - 1))
                self._sleep(backoff)

        self._logger.error(
            "Tentativas esgotadas (%d/%d) ao ancorar recibo %s (source_chain=%s).",
            total_attempts,
            total_attempts,
            payload.receipt_hash,
            payload.source_chain,
        )
        return False

    def anchor_receipt(
        self,
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str | None = None,
        signature: str | None = None,
    ) -> bool:
        """Valida os campos e submete `anchor_receipt` ao `ReceiptAnchor`."""
        missing = _missing_emitter_fields(
            emitter_address=emitter_address,
            signature=signature,
        )
        if missing:
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos obrigatórios ausentes ou vazios: %s",
                receipt_hash,
                source_chain,
                ", ".join(missing),
            )
            return False

        assert emitter_address is not None
        assert signature is not None
        payload = AnchorReceiptPayload(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
        )
        return self.submit_receipt(payload)

    @staticmethod
    def _evaluate_result(result: CommandResult) -> tuple[str, str]:
        stdout = _coerce_text(result.stdout)
        stderr = _coerce_text(result.stderr)
        combined = "\n".join(part for part in (stdout, stderr) if part).strip()

        parsed = _parse_json_object(stdout)
        if parsed is not None:
            raw_log = str(parsed.get("raw_log", "") or "")
            error_msg = str(parsed.get("error", "") or "")
            code = parsed.get("code")
            tx_failed = (code not in (None, 0, "0")) or bool(error_msg)
            diagnostic = "\n".join(part for part in (raw_log, error_msg, combined) if part).strip()

            rejection = classify_fail_closed_rejection(diagnostic)
            if rejection is not None:
                return rejection, diagnostic
            if result.returncode != 0 or tx_failed:
                return (
                    "transient",
                    diagnostic or f"returncode={result.returncode}, code={code}",
                )
            return "ok", stdout

        rejection = classify_fail_closed_rejection(combined)
        if rejection is not None:
            return rejection, combined
        if result.returncode != 0:
            return "transient", combined or f"returncode={result.returncode}"
        return "ok", combined


def anchor_receipt(
    *,
    contract_address: str,
    from_key: str,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str | None = None,
    signature: str | None = None,
    chain_id: str = DEFAULT_CHAIN_ID,
    node: str = DEFAULT_NODE,
    junod_bin: str = DEFAULT_JUNOD_BIN,
    gas: str = DEFAULT_GAS,
    broadcast_mode: str = DEFAULT_BROADCAST_MODE,
    keyring_backend: str | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    normalize_signature: bool = True,
    runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    """Função utilitária de alto nível para submeter `anchor_receipt` via `x/feepay`."""
    config = JunoRelayerConfig(
        contract_address=contract_address,
        from_key=from_key,
        chain_id=chain_id,
        node=node,
        junod_bin=junod_bin,
        gas=gas,
        broadcast_mode=broadcast_mode,
        keyring_backend=keyring_backend,
        max_retries=max_retries,
        retry_backoff_seconds=retry_backoff_seconds,
        timeout_seconds=timeout_seconds,
        normalize_signature=normalize_signature,
    )
    relayer = JunoAnchorRelayer(config, runner=runner, sleep_fn=sleep_fn)
    return relayer.anchor_receipt(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Submete `anchor_receipt` ao contrato CosmWasm `ReceiptAnchor` na Juno "
            "com `--fees 0ujuno` (`x/feepay`) e proteção fail-closed."
        )
    )
    parser.add_argument(
        "--contract", required=True, help="Endereço do contrato ReceiptAnchor na Juno."
    )
    parser.add_argument(
        "--from-key",
        required=True,
        help="Nome ou endereço da chave signatária no keyring.",
    )
    parser.add_argument(
        "--source-chain",
        required=True,
        help="Identificador da cadeia de origem do recibo.",
    )
    parser.add_argument(
        "--receipt-hash", required=True, help="Hash criptográfico do recibo a ancorar."
    )
    parser.add_argument(
        "--timestamp",
        required=True,
        type=int,
        help="Timestamp Unix (inteiro) do recibo.",
    )
    parser.add_argument(
        "--emitter-address",
        required=True,
        help="Chave pública secp256k1 em hexadecimal do ActionGate emissor.",
    )
    parser.add_argument(
        "--signature",
        required=True,
        help=(
            "Assinatura compacta ECDSA_SECP256K1 de 64 bytes (r || s, low-s) em "
            "base64 sobre sha256(f'{source_chain}:{receipt_hash}:{timestamp}')."
        ),
    )
    parser.add_argument(
        "--chain-id",
        default=DEFAULT_CHAIN_ID,
        help=f"Chain ID da Juno (padrão: {DEFAULT_CHAIN_ID}).",
    )
    parser.add_argument(
        "--node",
        default=DEFAULT_NODE,
        help=f"Endpoint RPC da Juno (padrão: {DEFAULT_NODE}).",
    )
    parser.add_argument(
        "--junod-bin",
        default=DEFAULT_JUNOD_BIN,
        help=f"Binário CLI junod (padrão: {DEFAULT_JUNOD_BIN}).",
    )
    parser.add_argument(
        "--gas",
        default=DEFAULT_GAS,
        help=f"Configuração de gas (padrão: {DEFAULT_GAS}).",
    )
    parser.add_argument(
        "--broadcast-mode",
        default=DEFAULT_BROADCAST_MODE,
        help=f"Modo de broadcast da transação (padrão: {DEFAULT_BROADCAST_MODE}).",
    )
    parser.add_argument(
        "--keyring-backend", default=None, help="Backend de keyring opcional do junod."
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=f"Número máximo de retries para erros transitórios (padrão: {DEFAULT_MAX_RETRIES}).",
    )
    parser.add_argument(
        "--retry-backoff-seconds",
        type=float,
        default=DEFAULT_RETRY_BACKOFF_SECONDS,
        help=f"Atraso base em segundos entre retries (padrão: {DEFAULT_RETRY_BACKOFF_SECONDS}).",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Timeout por tentativa em segundos (padrão: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--strict-low-s",
        action="store_true",
        default=False,
        help=(
            "Rejeita assinaturas high-S antes do broadcast em vez de normalizá-las "
            "automaticamente para low-S."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do relayer direto de ancoragem Arkhe–Juno."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = _build_arg_parser().parse_args(list(argv) if argv is not None else None)
    ok = anchor_receipt(
        contract_address=args.contract,
        from_key=args.from_key,
        source_chain=args.source_chain,
        receipt_hash=args.receipt_hash,
        timestamp=args.timestamp,
        emitter_address=args.emitter_address,
        signature=args.signature,
        chain_id=args.chain_id,
        node=args.node,
        junod_bin=args.junod_bin,
        gas=args.gas,
        broadcast_mode=args.broadcast_mode,
        keyring_backend=args.keyring_backend,
        max_retries=args.max_retries,
        retry_backoff_seconds=args.retry_backoff_seconds,
        timeout_seconds=args.timeout_seconds,
        normalize_signature=not args.strict_low_s,
    )
    return 0 if ok else 1


def validate_manifest_cli(argv: Sequence[str] | None = None) -> int:
    """CLI auxiliar para validação fail-closed de `axelar-trust-declaration.v1.json`."""
    parser = argparse.ArgumentParser(
        description=(
            "Relayer off-chain canônico de recibos EVM ActionGate para Juno ReceiptAnchor "
            f"(padrão testnet {DEFAULT_CHAIN_ID}, x/feepay wallet_limit={DEFAULT_FEEPAY_WALLET_LIMIT})."
        )
    )
    parser.add_argument(
        "--validate-axelar-manifest",
        type=Path,
        help="Valida o manifesto JSON da declaração de confiança Axelar (50 validadores, QV, 2/3).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.validate_axelar_manifest is not None:
        manifest = json.loads(args.validate_axelar_manifest.read_text(encoding="utf-8"))
        result = validate_trust_declaration(manifest)
        if not result.valid:
            print(f"{result.reason_code}: {result.details}", file=sys.stderr)
            return 1
        print(
            f"OK: manifesto Axelar validado ({args.validate_axelar_manifest}): "
            "50 validadores, votação quadrática, limiar 2/3, x/feepay wallet_limit=100."
        )
        return 0
    parser.print_help()
    return 0
