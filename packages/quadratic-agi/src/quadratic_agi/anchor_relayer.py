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

import base64
import hashlib
import json
import time
import urllib.request
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

# Parâmetros canônicos da curva secp256k1.
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N >> 1

ZERO_BYTES32_HEX = "0x" + ("00" * 32)
DEFAULT_CHAIN_ID = "uni-7"
DEFAULT_FEEPAY_WALLET_LIMIT = 100
DEFAULT_FEEPAY_ZERO_FEE = "0ujuno"
DEFAULT_AXELAR_VALIDATOR_SET_SIZE = 50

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


def is_low_s(signature: bytes) -> bool:
    """Retorna True se `signature` (64 ou 65 bytes) possuir `1 <= s <= SECP256K1_HALF_N`."""
    if len(signature) not in (64, 65):
        return False
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    return 1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_HALF_N


def normalize_low_s(signature: bytes) -> tuple[bytes, bool]:
    """Normaliza uma assinatura secp256k1 compacta (64 bytes) ou estendida (65 bytes) para low-`s`.

    Retorna `(assinatura_compacta_64b_low_s, foi_normalizada)`.
    """
    if len(signature) not in (64, 65):
        raise ValueError(
            f"assinatura secp256k1 deve ter 64 ou 65 bytes; obtidos {len(signature)} bytes"
        )
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    if not (1 <= r < SECP256K1_N) or not (1 <= s < SECP256K1_N):
        raise ValueError("componentes r ou s fora do intervalo válido [1, n - 1]")

    normalized = False
    if s > SECP256K1_HALF_N:
        s = SECP256K1_N - s
        normalized = True

    compact = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return compact, normalized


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
    if isinstance(validator_set_size, bool) or validator_set_size != DEFAULT_AXELAR_VALIDATOR_SET_SIZE:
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
