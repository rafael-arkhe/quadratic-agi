#!/usr/bin/env python3
"""Relayer off-chain direto de recibos EVM ActionGate para Juno ReceiptAnchor (x/feepay).

Este módulo observa eventos `ReceiptAnchored` emitidos pelo `ActionGate` / `WormGraphReceiptAnchor`
em cadeias EVM, verifica localmente assinaturas ECDSA secp256k1 com imposição estrita de low-`s`
(`REJECTED_HIGH_S_SIGNATURE`) antes de qualquer envio, submete `ExecuteMsg::AnchorReceipt`
diretamente aos endpoints RPC/LCD da Juno (patrocinado via `x/feepay` com `wallet_limit = 100`
e `--fees 0ujuno`), confirma `receipt_hash`, `sequence` e `mmr_root` via consulta ao contrato e
registra códigos canônicos de rejeição em modo fail-closed.

Fronteira de confiança (modo de relayer direto):
    Enquanto o hook Axelar GMP permanecer inativo no contrato `ReceiptAnchor`, o modo de relayer
    direto depende de chaves de relayer gerenciadas pelo operador e incluídas em `allowed_relayers`
    para vivacidade de transporte (*transport liveness*). A integridade criptográfica dos recibos
    permanece garantida pela verificação on-chain da assinatura secp256k1 low-`s` do emissor
    `ActionGate` e pela publicação da declaração de confiança Axelar (50 validadores, votação
    quadrática, limiar 2/3) para futura ativação do GMP sem migração de estado.

Nota de manutenção:
    Manter três cópias de `anchor_relayer.py` neste repositório é uma medida temporária de
    contenção até que uma consolidação futura remova os arquivos duplicados.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("arkhe.anchor_relayer")

# Códigos canônicos de rejeição alinhados com ReasonCodes.sol e CosmWasm ReceiptAnchor.
REJECTED_HIGH_S_SIGNATURE = "REJECTED_HIGH_S_SIGNATURE"
REJECTED_RATE_LIMIT_EXCEEDED = "REJECTED_RATE_LIMIT_EXCEEDED"
REJECTED_UNAUTHORIZED_RELAYER = "REJECTED_UNAUTHORIZED_RELAYER"
REJECTED_SPONSOR_EXHAUSTED = "REJECTED_SPONSOR_EXHAUSTED"
REJECTED_DUPLICATE_RECEIPT = "REJECTED_DUPLICATE_RECEIPT"
REJECTED_UNKNOWN_EMITTER = "REJECTED_UNKNOWN_EMITTER"
REJECTED_INVALID_SIGNATURE = "REJECTED_INVALID_SIGNATURE"
REJECTED_AXELAR_NOT_CONFIGURED = "REJECTED_AXELAR_NOT_CONFIGURED"

KNOWN_REJECTION_CODES: tuple[str, ...] = (
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_SPONSOR_EXHAUSTED,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_UNKNOWN_EMITTER,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_AXELAR_NOT_CONFIGURED,
)

# Parâmetros da curva secp256k1.
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N >> 1
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# Topic0 de ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32) em WormGraphReceiptAnchor.sol.
# keccak256("ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)")
RECEIPT_ANCHORED_TOPIC0 = "0x9abe0d28dfaef3bc523ecadacf2e1259334157d7b30a9d68e486d56e6e2c5b82"

DEFAULT_FEEPAY_WALLET_LIMIT = 100
DEFAULT_AXELAR_VALIDATOR_SET_SIZE = 50


class RelayerRejectionError(RuntimeError):
    """Erro determinístico contendo o código canônico de rejeição do relayer ou contrato."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail


@dataclass(frozen=True)
class EvmAnchoredReceiptEvent:
    """Evento `ReceiptAnchored` decodificado de um log EVM do `ActionGate`/`WormGraphReceiptAnchor`."""

    source_chain: str
    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    sequence: int
    mmr_root: str
    timestamp: int
    block_number: int
    tx_hash: str
    emitter_address: str = ""
    signature: bytes = b""


@dataclass(frozen=True)
class RelayVerificationResult:
    """Resultado end-to-end da ancoragem e verificação pós-consulta no contrato Juno."""

    receipt_hash: str
    sequence: int
    mmr_root: str
    tx_hash: str
    verified: bool
    reason_code: str | None = None


@dataclass
class AnchorRelayerConfig:
    """Configuração operacional do relayer direto EVM -> Juno `ReceiptAnchor`."""

    evm_rpc_url: str
    evm_anchor_address: str
    source_chain: str
    juno_lcd_url: str
    juno_rpc_url: str
    juno_contract_address: str
    juno_chain_id: str = "uni-7"
    relayer_key_name: str = "arkhe-relayer"
    feepay_wallet_limit: int = DEFAULT_FEEPAY_WALLET_LIMIT
    timeout_secs: float = 15.0
    axelar_trust_manifest_path: str | None = None


# ---------------------------------------------------------------------------
# Utilitários criptográficos secp256k1 (pure Python, sem dependências extras)
# ---------------------------------------------------------------------------


def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % SECP256K1_P == 0:
        return None
    if x1 == x2 and y1 == y2:
        lam = (3 * x1 * x1 * pow(2 * y1, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP256K1_P, SECP256K1_P - 2, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _point_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    scalar = k % SECP256K1_N
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def decode_secp256k1_pubkey(pubkey_hex: str) -> tuple[int, int]:
    """Decodifica chave pública secp256k1 comprimida (33B) ou não comprimida (65B)."""
    clean = pubkey_hex.strip()
    if clean.startswith(("0x", "0X")):
        clean = clean[2:]
    raw = bytes.fromhex(clean)
    if len(raw) == 65 and raw[0] == 0x04:
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:65], "big")
    elif len(raw) == 33 and raw[0] in (0x02, 0x03):
        x = int.from_bytes(raw[1:33], "big")
        y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
        y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
        if (y & 1) != (raw[0] & 1):
            y = SECP256K1_P - y
    else:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            f"chave pública secp256k1 inválida ({len(raw)} bytes)",
        )
    if (y * y - (pow(x, 3, SECP256K1_P) + 7)) % SECP256K1_P != 0:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            "ponto da chave pública não pertence à curva secp256k1",
        )
    return (x, y)


def derive_compressed_pubkey_hex(private_key_bytes: bytes) -> str:
    """Deriva a chave pública secp256k1 comprimida (33 bytes em hex minúsculo)."""
    d = int.from_bytes(private_key_bytes, "big")
    if not (1 <= d < SECP256K1_N):
        raise ValueError("chave privada secp256k1 fora do intervalo [1, n - 1]")
    point = _point_mul(d, (SECP256K1_GX, SECP256K1_GY))
    assert point is not None
    x, y = point
    prefix = b"\x02" if (y & 1) == 0 else b"\x03"
    return (prefix + x.to_bytes(32, "big")).hex()


def compute_canonical_receipt_digest(source_chain: str, receipt_hash: str, timestamp: int) -> bytes:
    """Calcula `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` idêntico ao ReceiptAnchor."""
    payload = f"{source_chain}:{receipt_hash}:{timestamp}".encode()
    return hashlib.sha256(payload).digest()


def is_low_s(signature: bytes) -> bool:
    """Verifica `1 <= r < SECP256K1_N` e `1 <= s <= SECP256K1_HALF_N` para assinatura compacta de 64 bytes (`r || s`)."""
    if len(signature) != 64:
        return False
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    return 1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_HALF_N


def verify_secp256k1_low_s(
    message_hash: bytes,
    signature: bytes,
    emitter_pubkey_hex: str,
) -> bool:
    """Executa verificação explícita `is_low_s` antes da verificação ECDSA secp256k1.

    Lança `RelayerRejectionError(REJECTED_HIGH_S_SIGNATURE, ...)` imediatamente se `s > HALF_N`,
    antes de qualquer multiplicação escalar na curva.
    """
    if len(message_hash) != 32:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            f"message_hash deve ter 32 bytes; obtidos {len(message_hash)}",
        )
    if len(signature) != 64:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            f"assinatura compacta deve ter 64 bytes; obtidos {len(signature)}",
        )

    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    if not (1 <= r < SECP256K1_N) or s == 0 or s >= SECP256K1_N:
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

    pubkey_point = decode_secp256k1_pubkey(emitter_pubkey_hex)
    z = int.from_bytes(message_hash, "big") % SECP256K1_N
    w = pow(s, SECP256K1_N - 2, SECP256K1_N)
    u1 = (z * w) % SECP256K1_N
    u2 = (r * w) % SECP256K1_N
    p1 = _point_mul(u1, (SECP256K1_GX, SECP256K1_GY))
    p2 = _point_mul(u2, pubkey_point)
    pt = _point_add(p1, p2)
    if pt is None or (pt[0] % SECP256K1_N) != r:
        raise RelayerRejectionError(
            REJECTED_INVALID_SIGNATURE,
            "verificação ECDSA secp256k1 falhou",
        )
    return True


def sign_receipt_secp256k1_low_s(
    private_key_bytes: bytes,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
) -> tuple[str, bytes]:
    """Assina deterministicamente o payload canônico em secp256k1 com normalização low-`s`."""
    d = int.from_bytes(private_key_bytes, "big")
    if not (1 <= d < SECP256K1_N):
        raise ValueError("chave privada secp256k1 inválida")
    digest = compute_canonical_receipt_digest(source_chain, receipt_hash, timestamp)
    z = int.from_bytes(digest, "big") % SECP256K1_N

    counter = 0
    while True:
        k_bytes = hmac.new(
            private_key_bytes,
            digest + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        k = int.from_bytes(k_bytes, "big") % SECP256K1_N
        counter += 1
        if k == 0:
            continue
        pt = _point_mul(k, (SECP256K1_GX, SECP256K1_GY))
        if pt is None:
            continue
        r = pt[0] % SECP256K1_N
        if r == 0:
            continue
        s = (pow(k, SECP256K1_N - 2, SECP256K1_N) * (z + r * d)) % SECP256K1_N
        if s == 0:
            continue
        if s > SECP256K1_HALF_N:
            s = SECP256K1_N - s
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return derive_compressed_pubkey_hex(private_key_bytes), sig


def to_high_s_signature(low_s_sig: bytes) -> bytes:
    """Converte uma assinatura compacta low-`s` em sua forma maleável high-`s` (`r || (n - s)`)."""
    if len(low_s_sig) != 64:
        raise ValueError("assinatura deve ter 64 bytes")
    r_bytes = low_s_sig[0:32]
    s = int.from_bytes(low_s_sig[32:64], "big")
    high_s = SECP256K1_N - s
    return r_bytes + high_s.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# Validação do manifesto de declaração de confiança Axelar (50 validadores, QV, 2/3)
# ---------------------------------------------------------------------------


def validate_axelar_trust_declaration(manifest: Mapping[str, Any]) -> None:
    """Valida parâmetros obrigatórios da declaração de confiança Axelar (50 validadores, QV, 2/3)."""
    profile = manifest.get("axelar_gmp_profile")
    if not isinstance(profile, Mapping):
        raise TypeError("manifesto Axelar ausente de axelar_gmp_profile")
    if profile.get("validator_set_size") != DEFAULT_AXELAR_VALIDATOR_SET_SIZE:
        raise ValueError(
            f"validator_set_size esperado={DEFAULT_AXELAR_VALIDATOR_SET_SIZE}, "
            f"obtido={profile.get('validator_set_size')}"
        )
    if profile.get("voting_mechanism") != "quadratic_voting":
        raise ValueError(
            f"voting_mechanism esperado='quadratic_voting', obtido={profile.get('voting_mechanism')!r}"
        )
    threshold = profile.get("threshold")
    if (
        not isinstance(threshold, Mapping)
        or threshold.get("numerator") != 2
        or threshold.get("denominator") != 3
    ):
        raise ValueError(f"limiar Axelar esperado=2/3, obtido={threshold!r}")
    target = manifest.get("target_network")
    if (
        not isinstance(target, Mapping)
        or target.get("feepay_wallet_limit") != DEFAULT_FEEPAY_WALLET_LIMIT
    ):
        raise ValueError(
            f"feepay_wallet_limit esperado={DEFAULT_FEEPAY_WALLET_LIMIT}, "
            f"obtido={target.get('feepay_wallet_limit') if isinstance(target, Mapping) else None}"
        )


# ---------------------------------------------------------------------------
# Watcher EVM (`ActionGate` / `WormGraphReceiptAnchor` logs)
# ---------------------------------------------------------------------------


def _evm_json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 15.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if body.get("error") is not None:
        raise RuntimeError(f"erro JSON-RPC EVM em {method}: {body['error']}")
    return body.get("result")


def decode_receipt_anchored_log(
    log: Mapping[str, Any],
    *,
    source_chain: str,
    timestamp: int,
    emitter_address: str = "",
    signature: bytes = b"",
) -> EvmAnchoredReceiptEvent:
    """Decodifica um log EVM `ReceiptAnchored` emitido por `WormGraphReceiptAnchor.sol`."""
    topics = log.get("topics") or []
    if len(topics) < 4:
        raise ValueError(
            f"log ReceiptAnchored inválido: esperados >= 4 topics, obtidos {len(topics)}"
        )
    raw_data = str(log.get("data", "0x"))
    data_hex = raw_data[2:] if raw_data.startswith(("0x", "0X")) else raw_data
    data_bytes = bytes.fromhex(data_hex)
    if len(data_bytes) < 96:
        raise ValueError(f"dados ABI de ReceiptAnchored truncados ({len(data_bytes)} bytes)")

    chat_seed = "0x" + data_bytes[0:32].hex()
    sequence = int.from_bytes(data_bytes[32:64], "big")
    mmr_root = "0x" + data_bytes[64:96].hex()
    block_hex = str(log.get("blockNumber", "0x0"))
    block_number = int(block_hex, 16) if block_hex.startswith("0x") else int(block_hex)

    return EvmAnchoredReceiptEvent(
        source_chain=source_chain,
        receipt_hash=str(topics[1]).lower(),
        parent_hash=str(topics[2]).lower(),
        model_id=str(topics[3]).lower(),
        chat_seed=chat_seed,
        sequence=sequence,
        mmr_root=mmr_root,
        timestamp=int(timestamp),
        block_number=block_number,
        tx_hash=str(log.get("transactionHash", "")),
        emitter_address=emitter_address,
        signature=signature,
    )


class EvmActionGateWatcher:
    """Observador JSON-RPC de eventos `ReceiptAnchored` em `ActionGate` / `WormGraphReceiptAnchor`."""

    def __init__(
        self,
        rpc_url: str,
        anchor_address: str,
        source_chain: str,
        *,
        timeout_secs: float = 15.0,
        rpc_caller: Callable[[str, str, list[Any], float], Any] = _evm_json_rpc,
    ) -> None:
        self.rpc_url = rpc_url
        self.anchor_address = anchor_address
        self.source_chain = source_chain
        self.timeout_secs = timeout_secs
        self._rpc_caller = rpc_caller

    def get_latest_block(self) -> int:
        raw = self._rpc_caller(self.rpc_url, "eth_blockNumber", [], self.timeout_secs)
        return int(str(raw), 16)

    def poll_events(
        self, from_block: int, to_block: int | None = None
    ) -> list[EvmAnchoredReceiptEvent]:
        """Consulta logs `ReceiptAnchored` no intervalo `[from_block, to_block]`."""
        end_block = to_block if to_block is not None else self.get_latest_block()
        if end_block < from_block:
            return []

        logs = self._rpc_caller(
            self.rpc_url,
            "eth_getLogs",
            [
                {
                    "address": self.anchor_address,
                    "fromBlock": hex(from_block),
                    "toBlock": hex(end_block),
                    "topics": [RECEIPT_ANCHORED_TOPIC0],
                }
            ],
            self.timeout_secs,
        )
        events: list[EvmAnchoredReceiptEvent] = []
        for log in logs or []:
            block_hex = str(log.get("blockNumber", hex(from_block)))
            block = self._rpc_caller(
                self.rpc_url,
                "eth_getBlockByNumber",
                [block_hex, False],
                self.timeout_secs,
            )
            ts_raw = (block or {}).get("timestamp", "0x0")
            ts = int(str(ts_raw), 16) if str(ts_raw).startswith("0x") else int(ts_raw)
            events.append(
                decode_receipt_anchored_log(
                    log,
                    source_chain=self.source_chain,
                    timestamp=ts,
                )
            )
        return events


# ---------------------------------------------------------------------------
# Cliente Juno RPC/LCD (`ReceiptAnchor` + `x/feepay`)
# ---------------------------------------------------------------------------


def extract_rejection_reason_code(raw_error: str) -> str:
    """Extrai o código canônico de rejeição a partir de uma resposta de erro da Juno."""
    for code in KNOWN_REJECTION_CODES:
        if code in raw_error:
            return code
    lowered = raw_error.lower()
    if any(
        marker in lowered
        for marker in (
            "wallet limit",
            "feepay",
            "insufficient funds",
            "sponsor",
            "contract balance",
        )
    ):
        return REJECTED_SPONSOR_EXHAUSTED
    return "REJECTED_UNKNOWN_ERROR"


class JunoReceiptAnchorClient:
    """Cliente direto para submissão e consulta ao contrato CosmWasm `ReceiptAnchor` na Juno."""

    def __init__(
        self,
        *,
        lcd_url: str,
        rpc_url: str,
        contract_address: str,
        chain_id: str = "uni-7",
        relayer_key_name: str = "arkhe-relayer",
        timeout_secs: float = 15.0,
        http_get: Callable[[str, float], dict[str, Any]] | None = None,
        tx_submitter: Callable[[dict[str, Any]], str] | None = None,
    ) -> None:
        self.lcd_url = lcd_url.rstrip("/")
        self.rpc_url = rpc_url.rstrip("/")
        self.contract_address = contract_address
        self.chain_id = chain_id
        self.relayer_key_name = relayer_key_name
        self.timeout_secs = timeout_secs
        self._http_get = http_get or self._default_http_get
        self._tx_submitter = tx_submitter

    @staticmethod
    def _default_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def build_anchor_receipt_msg(
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str,
        signature: bytes,
    ) -> dict[str, Any]:
        """Monta o payload JSON de `ExecuteMsg::AnchorReceipt` compatível com o contrato CosmWasm."""
        return {
            "anchor_receipt": {
                "source_chain": source_chain,
                "receipt_hash": receipt_hash,
                "timestamp": int(timestamp),
                "emitter_address": emitter_address,
                "signature": base64.b64encode(signature).decode("ascii"),
            }
        }

    def submit_anchor_receipt(
        self,
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str,
        signature: bytes,
    ) -> str:
        """Submete `AnchorReceipt` diretamente à Juno (patrocinado via `x/feepay` com `--fees 0ujuno`)."""
        msg = self.build_anchor_receipt_msg(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
        )
        try:
            if self._tx_submitter is not None:
                return self._tx_submitter(msg)
            return self._submit_via_junod(msg)
        except RelayerRejectionError:
            raise
        except Exception as exc:
            reason_code = extract_rejection_reason_code(str(exc))
            raise RelayerRejectionError(reason_code, str(exc)) from exc

    def _submit_via_junod(self, msg: dict[str, Any]) -> str:
        cmd = [
            "junod",
            "tx",
            "wasm",
            "execute",
            self.contract_address,
            json.dumps(msg, separators=(",", ":")),
            "--from",
            self.relayer_key_name,
            "--chain-id",
            self.chain_id,
            "--node",
            self.rpc_url,
            "--gas",
            "250000",
            "--fees",
            "0ujuno",
            "--output",
            "json",
            "-y",
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=self.timeout_secs,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        if proc.returncode != 0:
            reason_code = extract_rejection_reason_code(combined)
            raise RelayerRejectionError(reason_code, combined)
        parsed = json.loads(proc.stdout)
        code = int(parsed.get("code", 0))
        if code != 0:
            raw_log = str(parsed.get("raw_log", combined))
            reason_code = extract_rejection_reason_code(raw_log)
            raise RelayerRejectionError(reason_code, raw_log)
        return str(parsed.get("txhash", ""))

    def smart_query(self, query_msg: dict[str, Any]) -> dict[str, Any]:
        """Executa uma consulta smart CosmWasm via Juno LCD REST API."""
        encoded = base64.b64encode(
            json.dumps(query_msg, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        quoted = urllib.parse.quote(encoded, safe="")
        url = f"{self.lcd_url}/cosmwasm/wasm/v1/contract/{self.contract_address}/smart/{quoted}"
        body = self._http_get(url, self.timeout_secs)
        return dict(body.get("data", body))

    def query_receipt(self, receipt_hash: str) -> dict[str, Any] | None:
        data = self.smart_query({"get_receipt": {"receipt_hash": receipt_hash}})
        return data.get("receipt")

    def query_anchor_state(self) -> dict[str, Any]:
        return self.smart_query({"get_anchor_state": {}})


# ---------------------------------------------------------------------------
# Orquestrador `AnchorRelayer`
# ---------------------------------------------------------------------------


@dataclass
class AnchorRelayer:
    """Relayer direto de recibos EVM `ActionGate` para o contrato CosmWasm `ReceiptAnchor`."""

    watcher: EvmActionGateWatcher
    juno_client: JunoReceiptAnchorClient
    pending_receipts: list[EvmAnchoredReceiptEvent] = field(default_factory=list)
    rejection_log: list[dict[str, Any]] = field(default_factory=list)

    def _record_rejection(self, receipt_hash: str, reason_code: str, detail: str) -> None:
        entry = {
            "receipt_hash": receipt_hash,
            "reason_code": reason_code,
            "detail": detail,
        }
        self.rejection_log.append(entry)
        logger.warning(
            "Recibo rejeitado na ancoragem Juno: reason_code=%s receipt_hash=%s detail=%s",
            reason_code,
            receipt_hash,
            detail,
        )

    def relay_event(self, event: EvmAnchoredReceiptEvent) -> RelayVerificationResult:
        """Verifica assinatura low-`s`, envia `AnchorReceipt` à Juno e valida o estado ancorado."""
        digest = compute_canonical_receipt_digest(
            event.source_chain,
            event.receipt_hash,
            event.timestamp,
        )
        try:
            verify_secp256k1_low_s(digest, event.signature, event.emitter_address)
        except RelayerRejectionError as exc:
            self._record_rejection(event.receipt_hash, exc.reason_code, exc.detail)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=event.sequence,
                mmr_root=event.mmr_root,
                tx_hash="",
                verified=False,
                reason_code=exc.reason_code,
            )

        try:
            tx_hash = self.juno_client.submit_anchor_receipt(
                source_chain=event.source_chain,
                receipt_hash=event.receipt_hash,
                timestamp=event.timestamp,
                emitter_address=event.emitter_address,
                signature=event.signature,
            )
        except RelayerRejectionError as exc:
            self._record_rejection(event.receipt_hash, exc.reason_code, exc.detail)
            # Fail-closed: preserva o recibo pendente quando o saldo x/feepay ou wallet_limit esgota.
            if exc.reason_code == REJECTED_SPONSOR_EXHAUSTED:
                self.pending_receipts.append(event)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=event.sequence,
                mmr_root=event.mmr_root,
                tx_hash="",
                verified=False,
                reason_code=exc.reason_code,
            )

        # Confirmação ponta a ponta via consulta ao contrato na Juno.
        anchored = self.juno_client.query_receipt(event.receipt_hash)
        anchor_state = self.juno_client.query_anchor_state()
        if anchored is None:
            detail = "recibo não encontrado em GetReceipt após broadcast"
            self._record_rejection(event.receipt_hash, "REJECTED_ANCHOR_MISMATCH", detail)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=event.sequence,
                mmr_root=event.mmr_root,
                tx_hash=tx_hash,
                verified=False,
                reason_code="REJECTED_ANCHOR_MISMATCH",
            )

        matches = (
            anchored.get("receipt_hash") == event.receipt_hash
            and int(anchored.get("sequence", -1)) == event.sequence
            and str(anchored.get("mmr_root", "")).lower() == event.mmr_root.lower()
            and int(anchor_state.get("sequence", -1)) >= event.sequence
        )
        if not matches:
            detail = (
                f"divergência pós-ancoragem: esperado seq={event.sequence} mmr={event.mmr_root}, "
                f"obtido seq={anchored.get('sequence')} mmr={anchored.get('mmr_root')}"
            )
            self._record_rejection(event.receipt_hash, "REJECTED_ANCHOR_MISMATCH", detail)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=int(anchored.get("sequence", 0)),
                mmr_root=str(anchored.get("mmr_root", "")),
                tx_hash=tx_hash,
                verified=False,
                reason_code="REJECTED_ANCHOR_MISMATCH",
            )

        logger.info(
            "Recibo ancorado e verificado na Juno: receipt_hash=%s sequence=%s mmr_root=%s tx_hash=%s",
            event.receipt_hash,
            event.sequence,
            event.mmr_root,
            tx_hash,
        )
        return RelayVerificationResult(
            receipt_hash=event.receipt_hash,
            sequence=int(anchored["sequence"]),
            mmr_root=str(anchored["mmr_root"]),
            tx_hash=tx_hash,
            verified=True,
            reason_code=None,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Relayer off-chain direto de recibos EVM ActionGate para Juno ReceiptAnchor "
            "(x/feepay wallet_limit=100; modo direto depende de chaves de relayer gerenciadas "
            "pelo operador até a ativação do Axelar GMP via governança)."
        )
    )
    parser.add_argument(
        "--validate-axelar-manifest",
        type=Path,
        help="Valida o manifesto JSON da declaração de confiança Axelar (50 validadores, QV, 2/3).",
    )
    args = parser.parse_args(argv)

    if args.validate_axelar_manifest is not None:
        manifest = json.loads(args.validate_axelar_manifest.read_text(encoding="utf-8"))
        validate_axelar_trust_declaration(manifest)
        print(
            f"OK: manifesto Axelar validado ({args.validate_axelar_manifest}): "
            "50 validadores, votação quadrática, limiar 2/3, x/feepay wallet_limit=100."
        )
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
