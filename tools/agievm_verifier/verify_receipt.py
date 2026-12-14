#!/usr/bin/env python3
"""Verificador independente e autocontido de recibos AGIEVM Stage 0 via JSON-RPC puro.

Este script não importa nenhum módulo `arkhe` nem `web3`. Utiliza apenas a biblioteca
padrão do Python (`urllib.request`, `json`) e `eth_hash.auto.keccak` para:
1. Consultar `eth_getTransactionReceipt` e extrair o evento `ReceiptAnchored`.
2. Rederivar `chat_seed`, `model_id`, `reply_hash` e (quando `nonce` é informado) `receipt_hash`.
3. Resolver o contrato `IChatModel` via `ActionGate.modelRegistry()` e `ModelRegistry.resolve(bytes32)`.
4. Codificar diretamente a calldata ABI de `replay(bytes,bytes32)` e validar `Answer(read, reply, seed)`.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from eth_hash.auto import keccak

# Seletores e tópicos canônicos do AGIEVM Stage 0 (rafael-arkhe/arkhe-chain/contracts/agievm/src/)
SELECTOR_REPLAY: bytes = bytes(keccak(b"replay(bytes,bytes32)"))[:4]
SELECTOR_RESOLVE: bytes = bytes(keccak(b"resolve(bytes32)"))[:4]
SELECTOR_MODEL_REGISTRY: bytes = bytes(keccak(b"modelRegistry()"))[:4]
RECEIPT_ANCHORED_TOPIC: bytes = bytes(
    keccak(b"ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)")
)


class VerificationError(RuntimeError):
    """Erro levantado quando a verificação do recibo Stage 0 falha."""


def _keccak256(data: bytes) -> bytes:
    return bytes(keccak(data))


def _hex_to_bytes(value: str | bytes, expected_len: int | None = None) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        cleaned = value[2:] if value.startswith(("0x", "0X")) else value
        if len(cleaned) % 2 != 0:
            cleaned = "0" + cleaned
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise VerificationError(f"Valor hexadecimal inválido: {value!r}") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise VerificationError(
            f"Tamanho inválido: esperado {expected_len} bytes, obtido {len(raw)}"
        )
    return raw


def _bytes_to_hex(data: bytes) -> str:
    return "0x" + data.hex()


def _encode_uint256(value: int) -> bytes:
    if value < 0 or value >= (1 << 256):
        raise VerificationError(f"uint256 fora dos limites: {value}")
    return value.to_bytes(32, "big")


def _decode_uint256(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 32 > len(data):
        raise VerificationError(f"Retorno ABI truncado em offset={offset}")
    return int.from_bytes(data[offset : offset + 32], "big")


def _decode_address(data: bytes, offset: int = 0) -> str:
    if offset + 32 > len(data):
        raise VerificationError("Retorno ABI truncado ao decodificar address")
    word = data[offset : offset + 32]
    if word[:12] != b"\x00" * 12:
        raise VerificationError("Endereço ABI inválido: bytes superiores não zerados")
    return "0x" + word[12:].hex()


def _encode_bytes_tail(value: bytes) -> bytes:
    pad_len = (32 - (len(value) % 32)) % 32
    return _encode_uint256(len(value)) + value + (b"\x00" * pad_len)


def _decode_bytes_at(data: bytes, offset: int) -> bytes:
    length = _decode_uint256(data, offset)
    start = offset + 32
    end = start + length
    if end > len(data):
        raise VerificationError("Campo dinâmico bytes truncado no retorno ABI")
    return data[start:end]


def encode_replay_calldata(prompt: bytes, seed: bytes) -> bytes:
    """Codifica a calldata ABI canônica de `IChatModel.replay(bytes,bytes32)`."""
    if len(seed) != 32:
        raise VerificationError(f"seed deve ter 32 bytes, obtido {len(seed)}")
    return SELECTOR_REPLAY + _encode_uint256(64) + seed + _encode_bytes_tail(prompt)


def decode_answer_return(data: bytes) -> tuple[bytes, bytes, bytes]:
    """Decodifica `returns (Answer memory)` -> `(read, reply, seed)`."""
    tuple_offset = _decode_uint256(data, 0)
    if tuple_offset + 96 > len(data):
        raise VerificationError("Tupla Answer truncada no retorno de replay()")
    read_rel = _decode_uint256(data, tuple_offset)
    reply_rel = _decode_uint256(data, tuple_offset + 32)
    seed = data[tuple_offset + 64 : tuple_offset + 96]
    read_bytes = _decode_bytes_at(data, tuple_offset + read_rel)
    reply_bytes = _decode_bytes_at(data, tuple_offset + reply_rel)
    return read_bytes, reply_bytes, seed


def _json_rpc_call(rpc_url: str, method: str, params: list[Any], timeout: float = 15.0) -> Any:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise VerificationError(f"HTTP {exc.code} em {method}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise VerificationError(f"Falha de rede em {method}: {exc.reason}") from exc

    parsed = json.loads(raw.decode("utf-8"))
    if parsed.get("error") is not None:
        raise VerificationError(f"Erro JSON-RPC em {method}: {parsed['error']}")
    if "result" not in parsed:
        raise VerificationError(f"Resposta JSON-RPC sem campo 'result' em {method}")
    return parsed["result"]


def _eth_call(rpc_url: str, to: str, calldata: bytes, block: str, timeout: float = 15.0) -> bytes:
    raw_hex = _json_rpc_call(
        rpc_url,
        "eth_call",
        [{"to": to, "data": _bytes_to_hex(calldata)}, block],
        timeout=timeout,
    )
    if not isinstance(raw_hex, str):
        raise VerificationError(f"Retorno inválido de eth_call: {raw_hex!r}")
    return _hex_to_bytes(raw_hex)


def verify_receipt(
    *,
    rpc_url: str,
    tx_hash: str,
    prompt: bytes,
    gate_address: str | None = None,
    model_registry: str | None = None,
    model_address: str | None = None,
    nonce: int | None = None,
    expected_chat_seed: str | bytes | None = None,
    expected_model_id: str | bytes | None = None,
    expected_receipt_hash: str | bytes | None = None,
    block: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Rederiva `chat_seed` e `model_id` do recibo on-chain e valida `replay(bytes,bytes32)`."""
    tx_receipt = _json_rpc_call(rpc_url, "eth_getTransactionReceipt", [tx_hash], timeout=timeout)
    if not isinstance(tx_receipt, dict):
        raise VerificationError(f"Recibo de transação não encontrado para {tx_hash}")

    status = tx_receipt.get("status")
    if status is not None and int(status, 16) != 1:
        raise VerificationError(f"Transação falhou on-chain (status={status!r})")

    target_gate = gate_address.lower() if gate_address else None
    matched_log: dict[str, Any] | None = None
    for log in tx_receipt.get("logs", []):
        if not isinstance(log, dict):
            continue
        emitter = str(log.get("address", "")).lower()
        if target_gate is not None and emitter != target_gate:
            continue
        topics = log.get("topics")
        if not isinstance(topics, list) or len(topics) != 4:
            continue
        if _hex_to_bytes(topics[0], expected_len=32) == RECEIPT_ANCHORED_TOPIC:
            matched_log = log
            break

    if matched_log is None:
        raise VerificationError("Evento ReceiptAnchored não encontrado nos logs da transação")

    resolved_gate = (gate_address or str(matched_log.get("address", ""))).lower()
    topics = matched_log["topics"]
    receipt_hash = _hex_to_bytes(topics[1], expected_len=32)
    proposal_hash = _hex_to_bytes(topics[2], expected_len=32)
    model_id = _hex_to_bytes(topics[3], expected_len=32)

    data = _hex_to_bytes(matched_log.get("data", "0x"), expected_len=160)
    chat_seed = data[0:32]
    reply_hash = data[32:64]
    gate_version = data[64:96]
    policy_id = data[96:128]
    signature_scheme = data[128:160]

    if expected_chat_seed is not None:
        exp_seed = _hex_to_bytes(expected_chat_seed, expected_len=32)
        if chat_seed != exp_seed:
            raise VerificationError(
                f"Divergência em chat_seed: esperado {_bytes_to_hex(exp_seed)}, "
                f"ancorado {_bytes_to_hex(chat_seed)}"
            )

    if expected_model_id is not None:
        exp_model = _hex_to_bytes(expected_model_id, expected_len=32)
        if model_id != exp_model:
            raise VerificationError(
                f"Divergência em model_id: esperado {_bytes_to_hex(exp_model)}, "
                f"ancorado {_bytes_to_hex(model_id)}"
            )

    if expected_receipt_hash is not None:
        exp_receipt = _hex_to_bytes(expected_receipt_hash, expected_len=32)
        if receipt_hash != exp_receipt:
            raise VerificationError(
                f"Divergência em receipt_hash: esperado {_bytes_to_hex(exp_receipt)}, "
                f"ancorado {_bytes_to_hex(receipt_hash)}"
            )

    computed_receipt_hash: bytes | None = None
    if nonce is not None:
        computed_receipt_hash = _keccak256(
            proposal_hash
            + model_id
            + _encode_uint256(nonce)
            + chat_seed
            + reply_hash
            + gate_version
            + policy_id
            + signature_scheme
        )
        if computed_receipt_hash != receipt_hash:
            raise VerificationError(
                f"receiptHash rederivado ({_bytes_to_hex(computed_receipt_hash)}) "
                f"diverge do ancorado ({_bytes_to_hex(receipt_hash)})"
            )

    call_block = block or tx_receipt.get("blockNumber") or "latest"

    resolved_model = model_address.lower() if model_address else None
    if resolved_model is None:
        registry_addr = model_registry
        if registry_addr is None:
            if not resolved_gate:
                raise VerificationError(
                    "Endereço do ActionGate ausente para resolver ModelRegistry"
                )
            raw_registry = _eth_call(
                rpc_url, resolved_gate, SELECTOR_MODEL_REGISTRY, call_block, timeout=timeout
            )
            registry_addr = _decode_address(raw_registry)
        raw_model = _eth_call(
            rpc_url, registry_addr, SELECTOR_RESOLVE + model_id, call_block, timeout=timeout
        )
        resolved_model = _decode_address(raw_model)

    if resolved_model == "0x" + ("00" * 20):
        raise VerificationError(
            f"model_id {_bytes_to_hex(model_id)} resolveu para address(0) no ModelRegistry"
        )

    replay_calldata = encode_replay_calldata(prompt, chat_seed)
    raw_answer = _eth_call(rpc_url, resolved_model, replay_calldata, call_block, timeout=timeout)
    replay_read, replay_reply, replay_seed = decode_answer_return(raw_answer)

    if replay_seed != chat_seed:
        raise VerificationError(
            f"replay().seed ({_bytes_to_hex(replay_seed)}) diverge de chat_seed "
            f"({_bytes_to_hex(chat_seed)})"
        )

    computed_reply_hash = _keccak256(replay_reply)
    if computed_reply_hash != reply_hash:
        raise VerificationError(
            f"keccak256(replay().reply) ({_bytes_to_hex(computed_reply_hash)}) "
            f"diverge de replyHash ({_bytes_to_hex(reply_hash)})"
        )

    if replay_read != prompt:
        raise VerificationError("replay().read diverge do prompt original")

    return {
        "verified": True,
        "tx_hash": tx_hash,
        "block": call_block,
        "gate_address": resolved_gate,
        "model_address": resolved_model,
        "model_id": _bytes_to_hex(model_id),
        "chat_seed": _bytes_to_hex(chat_seed),
        "receipt_hash": _bytes_to_hex(receipt_hash),
        "proposal_hash": _bytes_to_hex(proposal_hash),
        "reply_hash": _bytes_to_hex(reply_hash),
        "gate_version": _bytes_to_hex(gate_version),
        "policy_id": _bytes_to_hex(policy_id),
        "signature_scheme": _bytes_to_hex(signature_scheme),
        "replay_reply_hex": _bytes_to_hex(replay_reply),
        "receipt_hash_rederived": computed_receipt_hash is not None,
    }


def _load_prompt(args: argparse.Namespace, receipt_data: dict[str, Any]) -> bytes:
    if args.prompt_hex is not None:
        return _hex_to_bytes(args.prompt_hex)
    if args.prompt is not None:
        return args.prompt.encode("utf-8")
    if "prompt_hex" in receipt_data and receipt_data["prompt_hex"] is not None:
        return _hex_to_bytes(str(receipt_data["prompt_hex"]))
    if "prompt" in receipt_data and receipt_data["prompt"] is not None:
        return str(receipt_data["prompt"]).encode("utf-8")
    raise VerificationError("Prompt obrigatório via --prompt, --prompt-hex ou arquivo --receipt")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verifica um recibo AGIEVM Stage 0 via JSON-RPC puro (rederivando chat_seed, "
            "model_id e validando IChatModel.replay(bytes,bytes32))."
        )
    )
    parser.add_argument("--rpc-url", required=True, help="URL HTTP/HTTPS do endpoint JSON-RPC")
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON com metadados do recibo (tx_hash, prompt, nonce, etc.)",
    )
    parser.add_argument("--tx-hash", default=None, help="Hash da transação de executeAction")
    parser.add_argument("--prompt", default=None, help="Prompt UTF-8 original")
    parser.add_argument("--prompt-hex", default=None, help="Prompt original em hexadecimal")
    parser.add_argument("--gate-address", default=None, help="Endereço opcional do ActionGate")
    parser.add_argument("--model-registry", default=None, help="Endereço opcional do ModelRegistry")
    parser.add_argument("--model-address", default=None, help="Endereço opcional do IChatModel")
    parser.add_argument("--nonce", type=int, default=None, help="Nonce para rederivar receiptHash")
    parser.add_argument(
        "--block", default=None, help="Bloco alvo para eth_call (padrão: bloco do recibo)"
    )
    parser.add_argument("--timeout", type=float, default=15.0, help="Timeout HTTP em segundos")

    args = parser.parse_args(argv)
    receipt_data: dict[str, Any] = {}
    if args.receipt is not None:
        receipt_data = json.loads(args.receipt.read_text(encoding="utf-8"))
        if not isinstance(receipt_data, dict):
            print("ERRO: arquivo --receipt deve conter um objeto JSON", file=sys.stderr)
            return 1

    tx_hash = args.tx_hash or receipt_data.get("tx_hash")
    if not tx_hash:
        print("ERRO: informe --tx-hash ou forneça 'tx_hash' em --receipt", file=sys.stderr)
        return 1

    try:
        prompt_bytes = _load_prompt(args, receipt_data)
        nonce = args.nonce if args.nonce is not None else receipt_data.get("nonce")
        result = verify_receipt(
            rpc_url=args.rpc_url,
            tx_hash=str(tx_hash),
            prompt=prompt_bytes,
            gate_address=args.gate_address or receipt_data.get("gate_address"),
            model_registry=args.model_registry or receipt_data.get("model_registry"),
            model_address=args.model_address or receipt_data.get("model_address"),
            nonce=int(nonce) if nonce is not None else None,
            expected_chat_seed=receipt_data.get("chat_seed")
            or receipt_data.get("expected_chat_seed"),
            expected_model_id=receipt_data.get("model_id") or receipt_data.get("expected_model_id"),
            expected_receipt_hash=(
                receipt_data.get("receipt_hash") or receipt_data.get("expected_receipt_hash")
            ),
            block=args.block or receipt_data.get("block"),
            timeout=args.timeout,
        )
    except VerificationError as exc:
        print(
            json.dumps({"verified": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr
        )
        return 1

    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
