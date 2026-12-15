#!/usr/bin/env python3
"""Verificador autônomo de recibos AGIEVM Stage 0 (zero importações `arkhe`).

Rederiva `model_id`, `chat_seed`, `reply_hash` e `receipt_hash` a partir de um
recibo Stage 0 em JSON e valida `IChatModel.replay(bytes, bytes32)` contra um
endpoint RPC EVM (por exemplo, Arbitrum Sepolia ou RPC local/simulado).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from eth_abi import encode as abi_encode
from web3 import Web3
from web3.exceptions import Web3Exception

# ABI canônica mínima do whitepaper ChatEVM (`IChatModel.sol`).
ICHAT_MODEL_ABI: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "card",
        "inputs": [],
        "outputs": [{"name": "", "type": "string", "internalType": "string"}],
        "stateMutability": "view",
    },
    {
        "type": "function",
        "name": "chat",
        "inputs": [{"name": "prompt", "type": "bytes", "internalType": "bytes"}],
        "outputs": [
            {
                "components": [
                    {"internalType": "bytes", "name": "read", "type": "bytes"},
                    {"internalType": "bytes", "name": "reply", "type": "bytes"},
                    {"internalType": "bytes32", "name": "seed", "type": "bytes32"},
                ],
                "internalType": "struct IChatModel.Answer",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
    },
    {
        "type": "function",
        "name": "replay",
        "inputs": [
            {"name": "prompt", "type": "bytes", "internalType": "bytes"},
            {"name": "seed", "type": "bytes32", "internalType": "bytes32"},
        ],
        "outputs": [
            {
                "components": [
                    {"internalType": "bytes", "name": "read", "type": "bytes"},
                    {"internalType": "bytes", "name": "reply", "type": "bytes"},
                    {"internalType": "bytes32", "name": "seed", "type": "bytes32"},
                ],
                "internalType": "struct IChatModel.Answer",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
    },
]

MODEL_REGISTRY_ABI: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "resolve",
        "inputs": [{"name": "modelId", "type": "bytes32", "internalType": "bytes32"}],
        "outputs": [{"name": "model", "type": "address", "internalType": "address"}],
        "stateMutability": "view",
    }
]


def _parse_hex_bytes(value: str | bytes, field_name: str, expected_len: int | None = None) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        cleaned = value.removeprefix("0x")
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"Campo hexadecimal inválido '{field_name}': {exc}") from exc
    else:
        raise TypeError(f"Campo '{field_name}' deve ser string hexadecimal ou bytes")

    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Campo '{field_name}' deve ter {expected_len} bytes (obtido {len(raw)})")
    return raw


def derive_model_id(receipt: dict[str, Any]) -> bytes:
    """Rederiva `model_id` a partir de `model_name` (quando presente) ou valida `model_id`."""
    receipt_model_id = _parse_hex_bytes(receipt["model_id"], "model_id", expected_len=32)
    model_name = receipt.get("model_name")
    if model_name is not None:
        if not isinstance(model_name, str) or not model_name:
            raise ValueError("Campo 'model_name' deve ser string não vazia quando fornecido")
        derived = bytes(Web3.keccak(text=model_name))
        if derived != receipt_model_id:
            raise ValueError(
                f"Divergência de model_id: keccak256({model_name!r})=0x{derived.hex()} "
                f"!= recibo=0x{receipt_model_id.hex()}"
            )
        return derived
    return receipt_model_id


def derive_chat_seed(receipt: dict[str, Any], prompt: bytes) -> bytes:
    """Rederiva `chat_seed` a partir de `seed_salt` + `prompt` (quando presente) ou valida `chat_seed`."""
    receipt_seed = _parse_hex_bytes(receipt["chat_seed"], "chat_seed", expected_len=32)
    seed_salt_raw = receipt.get("seed_salt")
    if seed_salt_raw is not None:
        seed_salt = _parse_hex_bytes(seed_salt_raw, "seed_salt", expected_len=32)
        derived = bytes(Web3.keccak(seed_salt + prompt))
        if derived != receipt_seed:
            raise ValueError(
                f"Divergência de chat_seed: keccak256(seed_salt || prompt)=0x{derived.hex()} "
                f"!= recibo=0x{receipt_seed.hex()}"
            )
        return derived
    return receipt_seed


def compute_receipt_hash(
    *,
    proposal_hash: bytes,
    model_id: bytes,
    nonce: int,
    chat_seed: bytes,
    reply_hash: bytes,
    gate_version: bytes,
    policy_id: bytes,
    signature_scheme: bytes,
) -> bytes:
    """Rederiva `receiptHash` com a mesma codificação ABI de `ActionGate.sol`."""
    encoded = abi_encode(
        [
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
        ],
        [
            proposal_hash,
            model_id,
            nonce,
            chat_seed,
            reply_hash,
            gate_version,
            policy_id,
            signature_scheme,
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_receipt_hash_v2(
    *,
    proposal_hash: bytes,
    model_id: bytes,
    nonce: int,
    chat_seed: bytes,
    reply_hash: bytes,
    gate_version: bytes,
    policy_id: bytes,
    signature_scheme: bytes,
    capability_flags: int,
    action_type: int,
    dapp_name_hash: bytes,
    skill_id: bytes,
    skill_hash: bytes,
    proof_scheme_id: bytes,
    proof_digest: bytes,
) -> bytes:
    """Rederiva `receiptHash` V2 com a mesma codificação ABI de `ActionGate._computeReceiptHashV2`."""
    encoded = abi_encode(
        [
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "uint256",
            "uint8",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
        ],
        [
            proposal_hash,
            model_id,
            nonce,
            chat_seed,
            reply_hash,
            gate_version,
            policy_id,
            signature_scheme,
            capability_flags,
            action_type,
            dapp_name_hash,
            skill_id,
            skill_hash,
            proof_scheme_id,
            proof_digest,
        ],
    )
    return bytes(Web3.keccak(encoded))


def _is_v2_receipt(receipt: dict[str, Any]) -> bool:
    """Detecta se o recibo segue o formato V2 (`ActionReceiptV2Anchored`)."""
    return receipt.get("receipt_version") == 2 or "capability_flags" in receipt


def _parse_optional_bytes32(receipt: dict[str, Any], field_name: str) -> bytes:
    raw = receipt.get(field_name)
    if raw is None:
        return b"\x00" * 32
    return _parse_hex_bytes(raw, field_name, expected_len=32)


def verify_receipt_against_web3(
    receipt: dict[str, Any],
    w3: Web3,
    *,
    model_address_override: str | None = None,
    model_registry_override: str | None = None,
) -> dict[str, Any]:
    """Valida integridade criptográfica do recibo Stage 0 ou V2 e executa `IChatModel.replay()`."""
    prompt = _parse_hex_bytes(receipt["prompt"], "prompt")
    expected_reply = _parse_hex_bytes(receipt["reply"], "reply")
    proposal_hash = _parse_hex_bytes(receipt["proposal_hash"], "proposal_hash", expected_len=32)
    gate_version = _parse_hex_bytes(receipt["gate_version"], "gate_version", expected_len=32)
    policy_id = _parse_hex_bytes(receipt["policy_id"], "policy_id", expected_len=32)
    signature_scheme = _parse_hex_bytes(
        receipt["signature_scheme"], "signature_scheme", expected_len=32
    )
    expected_reply_hash = _parse_hex_bytes(receipt["reply_hash"], "reply_hash", expected_len=32)
    expected_receipt_hash = _parse_hex_bytes(
        receipt["receipt_hash"], "receipt_hash", expected_len=32
    )
    nonce = int(receipt["nonce"])

    # 1. Rederivação de model_id e chat_seed
    derived_model_id = derive_model_id(receipt)
    derived_chat_seed = derive_chat_seed(receipt, prompt)

    # 2. Rederivação de reply_hash e receipt_hash
    computed_reply_hash = bytes(Web3.keccak(expected_reply))
    if computed_reply_hash != expected_reply_hash:
        raise ValueError(
            f"Divergência de reply_hash: calculado=0x{computed_reply_hash.hex()} "
            f"!= recibo=0x{expected_reply_hash.hex()}"
        )

    is_v2 = _is_v2_receipt(receipt)
    capability_flags: int | None = None
    if is_v2:
        capability_flags = int(receipt.get("capability_flags", 0))
        action_type = int(receipt.get("action_type", 0))
        if "dapp_name_hash" in receipt and receipt["dapp_name_hash"] is not None:
            dapp_name_hash = _parse_hex_bytes(
                receipt["dapp_name_hash"], "dapp_name_hash", expected_len=32
            )
        else:
            dapp_name = receipt.get("dapp_name", "")
            if not isinstance(dapp_name, str):
                raise TypeError("Campo 'dapp_name' deve ser string")
            dapp_name_hash = bytes(Web3.keccak(text=dapp_name))
        skill_id = _parse_optional_bytes32(receipt, "skill_id")
        skill_hash = _parse_optional_bytes32(receipt, "skill_hash")
        proof_scheme_id = _parse_optional_bytes32(receipt, "proof_scheme_id")
        proof_digest = _parse_optional_bytes32(receipt, "proof_digest")
        computed_receipt_hash = compute_receipt_hash_v2(
            proposal_hash=proposal_hash,
            model_id=derived_model_id,
            nonce=nonce,
            chat_seed=derived_chat_seed,
            reply_hash=computed_reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=signature_scheme,
            capability_flags=capability_flags,
            action_type=action_type,
            dapp_name_hash=dapp_name_hash,
            skill_id=skill_id,
            skill_hash=skill_hash,
            proof_scheme_id=proof_scheme_id,
            proof_digest=proof_digest,
        )
    else:
        computed_receipt_hash = compute_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=derived_model_id,
            nonce=nonce,
            chat_seed=derived_chat_seed,
            reply_hash=computed_reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=signature_scheme,
        )
    if computed_receipt_hash != expected_receipt_hash:
        raise ValueError(
            f"Divergência de receipt_hash: calculado=0x{computed_receipt_hash.hex()} "
            f"!= recibo=0x{expected_receipt_hash.hex()}"
        )

    # 3. Resolução opcional via ModelRegistry + validação de endereço do modelo
    model_address = Web3.to_checksum_address(model_address_override or receipt["model_address"])
    registry_addr = model_registry_override or receipt.get("model_registry_address")
    if registry_addr:
        registry = w3.eth.contract(
            address=Web3.to_checksum_address(registry_addr),
            abi=MODEL_REGISTRY_ABI,
        )
        resolved = Web3.to_checksum_address(registry.functions.resolve(derived_model_id).call())
        if resolved != model_address:
            raise ValueError(
                f"Divergência no ModelRegistry: resolve(model_id)={resolved} "
                f"!= model_address={model_address}"
            )

    # 4. Execução de IChatModel.replay(bytes, bytes32) no endpoint RPC
    model_contract = w3.eth.contract(address=model_address, abi=ICHAT_MODEL_ABI)
    replayed_read, replayed_reply, replayed_seed = model_contract.functions.replay(
        prompt, derived_chat_seed
    ).call()

    replayed_read_bytes = bytes(replayed_read)
    replayed_reply_bytes = bytes(replayed_reply)
    replayed_seed_bytes = bytes(replayed_seed)

    if replayed_read_bytes != prompt:
        raise ValueError("Divergência em replay().read em relação ao prompt do recibo")
    if replayed_seed_bytes != derived_chat_seed:
        raise ValueError(
            f"Divergência em replay().seed: 0x{replayed_seed_bytes.hex()} "
            f"!= 0x{derived_chat_seed.hex()}"
        )
    if replayed_reply_bytes != expected_reply:
        raise ValueError("Divergência em replay().reply em relação à resposta do recibo")
    if bytes(Web3.keccak(replayed_reply_bytes)) != computed_reply_hash:
        raise ValueError("Divergência no hash keccak256 de replay().reply")

    summary: dict[str, Any] = {
        "valid": True,
        "model_address": model_address,
        "model_id": "0x" + derived_model_id.hex(),
        "chat_seed": "0x" + derived_chat_seed.hex(),
        "reply_hash": "0x" + computed_reply_hash.hex(),
        "receipt_hash": "0x" + computed_receipt_hash.hex(),
    }
    if is_v2:
        summary["receipt_version"] = 2
        summary["capability_flags"] = capability_flags
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verifica um recibo AGIEVM Stage 0 rederivando model_id e chat_seed "
            "e validando IChatModel.replay(bytes, bytes32)."
        )
    )
    parser.add_argument(
        "--receipt",
        required=True,
        type=Path,
        help="Caminho para o arquivo JSON do recibo Stage 0.",
    )
    parser.add_argument(
        "--rpc-url",
        required=True,
        help="URL HTTP(S) do endpoint RPC EVM (ex.: Arbitrum Sepolia ou RPC local).",
    )
    parser.add_argument(
        "--model-address",
        default=None,
        help="Sobrescreve o endereço do contrato IChatModel informado no recibo.",
    )
    parser.add_argument(
        "--model-registry",
        default=None,
        help="Endereço opcional do contrato ModelRegistry para validar resolve(model_id).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emite o resultado da verificação em JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
        w3 = Web3(Web3.HTTPProvider(args.rpc_url))
        summary = verify_receipt_against_web3(
            receipt,
            w3,
            model_address_override=args.model_address,
            model_registry_override=args.model_registry,
        )
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, Web3Exception) as exc:
        if args.json_output:
            print(json.dumps({"valid": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"FALHA na verificação do recibo Stage 0: {exc}", file=sys.stderr)
        return 1

    if args.json_output:
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    else:
        print(
            "OK: recibo Stage 0 verificado com sucesso "
            f"(model_id={summary['model_id']}, chat_seed={summary['chat_seed']}, "
            f"receipt_hash={summary['receipt_hash']})."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
