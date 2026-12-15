#!/usr/bin/env python3
"""Verificador externo autônomo de recibos AGI-N1 (Stage 0).

Ferramenta independente que re-deriva hashes e recibos usando exclusivamente a
biblioteca padrão Python, consulta o evento `ReceiptSealed` via JSON-RPC em Anvil
e garante isolamento estrito do código do copiloto (`agi_core.copilot`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

# Salvaguarda obrigatória de isolamento: este verificador nunca pode importar `agi_core.copilot`.
assert "agi_core.copilot" not in sys.modules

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

_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"(?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-\d{4}\b"),
)

# Constantes do Keccak-f[1600] (Ethereum Keccak-256 com padding 0x01).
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


def keccak256(data: bytes) -> bytes:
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
    return "0x" + keccak256(data).hex()


APPROVED_CODE = keccak256_hex(b"APPROVED")
ZERO_BYTES32 = "0x" + ("00" * 32)
RECEIPT_SEALED_SIGNATURE = (
    "ReceiptSealed("
    "bytes32,bytes32,bytes32,string,string,bytes32,string,uint16,uint16,"
    "(bool,bytes32,bytes32,bytes,address))"
)
RECEIPT_SEALED_TOPIC0 = keccak256_hex(RECEIPT_SEALED_SIGNATURE.encode("utf-8"))
RECEIPT_COMPLIANCE_SEALED_SIGNATURE = (
    "ReceiptComplianceSealed(bytes32,bytes32,bytes32,bytes32,bytes32)"
)
RECEIPT_COMPLIANCE_SEALED_TOPIC0 = keccak256_hex(
    RECEIPT_COMPLIANCE_SEALED_SIGNATURE.encode("utf-8")
)


def _norm_bytes32(value: str, name: str) -> str:
    cleaned = value.lower()[2:] if value.lower().startswith("0x") else value.lower()
    if len(cleaned) != 64:
        raise ValueError(f"{name} inválido (esperados 64 hex chars): {value!r}")
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def _norm_address(value: str, name: str) -> str:
    cleaned = value.lower()[2:] if value.lower().startswith("0x") else value.lower()
    if len(cleaned) != 40:
        raise ValueError(f"{name} inválido (esperados 40 hex chars): {value!r}")
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _enc_uint(val: int) -> bytes:
    return int(val).to_bytes(32, "big")


def _enc_bool(val: bool) -> bytes:
    return _enc_uint(1 if val else 0)


def _enc_address(addr: str) -> bytes:
    return (b"\x00" * 12) + bytes.fromhex(_norm_address(addr, "address")[2:])


def _enc_bytes32(val: str) -> bytes:
    return bytes.fromhex(_norm_bytes32(val, "bytes32")[2:])


def _enc_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _enc_uint(len(raw)) + _pad32(raw)


def _abi_encode_fields(fields: list[tuple[bool, bytes]]) -> bytes:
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
            head.append(data)
    return b"".join(head) + b"".join(tail)


def _rederive_receipt_hash_legacy_10(receipt: dict[str, Any]) -> str:
    """Compatibilidade transitória com recibos de 10 campos (removida no Passo 4)."""
    safety = receipt["safety_plane_decision"]
    encoded = _abi_encode_fields(
        [
            (False, _enc_uint(int(receipt["chain_id"]))),
            (False, _enc_address(str(receipt["gate_address"]))),
            (True, _enc_string(str(receipt["model_name"]))),
            (True, _enc_string(str(receipt["model_version"]))),
            (False, _enc_bytes32(str(receipt["policy_id"]))),
            (True, _enc_string(str(receipt["policy_version"]))),
            (False, _enc_bytes32(str(receipt["context_hash"]))),
            (False, _enc_uint(int(receipt["evidence_coverage"]))),
            (False, _enc_uint(int(receipt["risk_score"]))),
            (False, _enc_bool(bool(safety["approved"]))),
            (False, _enc_bytes32(str(safety["reason_code"]))),
            (False, _enc_bytes32(str(safety["veto_hash"]))),
            (False, _enc_bytes32(str(receipt["decision_code"]))),
        ]
    )
    return keccak256_hex(encoded)


def rederive_receipt_hash(receipt: dict[str, Any]) -> str:
    """Re-deriva `receiptHash` exatamente conforme `AgiN1ActionGate._finalize` (14 campos de SealedReceipt)."""
    safety = receipt["safety_plane_decision"]
    consent_scope = str(receipt.get("consent_scope", ZERO_BYTES32))
    pii_commitment = str(receipt.get("pii_commitment", ZERO_BYTES32))
    regulatory_trail_hash = str(receipt.get("regulatory_trail_hash", ZERO_BYTES32))
    pinned_model_id = str(receipt.get("pinned_model_id", ZERO_BYTES32))
    encoded = _abi_encode_fields(
        [
            (False, _enc_uint(int(receipt["chain_id"]))),
            (False, _enc_address(str(receipt["gate_address"]))),
            (True, _enc_string(str(receipt["model_name"]))),
            (True, _enc_string(str(receipt["model_version"]))),
            (False, _enc_bytes32(pinned_model_id)),
            (False, _enc_bytes32(str(receipt["policy_id"]))),
            (True, _enc_string(str(receipt["policy_version"]))),
            (False, _enc_bytes32(str(receipt["context_hash"]))),
            (False, _enc_bytes32(consent_scope)),
            (False, _enc_bytes32(pii_commitment)),
            (False, _enc_bytes32(regulatory_trail_hash)),
            (False, _enc_uint(int(receipt["evidence_coverage"]))),
            (False, _enc_uint(int(receipt["risk_score"]))),
            (False, _enc_bool(bool(safety["approved"]))),
            (False, _enc_bytes32(str(safety["reason_code"]))),
            (False, _enc_bytes32(str(safety["veto_hash"]))),
            (False, _enc_bytes32(str(receipt["decision_code"]))),
        ]
    )
    return keccak256_hex(encoded)


def _read_word(buf: bytes, idx: int) -> bytes:
    start = idx * 32
    end = start + 32
    if end > len(buf):
        raise ValueError(f"Log ABI truncado na palavra {idx}")
    return buf[start:end]


def _read_uint(buf: bytes, idx: int) -> int:
    return int.from_bytes(_read_word(buf, idx), "big")


def _read_bytes32(buf: bytes, idx: int) -> str:
    return "0x" + _read_word(buf, idx).hex()


def _read_address(buf: bytes, idx: int) -> str:
    return "0x" + _read_word(buf, idx)[12:32].hex()


def _read_dynamic_bytes(buf: bytes, offset: int) -> bytes:
    if offset + 32 > len(buf):
        raise ValueError("Log ABI truncado no cabeçalho dinâmico")
    length = int.from_bytes(buf[offset : offset + 32], "big")
    start = offset + 32
    end = start + length
    if end > len(buf):
        raise ValueError("Log ABI truncado no corpo dinâmico")
    return buf[start:end]


def decode_receipt_sealed_log(log: dict[str, Any]) -> dict[str, Any]:
    """Decodifica um log `ReceiptSealed` retornado por `eth_getLogs`."""
    topics = [str(t).lower() for t in (log.get("topics") or [])]
    if len(topics) < 4 or topics[0] != RECEIPT_SEALED_TOPIC0:
        raise ValueError("Log não corresponde ao evento ReceiptSealed")

    raw_data = str(log.get("data", "0x"))
    buf = bytes.fromhex(raw_data[2:] if raw_data.startswith("0x") else raw_data)

    model_name = _read_dynamic_bytes(buf, _read_uint(buf, 0)).decode("utf-8")
    model_version = _read_dynamic_bytes(buf, _read_uint(buf, 1)).decode("utf-8")
    policy_id = _read_bytes32(buf, 2)
    policy_version = _read_dynamic_bytes(buf, _read_uint(buf, 3)).decode("utf-8")
    evidence_coverage = _read_uint(buf, 4)
    risk_score = _read_uint(buf, 5)
    safety_buf = buf[_read_uint(buf, 6) :]
    safety_sig = _read_dynamic_bytes(safety_buf, _read_uint(safety_buf, 3))

    return {
        "receipt_hash": topics[1],
        "context_hash": topics[2],
        "decision_code": topics[3],
        "model_name": model_name,
        "model_version": model_version,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "evidence_coverage": evidence_coverage,
        "risk_score": risk_score,
        "safety_plane_decision": {
            "approved": _read_uint(safety_buf, 0) != 0,
            "reason_code": _read_bytes32(safety_buf, 1),
            "veto_hash": _read_bytes32(safety_buf, 2),
            "signature": "0x" + safety_sig.hex(),
            "safety_signer": _read_address(safety_buf, 4),
        },
    }


def decode_receipt_compliance_sealed_log(log: dict[str, Any]) -> dict[str, str]:
    """Decodifica um log `ReceiptComplianceSealed` retornado por `eth_getLogs`."""
    topics = [str(t).lower() for t in (log.get("topics") or [])]
    if len(topics) < 4 or topics[0] != RECEIPT_COMPLIANCE_SEALED_TOPIC0:
        raise ValueError("Log não corresponde ao evento ReceiptComplianceSealed")

    raw_data = str(log.get("data", "0x"))
    buf = bytes.fromhex(raw_data[2:] if raw_data.startswith("0x") else raw_data)
    return {
        "receipt_hash": topics[1],
        "consent_scope": topics[2],
        "pinned_model_id": topics[3],
        "pii_commitment": _read_bytes32(buf, 0),
        "regulatory_trail_hash": _read_bytes32(buf, 1),
    }


def _json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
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
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"Erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def _assert_isolation() -> None:
    """Garante em tempo de execução que nenhum módulo de `agi_core.copilot` foi importado."""
    assert "agi_core.copilot" not in sys.modules
    leaked = [mod for mod in sys.modules if mod == "agi_core" or mod.startswith("agi_core.")]
    if leaked:
        raise AssertionError(f"Violação de isolamento: módulos proibidos carregados: {leaked}")


def verify_receipt(
    receipt: dict[str, Any],
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> tuple[bool, list[str]]:
    """Valida integridade criptográfica, conformidade LGPD e ancoragem on-chain do recibo."""
    _assert_isolation()
    errors: list[str] = []

    serialized = json.dumps(receipt, sort_keys=True, ensure_ascii=False)
    for pattern in _PII_PATTERNS:
        if pattern.search(serialized):
            errors.append("Dados pessoais em texto claro detectados no recibo (violação LGPD)")
            break

    try:
        declared_hash = _norm_bytes32(str(receipt["receipt_hash"]), "receipt_hash")
        decision_code = _norm_bytes32(str(receipt["decision_code"]), "decision_code")
        context_hash = _norm_bytes32(str(receipt["context_hash"]), "context_hash")
        policy_id = _norm_bytes32(str(receipt["policy_id"]), "policy_id")
        gate_address = _norm_address(str(receipt["gate_address"]), "gate_address")
        tx_hash = _norm_bytes32(str(receipt["tx_hash"]), "tx_hash")
        consent_scope = _norm_bytes32(
            str(receipt.get("consent_scope", ZERO_BYTES32)), "consent_scope"
        )
        pii_commitment = _norm_bytes32(
            str(receipt.get("pii_commitment", ZERO_BYTES32)), "pii_commitment"
        )
        regulatory_trail_hash = _norm_bytes32(
            str(receipt.get("regulatory_trail_hash", ZERO_BYTES32)), "regulatory_trail_hash"
        )
        pinned_model_id = _norm_bytes32(
            str(receipt.get("pinned_model_id", ZERO_BYTES32)), "pinned_model_id"
        )
    except Exception as exc:
        return False, [f"Campos hexadecimais inválidos no recibo: {exc}"]

    expected_hash = rederive_receipt_hash(receipt)
    has_canonical_14 = any(
        val != ZERO_BYTES32
        for val in (consent_scope, pii_commitment, regulatory_trail_hash, pinned_model_id)
    )
    if declared_hash != expected_hash:
        if has_canonical_14 or declared_hash != _rederive_receipt_hash_legacy_10(receipt):
            errors.append(
                f"Divergência de receipt_hash: declarado={declared_hash}, rederivado={expected_hash}"
            )

    approved = bool(receipt.get("approved"))
    safety = receipt.get("safety_plane_decision") or {}
    if approved != (decision_code == APPROVED_CODE):
        errors.append(f"Inconsistência entre approved={approved} e decision_code={decision_code}")
    if approved and not bool(safety.get("approved")):
        errors.append("Recibo marcado como aprovado apesar de veto no SafetyPlane")

    model_version = str(receipt.get("model_version", ""))
    if model_version.lower() in FORBIDDEN_MODEL_ALIASES:
        errors.append(f"Alias mutável proibido em model_version: {model_version!r}")
    if approved and not model_version.strip():
        errors.append("Recibo aprovado exige model_version exata não vazia")

    if rpc_url:
        try:
            tx_receipt = _json_rpc(
                rpc_url, "eth_getTransactionReceipt", [tx_hash], timeout_secs=timeout_secs
            )
            if not isinstance(tx_receipt, dict):
                errors.append(f"Transação não encontrada no RPC Anvil: {tx_hash}")
            elif tx_receipt.get("status") != "0x1":
                errors.append(f"Transação falhou on-chain (status={tx_receipt.get('status')!r})")
            else:
                block_hex = hex(int(receipt["block_number"]))
                logs = _json_rpc(
                    rpc_url,
                    "eth_getLogs",
                    [
                        {
                            "address": gate_address,
                            "fromBlock": block_hex,
                            "toBlock": block_hex,
                            "topics": [
                                RECEIPT_SEALED_TOPIC0,
                                declared_hash,
                                context_hash,
                                decision_code,
                            ],
                        }
                    ],
                    timeout_secs=timeout_secs,
                )
                if not isinstance(logs, list) or not logs:
                    errors.append("Evento on-chain ReceiptSealed não encontrado para o recibo")
                else:
                    matched_log = None
                    for entry in logs:
                        if str(entry.get("transactionHash", "")).lower() == tx_hash:
                            matched_log = entry
                            break
                    if matched_log is None:
                        errors.append(
                            f"Log ReceiptSealed não corresponde ao tx_hash declarado ({tx_hash})"
                        )
                    else:
                        decoded = decode_receipt_sealed_log(matched_log)
                        comparisons = (
                            ("model_name", str(receipt["model_name"]), decoded["model_name"]),
                            ("model_version", model_version, decoded["model_version"]),
                            ("policy_id", policy_id, decoded["policy_id"]),
                            (
                                "policy_version",
                                str(receipt["policy_version"]),
                                decoded["policy_version"],
                            ),
                            (
                                "evidence_coverage",
                                int(receipt["evidence_coverage"]),
                                decoded["evidence_coverage"],
                            ),
                            ("risk_score", int(receipt["risk_score"]), decoded["risk_score"]),
                            (
                                "safety_plane_decision.approved",
                                bool(safety["approved"]),
                                decoded["safety_plane_decision"]["approved"],
                            ),
                            (
                                "safety_plane_decision.reason_code",
                                _norm_bytes32(str(safety["reason_code"]), "safety.reason_code"),
                                decoded["safety_plane_decision"]["reason_code"],
                            ),
                            (
                                "safety_plane_decision.veto_hash",
                                _norm_bytes32(str(safety["veto_hash"]), "safety.veto_hash"),
                                decoded["safety_plane_decision"]["veto_hash"],
                            ),
                        )
                        for field_name, local_val, onchain_val in comparisons:
                            if local_val != onchain_val:
                                errors.append(
                                    f"Divergência on-chain em {field_name}: "
                                    f"recibo={local_val!r}, evento={onchain_val!r}"
                                )

                        if has_canonical_14:
                            compliance_logs = _json_rpc(
                                rpc_url,
                                "eth_getLogs",
                                [
                                    {
                                        "address": gate_address,
                                        "fromBlock": block_hex,
                                        "toBlock": block_hex,
                                        "topics": [
                                            RECEIPT_COMPLIANCE_SEALED_TOPIC0,
                                            declared_hash,
                                        ],
                                    }
                                ],
                                timeout_secs=timeout_secs,
                            )
                            matched_compliance = None
                            if isinstance(compliance_logs, list):
                                for entry in compliance_logs:
                                    if str(entry.get("transactionHash", "")).lower() == tx_hash:
                                        matched_compliance = entry
                                        break
                            if matched_compliance is None:
                                errors.append(
                                    "Evento on-chain ReceiptComplianceSealed não encontrado para o recibo"
                                )
                            else:
                                decoded_comp = decode_receipt_compliance_sealed_log(
                                    matched_compliance
                                )
                                comp_comparisons = (
                                    ("consent_scope", consent_scope, decoded_comp["consent_scope"]),
                                    (
                                        "pinned_model_id",
                                        pinned_model_id,
                                        decoded_comp["pinned_model_id"],
                                    ),
                                    (
                                        "pii_commitment",
                                        pii_commitment,
                                        decoded_comp["pii_commitment"],
                                    ),
                                    (
                                        "regulatory_trail_hash",
                                        regulatory_trail_hash,
                                        decoded_comp["regulatory_trail_hash"],
                                    ),
                                )
                                for field_name, local_val, onchain_val in comp_comparisons:
                                    if local_val != onchain_val:
                                        errors.append(
                                            f"Divergência on-chain em {field_name}: "
                                            f"recibo={local_val!r}, evento={onchain_val!r}"
                                        )
        except Exception as exc:
            errors.append(f"Falha ao consultar RPC Anvil: {exc}")

    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    _assert_isolation()
    parser = argparse.ArgumentParser(
        description="Auditoria independente de recibos AGI-N1 sem importar agi_core.copilot."
    )
    parser.add_argument(
        "--receipt",
        required=True,
        help="Caminho para o arquivo JSON do recibo on-chain.",
    )
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="URL JSON-RPC do nó Anvil local para validar o evento ReceiptSealed on-chain.",
    )
    args = parser.parse_args(argv)

    receipt_path = Path(args.receipt)
    if not receipt_path.is_file():
        print(f"ERRO: arquivo de recibo não encontrado: {receipt_path}", file=sys.stderr)
        return 1

    try:
        receipt_data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"ERRO: JSON inválido em {receipt_path}: {exc}", file=sys.stderr)
        return 1

    ok, errors = verify_receipt(receipt_data, rpc_url=args.rpc_url)
    _assert_isolation()

    if not ok:
        print("FALHA na verificação independente do recibo:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: recibo verificado com isolamento estrito "
        f"(receipt_hash={receipt_data['receipt_hash']}, "
        f"decision={receipt_data.get('decision_label', receipt_data['decision_code'])}, "
        f"agi_core.copilot_loaded={('agi_core.copilot' in sys.modules)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
