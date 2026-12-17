#!/usr/bin/env python3
"""Verificador externo independente de recibos selados AGI-N1 (Estágio 0 — M3).

Audita recibos JSON emitidos por `AgiN1GateFacade.sol` consultando diretamente o nó Anvil/EVM
via JSON-RPC, re-derivando o `receiptHash` canônico de 19 campos e o `modelId`
(`keccak256(abi.encode(modelName, modelVersion))`) de forma autônoma em Python puro
(stdlib apenas) e falhando fechado caso qualquer módulo do copiloto (`arkhe_runtime`, `agi_core`
ou `agi_n1_copilot`) esteja presente em `sys.modules`.

Decodifica exclusivamente o evento canônico `AgiN1ReceiptSealed`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

FORBIDDEN_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "agi_core",
    "agi_n1_copilot",
)

MUTABLE_MODEL_ALIASES: frozenset[str] = frozenset(
    {
        "",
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

# Padrões de detecção de dados pessoais em texto claro (LGPD / Decreto 13.135/2026).
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cpf_formatado", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("cpf_rotulado", re.compile(r"(?i)\bcpf\s*[:=#]?\s*\d{11}\b")),
    ("cnpj_formatado", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("telefone_br", re.compile(r"(?:\+55\s*)?\(\d{2}\)\s*9?\d{4}-\d{4}\b")),
)


class VerifierIsolationError(RuntimeError):
    """Erro disparado quando módulos do copiloto estão carregados em `sys.modules`."""


def assert_no_copilot_modules_loaded() -> None:
    """Garante isolamento estrito entre produtor (copiloto) e auditor (verificador)."""
    loaded = sorted(
        name
        for name in sys.modules
        if any(
            name == prefix or name.startswith(prefix + ".") for prefix in FORBIDDEN_MODULE_PREFIXES
        )
    )
    if loaded:
        raise VerifierIsolationError(
            "isolamento violado: módulos proibidos do copiloto presentes em sys.modules: "
            + ", ".join(loaded)
        )


# ---------------------------------------------------------------------------
# Keccak-256 (Ethereum padding 0x01) em Python puro — zero dependências externas.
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


def keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) em Python puro."""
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


def keccak256_hex(data: bytes) -> str:
    return "0x" + keccak256(data).hex()


REASON_APPROVED = keccak256_hex(b"APPROVED")
AGI_N1_RECEIPT_SEALED_EVENT_SIGNATURE = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    "uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
AGI_N1_RECEIPT_SEALED_TOPIC0 = keccak256_hex(AGI_N1_RECEIPT_SEALED_EVENT_SIGNATURE.encode("utf-8"))


# ---------------------------------------------------------------------------
# Utilitários ABI / JSON-RPC autônomos
# ---------------------------------------------------------------------------


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _encode_uint256(value: int) -> bytes:
    return int(value).to_bytes(32, "big")


def _encode_bool(value: bool) -> bytes:
    return _encode_uint256(1 if value else 0)


def _encode_bytes32(hex_value: str) -> bytes:
    clean = hex_value.removeprefix("0x")
    raw = bytes.fromhex(clean)
    if len(raw) != 32:
        raise ValueError(f"bytes32 inválido: {hex_value!r}")
    return raw


def _encode_address(address_hex: str) -> bytes:
    clean = address_hex.removeprefix("0x")
    raw = bytes.fromhex(clean)
    if len(raw) != 20:
        raise ValueError(f"endereço EVM inválido: {address_hex!r}")
    return (b"\x00" * 12) + raw


def _encode_string(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _encode_uint256(len(raw)) + _pad32(raw)


def _abi_encode_fields(fields: list[tuple[bool, bytes]]) -> bytes:
    head_size = 32 * len(fields)
    head: list[bytes] = []
    tail: list[bytes] = []
    tail_offset = head_size
    for is_dynamic, encoded in fields:
        if is_dynamic:
            head.append(_encode_uint256(tail_offset))
            tail.append(encoded)
            tail_offset += len(encoded)
        else:
            head.append(encoded)
    return b"".join(head) + b"".join(tail)


def _read_word(buf: bytes, idx: int) -> bytes:
    start = idx * 32
    end = start + 32
    if end > len(buf):
        raise ValueError(f"log ABI truncado na palavra {idx}")
    return buf[start:end]


def _decode_dynamic_bytes(buf: bytes, offset: int) -> bytes:
    if offset + 32 > len(buf):
        raise ValueError("log ABI truncado no cabeçalho dinâmico")
    length = int.from_bytes(buf[offset : offset + 32], "big")
    start = offset + 32
    end = start + length
    if end > len(buf):
        raise ValueError("log ABI truncado no corpo dinâmico")
    return buf[start:end]


def _decode_string(buf: bytes, offset: int) -> str:
    return _decode_dynamic_bytes(buf, offset).decode("utf-8")


def _norm_hex32(value: str) -> str:
    clean = value.lower()
    clean = clean.removeprefix("0x")
    if len(clean) != 64:
        raise ValueError(f"bytes32 inválido: {value!r}")
    bytes.fromhex(clean)
    return "0x" + clean


def _norm_address(value: str) -> str:
    clean = value.lower()
    clean = clean.removeprefix("0x")
    if len(clean) != 40:
        raise ValueError(f"endereço inválido: {value!r}")
    bytes.fromhex(clean)
    return "0x" + clean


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
        raise RuntimeError(f"erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def compute_model_id(model_name: str, model_version: str) -> str:
    """Calcula `keccak256(abi.encode(modelName, modelVersion))` alinhado a `ModelRegistry.sol`."""
    encoded = _abi_encode_fields(
        [
            (True, _encode_string(model_name)),
            (True, _encode_string(model_version)),
        ]
    )
    return keccak256_hex(encoded)


def rederive_receipt_hash(
    *,
    chain_id: int,
    gate_address: str,
    proposal_hash: str,
    model_id: str,
    model_name: str,
    model_version: str,
    policy_id: str,
    policy_version: str,
    context_hash: str,
    evidence_coverage: int,
    risk_score: int,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    decision_code: str,
    consent_scope: str,
    pii_commitment: str,
    regulatory_trail_hash: str,
    pinned_model_id: str,
) -> str:
    """Re-deriva de forma autônoma o `receiptHash` de 19 campos definido em `AgiN1GateFacade._finalize`."""
    encoded = _abi_encode_fields(
        [
            (False, _encode_uint256(chain_id)),
            (False, _encode_address(gate_address)),
            (False, _encode_bytes32(proposal_hash)),
            (False, _encode_bytes32(model_id)),
            (True, _encode_string(model_name)),
            (True, _encode_string(model_version)),
            (False, _encode_bytes32(policy_id)),
            (True, _encode_string(policy_version)),
            (False, _encode_bytes32(context_hash)),
            (False, _encode_uint256(evidence_coverage)),
            (False, _encode_uint256(risk_score)),
            (False, _encode_bool(safety_approved)),
            (False, _encode_bytes32(safety_reason_code)),
            (False, _encode_bytes32(safety_veto_hash)),
            (False, _encode_bytes32(decision_code)),
            (False, _encode_bytes32(consent_scope)),
            (False, _encode_bytes32(pii_commitment)),
            (False, _encode_bytes32(regulatory_trail_hash)),
            (False, _encode_bytes32(pinned_model_id)),
        ]
    )
    return keccak256_hex(encoded)


def decode_agi_n1_receipt_sealed_log(log: dict[str, Any]) -> dict[str, Any]:
    """Decodifica um log JSON-RPC `AgiN1ReceiptSealed` de forma independente."""
    topics = log.get("topics") or []
    if len(topics) != 4:
        raise ValueError(f"evento AgiN1ReceiptSealed requer 4 topics, obtido {len(topics)}")
    if _norm_hex32(str(topics[0])) != AGI_N1_RECEIPT_SEALED_TOPIC0:
        raise ValueError(f"topic0 inesperado em AgiN1ReceiptSealed: {topics[0]}")

    data_hex = str(log.get("data", ""))
    data = bytes.fromhex(data_hex.removeprefix("0x"))

    model_id = "0x" + _read_word(data, 0).hex()
    off_model_name = int.from_bytes(_read_word(data, 1), "big")
    off_model_version = int.from_bytes(_read_word(data, 2), "big")
    policy_id = "0x" + _read_word(data, 3).hex()
    off_policy_version = int.from_bytes(_read_word(data, 4), "big")
    evidence_coverage = int.from_bytes(_read_word(data, 5), "big")
    risk_score = int.from_bytes(_read_word(data, 6), "big")
    safety_reason_code = "0x" + _read_word(data, 7).hex()
    safety_veto_hash = "0x" + _read_word(data, 8).hex()
    consent_scope = "0x" + _read_word(data, 9).hex()
    pii_commitment = "0x" + _read_word(data, 10).hex()
    regulatory_trail_hash = "0x" + _read_word(data, 11).hex()
    pinned_model_id = "0x" + _read_word(data, 12).hex()

    return {
        "receipt_hash": _norm_hex32(str(topics[1])),
        "proposal_hash": _norm_hex32(str(topics[2])),
        "decision_code": _norm_hex32(str(topics[3])),
        "model_id": model_id,
        "model_name": _decode_string(data, off_model_name),
        "model_version": _decode_string(data, off_model_version),
        "policy_id": policy_id,
        "policy_version": _decode_string(data, off_policy_version),
        "evidence_coverage": evidence_coverage,
        "risk_score": risk_score,
        "safety_reason_code": safety_reason_code,
        "safety_veto_hash": safety_veto_hash,
        "consent_scope": consent_scope,
        "pii_commitment": pii_commitment,
        "regulatory_trail_hash": regulatory_trail_hash,
        "pinned_model_id": pinned_model_id,
    }


def _check_cleartext_pii(raw_text: str) -> str | None:
    for label, pattern in _PII_PATTERNS:
        if pattern.search(raw_text):
            return label
    return None


def verify_receipt(
    receipt_data: dict[str, Any],
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> dict[str, Any]:
    """Verifica um recibo JSON de forma independente contra o nó Anvil/EVM."""
    assert_no_copilot_modules_loaded()
    errors: list[str] = []

    raw_serialized = json.dumps(receipt_data, ensure_ascii=False, sort_keys=True)
    pii_hit = _check_cleartext_pii(raw_serialized)
    if pii_hit is not None:
        errors.append(f"violação LGPD / Decreto 13.135/2026: PII em texto claro ({pii_hit})")

    required_fields = (
        "chain_id",
        "gate_address",
        "proposal_hash",
        "model_id",
        "model_name",
        "model_version",
        "policy_id",
        "policy_version",
        "context_hash",
        "evidence_coverage",
        "risk_score",
        "decision_code",
        "consent_scope",
        "pii_commitment",
        "regulatory_trail_hash",
        "pinned_model_id",
        "receipt_hash",
    )
    missing = [key for key in required_fields if receipt_data.get(key) is None]
    if rpc_url is not None and receipt_data.get("tx_hash") is None:
        missing.append("tx_hash")

    sd = receipt_data.get("safety_plane_decision")
    if isinstance(sd, dict):
        safety_approved_raw = sd.get("approved")
        safety_reason_raw = sd.get("reason_code")
        safety_veto_raw = sd.get("veto_hash")
    else:
        safety_approved_raw = receipt_data.get("safety_approved")
        safety_reason_raw = receipt_data.get("safety_reason_code")
        safety_veto_raw = receipt_data.get("safety_veto_hash")

    if safety_approved_raw is None:
        missing.append("safety_approved")
    if safety_reason_raw is None:
        missing.append("safety_reason_code")
    if safety_veto_raw is None:
        missing.append("safety_veto_hash")

    if missing:
        errors.append(f"campos obrigatórios ausentes no recibo: {', '.join(missing)}")
        return {
            "ok": False,
            "errors": errors,
            "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
        }

    chain_id = int(receipt_data["chain_id"])
    gate_address = _norm_address(str(receipt_data["gate_address"]))
    tx_hash = (
        _norm_hex32(str(receipt_data["tx_hash"]))
        if receipt_data.get("tx_hash") is not None
        else None
    )
    proposal_hash = _norm_hex32(str(receipt_data["proposal_hash"]))
    model_id = _norm_hex32(str(receipt_data["model_id"]))
    policy_id = _norm_hex32(str(receipt_data["policy_id"]))
    context_hash = _norm_hex32(str(receipt_data["context_hash"]))
    decision_code = _norm_hex32(str(receipt_data["decision_code"]))
    consent_scope = _norm_hex32(str(receipt_data["consent_scope"]))
    pii_commitment = _norm_hex32(str(receipt_data["pii_commitment"]))
    regulatory_trail_hash = _norm_hex32(str(receipt_data["regulatory_trail_hash"]))
    pinned_model_id = _norm_hex32(str(receipt_data["pinned_model_id"]))
    expected_receipt_hash = _norm_hex32(str(receipt_data["receipt_hash"]))
    model_name = str(receipt_data["model_name"])
    model_version = str(receipt_data["model_version"])
    policy_version = str(receipt_data["policy_version"])
    evidence_coverage = int(receipt_data["evidence_coverage"])
    risk_score = int(receipt_data["risk_score"])
    safety_approved = bool(safety_approved_raw)
    safety_reason_code = _norm_hex32(str(safety_reason_raw))
    safety_veto_hash = _norm_hex32(str(safety_veto_raw))

    expected_model_id = compute_model_id(model_name, model_version)
    if model_id != expected_model_id:
        errors.append(
            f"model_id divergente de keccak256(abi.encode(modelName, modelVersion)): "
            f"recibo={model_id}, calculado={expected_model_id}"
        )

    is_approved = decision_code == REASON_APPROVED
    if "approved" in receipt_data and bool(receipt_data["approved"]) != is_approved:
        errors.append(
            f"inconsistência entre approved={bool(receipt_data['approved'])} e decision_code={decision_code}"
        )
    if is_approved and not safety_approved:
        errors.append("recibo marcado como aprovado apesar de veto no SafetyPlane")

    normalized_model_version = model_version.strip().lower()
    if is_approved and normalized_model_version in MUTABLE_MODEL_ALIASES:
        errors.append(f"model_version inválido ou alias mutável proibido: {model_version!r}")
    elif model_version and normalized_model_version in MUTABLE_MODEL_ALIASES:
        errors.append(f"model_version usa alias mutável proibido: {model_version!r}")

    # 1. Re-derivação autônoma do receipt_hash (19 campos canônicos de AgiN1GateFacade._finalize)
    rederived_hash = rederive_receipt_hash(
        chain_id=chain_id,
        gate_address=gate_address,
        proposal_hash=proposal_hash,
        model_id=model_id,
        model_name=model_name,
        model_version=model_version,
        policy_id=policy_id,
        policy_version=policy_version,
        context_hash=context_hash,
        evidence_coverage=evidence_coverage,
        risk_score=risk_score,
        safety_approved=safety_approved,
        safety_reason_code=safety_reason_code,
        safety_veto_hash=safety_veto_hash,
        decision_code=decision_code,
        consent_scope=consent_scope,
        pii_commitment=pii_commitment,
        regulatory_trail_hash=regulatory_trail_hash,
        pinned_model_id=pinned_model_id,
    )
    if rederived_hash != expected_receipt_hash:
        errors.append(
            f"receipt_hash não confere na re-derivação: esperado={expected_receipt_hash}, "
            f"calculado={rederived_hash}"
        )

    rpc_chain_id = chain_id
    if rpc_url is not None:
        assert tx_hash is not None
        # 2. Consulta chainId no nó Anvil/EVM
        rpc_chain_id_raw = _json_rpc(rpc_url, "eth_chainId", [], timeout_secs=timeout_secs)
        rpc_chain_id = (
            int(rpc_chain_id_raw, 16)
            if isinstance(rpc_chain_id_raw, str)
            else int(rpc_chain_id_raw)
        )
        if rpc_chain_id != chain_id:
            errors.append(f"chain_id divergente: recibo={chain_id}, nó={rpc_chain_id}")

        # 3. Consulta o recibo da transação on-chain e decodifica o evento AgiN1ReceiptSealed
        tx_receipt = _json_rpc(
            rpc_url, "eth_getTransactionReceipt", [tx_hash], timeout_secs=timeout_secs
        )
        if not tx_receipt:
            errors.append(f"transação não encontrada no nó RPC: {tx_hash}")
            return {
                "ok": False,
                "errors": errors,
                "rederived_receipt_hash": rederived_hash,
                "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
            }

        tx_status = str(tx_receipt.get("status", "0x0")).lower()
        if tx_status != "0x1":
            errors.append(f"transação revertida ou sem sucesso on-chain (status={tx_status})")

        sealed_log_decoded: dict[str, Any] | None = None
        for log in tx_receipt.get("logs") or []:
            topics = log.get("topics") or []
            if not topics:
                continue
            if _norm_address(str(log.get("address", "0x" + "00" * 20))) != gate_address:
                continue
            topic0 = str(topics[0]).lower()
            if topic0 == AGI_N1_RECEIPT_SEALED_TOPIC0 and sealed_log_decoded is None:
                sealed_log_decoded = decode_agi_n1_receipt_sealed_log(log)

        if sealed_log_decoded is None:
            errors.append(
                f"evento AgiN1ReceiptSealed não encontrado nos logs da transação {tx_hash} para {gate_address}"
            )
        else:
            onchain_checks: tuple[tuple[str, Any, Any], ...] = (
                ("receipt_hash", expected_receipt_hash, sealed_log_decoded["receipt_hash"]),
                ("proposal_hash", proposal_hash, sealed_log_decoded["proposal_hash"]),
                ("decision_code", decision_code, sealed_log_decoded["decision_code"]),
                ("model_id", model_id, sealed_log_decoded["model_id"]),
                ("model_name", model_name, sealed_log_decoded["model_name"]),
                ("model_version", model_version, sealed_log_decoded["model_version"]),
                ("policy_id", policy_id, sealed_log_decoded["policy_id"]),
                ("policy_version", policy_version, sealed_log_decoded["policy_version"]),
                ("evidence_coverage", evidence_coverage, sealed_log_decoded["evidence_coverage"]),
                ("risk_score", risk_score, sealed_log_decoded["risk_score"]),
                (
                    "safety_reason_code",
                    safety_reason_code,
                    sealed_log_decoded["safety_reason_code"],
                ),
                ("safety_veto_hash", safety_veto_hash, sealed_log_decoded["safety_veto_hash"]),
                ("consent_scope", consent_scope, sealed_log_decoded["consent_scope"]),
                ("pii_commitment", pii_commitment, sealed_log_decoded["pii_commitment"]),
                (
                    "regulatory_trail_hash",
                    regulatory_trail_hash,
                    sealed_log_decoded["regulatory_trail_hash"],
                ),
                ("pinned_model_id", pinned_model_id, sealed_log_decoded["pinned_model_id"]),
            )
            for field_name, local_val, onchain_val in onchain_checks:
                if local_val != onchain_val:
                    errors.append(
                        f"divergência on-chain no campo {field_name}: "
                        f"recibo={local_val!r}, evento={onchain_val!r}"
                    )
    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "chain_id": rpc_chain_id,
        "gate_address": gate_address,
        "tx_hash": tx_hash,
        "receipt_hash": expected_receipt_hash,
        "rederived_receipt_hash": rederived_hash,
        "proposal_hash": proposal_hash,
        "model_id": model_id,
        "decision_code": decision_code,
        "approved": is_approved,
        "model_name": model_name,
        "model_version": model_version,
        "isolation_status": f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}",
    }


def verify_receipt_file(
    receipt_path: str | Path,
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> dict[str, Any]:
    """Lê um arquivo de recibo JSON e executa a verificação independente contra o nó RPC."""
    assert_no_copilot_modules_loaded()
    data = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    return verify_receipt(data, rpc_url=rpc_url, timeout_secs=timeout_secs)


def main(argv: list[str] | None = None) -> int:
    try:
        assert_no_copilot_modules_loaded()
    except VerifierIsolationError as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Verifica de forma independente um recibo JSON do AGI-N1 ActionGate contra um nó Anvil/EVM."
    )
    parser.add_argument("--receipt", required=True, help="Caminho para o arquivo JSON do recibo.")
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="URL JSON-RPC do nó Anvil/EVM (opcional para verificação somente offline).",
    )
    parser.add_argument(
        "--timeout-secs",
        type=float,
        default=10.0,
        help="Tempo limite de chamada JSON-RPC em segundos.",
    )
    args = parser.parse_args(argv)

    try:
        verdict = verify_receipt_file(
            args.receipt, rpc_url=args.rpc_url, timeout_secs=args.timeout_secs
        )
    except VerifierIsolationError as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2), file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
        return 1

    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if verdict.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
