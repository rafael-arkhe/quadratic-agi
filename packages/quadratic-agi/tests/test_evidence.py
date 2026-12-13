"""Testes unitários fail-closed para o construtor de evidências RSI (`train/evidence.py`)."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Optional, Tuple

import pytest

from quadratic_agi.train import evidence as evidence_mod
from quadratic_agi.train.evidence import (
    RSI_STEP_DELTA_SCHEMA_VERSION,
    _SECP256K1_G,
    _SECP256K1_N,
    _SECP256K1_P,
    _point_mul,
    _tagged_hash,
    build_rsi_evidence_bundle,
    compute_eval_verdict_digest,
)

SAMPLE_TRAJECTORIES = [
    {"episode": 0, "kind": "quadratic", "loss": 0.25, "reward": 0.75},
    {"episode": 1, "kind": "quadratic", "loss": 0.10, "reward": 0.90},
]

VALID_SIGNING_KEY_HEX = "11" * 32


def _lift_x(x: int) -> Optional[Tuple[int, int]]:
    if x >= _SECP256K1_P:
        return None
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y_sq:
        return None
    return (x, y if y % 2 == 0 else _SECP256K1_P - y)


def _point_add_affine(
    p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _bip340_verify(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    """Verificador BIP-340 Schnorr independente em Python puro."""
    pk_bytes = bytes.fromhex(pubkey_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    if len(pk_bytes) != 32 or len(sig_bytes) != 64:
        return False
    P = _lift_x(int.from_bytes(pk_bytes, "big"))
    if P is None:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = (
        int.from_bytes(
            _tagged_hash("BIP0340/challenge", sig_bytes[:32] + pk_bytes + msg32),
            "big",
        )
        % _SECP256K1_N
    )
    sG = _point_mul(s, _SECP256K1_G)
    neg_eP = _point_mul((_SECP256K1_N - e) % _SECP256K1_N, P)
    R = _point_add_affine(sG, neg_eP)
    if R is None or R[1] % 2 != 0 or R[0] != r:
        return False
    return True


def test_build_rsi_evidence_bundle_requires_signing_key_hex() -> None:
    with pytest.raises(ValueError):
        build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES)

    with pytest.raises(ValueError):
        build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, signing_key_hex=None)


@pytest.mark.parametrize(
    "bad_key",
    [
        "",
        "abcd",
        "z" * 64,
        "00" * 32,
        " " + "11" * 31 + " ",
        f"{_SECP256K1_N:064x}",
        "ff" * 32,
        "11" * 31,
        "11" * 33,
    ],
)
def test_build_rsi_evidence_bundle_rejects_invalid_signing_keys_without_leaking(
    bad_key: str,
) -> None:
    with pytest.raises(ValueError) as exc_info:
        build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, signing_key_hex=bad_key)

    if bad_key.strip():
        assert bad_key not in str(exc_info.value)


def test_build_rsi_evidence_bundle_valid_bip340_signature_and_schema() -> None:
    bundle: dict[str, Any] = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        seed=42,
        mode="rlvr",
        signing_key_hex=VALID_SIGNING_KEY_HEX,
    )

    assert bundle["schema_version"] == RSI_STEP_DELTA_SCHEMA_VERSION
    assert bundle["n_samples"] == len(SAMPLE_TRAJECTORIES)
    assert len(bundle["steps"]) == len(SAMPLE_TRAJECTORIES)
    assert compute_eval_verdict_digest(bundle) == bundle["final_accumulator_hash"]

    # Chave secreta nunca deve aparecer no pacote serializado
    serialized = json.dumps(bundle, sort_keys=True)
    assert VALID_SIGNING_KEY_HEX not in serialized

    event = bundle["nostr_event"]
    assert event["kind"] == 39000
    assert len(event["pubkey"]) == 64
    assert len(event["sig"]) == 128

    nip01 = json.dumps(
        [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    expected_id = hashlib.sha256(nip01).digest()
    assert event["id"] == expected_id.hex()
    assert _bip340_verify(expected_id, event["pubkey"], event["sig"]) is True


def test_build_rsi_evidence_bundle_uses_os_urandom_for_aux_rand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []
    fixed_rands = [b"\xaa" * 32, b"\xbb" * 32]

    def fake_urandom(n: int) -> bytes:
        calls.append(n)
        return fixed_rands[len(calls) - 1]

    monkeypatch.setattr(evidence_mod.os, "urandom", fake_urandom)

    bundle_1 = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        signing_key_hex=VALID_SIGNING_KEY_HEX,
    )
    bundle_2 = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        signing_key_hex=VALID_SIGNING_KEY_HEX,
    )

    assert calls == [32, 32]
    assert bundle_1["nostr_event"]["id"] == bundle_2["nostr_event"]["id"]
    assert bundle_1["nostr_event"]["sig"] != bundle_2["nostr_event"]["sig"]
    assert _bip340_verify(
        bytes.fromhex(bundle_1["nostr_event"]["id"]),
        bundle_1["nostr_event"]["pubkey"],
        bundle_1["nostr_event"]["sig"],
    )
    assert _bip340_verify(
        bytes.fromhex(bundle_2["nostr_event"]["id"]),
        bundle_2["nostr_event"]["pubkey"],
        bundle_2["nostr_event"]["sig"],
    )
