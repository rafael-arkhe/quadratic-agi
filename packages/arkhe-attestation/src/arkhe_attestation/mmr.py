"""Bindings Python canônicos de BLAKE3 e MMR sobre o kernel Rust `arkhe-verify-core`.

Expõe tanto o perfil normativo ``AKG-MMR-v2`` (`arkhe_mmr`) quanto o perfil
congelado ``arkhe-mmr@1`` (`arkhe_verify_core::mmr::inclusion`) exclusivamente
através do módulo nativo PyO3 ``arkhe_attestation._native``.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from .contract import _require_native

AKG_MMR_V2_PROFILE = "AKG-MMR-v2"
ARKHE_MMR_V1_PROFILE = "arkhe-mmr"


def _to_bytes(value: bytes | bytearray | str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value)
    raise TypeError(f"esperado bytes ou hex str, recebido {type(value).__name__}")


def blake3_digest(data: bytes | bytearray) -> bytes:
    """Calcula resumo BLAKE3 de 32 bytes via `arkhe-verify-core`."""
    return _require_native().blake3_digest(bytes(data))


def blake3_hex(data: bytes | bytearray) -> str:
    """Calcula resumo BLAKE3 hexadecimal (64 chars) via `arkhe-verify-core`."""
    return _require_native().blake3_hex(bytes(data))


# ---------------------------------------------------------------------------
# Perfil AKG-MMR-v2 (arkhe-verify-core / arkhe-mmr)
# ---------------------------------------------------------------------------


def mmr_v2_empty_root() -> bytes:
    return _require_native().mmr_v2_empty_root()


def mmr_v2_leaf_hash(data: bytes | bytearray) -> bytes:
    return _require_native().mmr_v2_leaf_hash(bytes(data))


def mmr_v2_node_hash(left: bytes | bytearray | str, right: bytes | bytearray | str) -> bytes:
    return _require_native().mmr_v2_node_hash(_to_bytes(left), _to_bytes(right))


def mmr_v2_bag_hash(
    total_leaves: int,
    right_acc: bytes | bytearray | str,
    left_peak: bytes | bytearray | str,
) -> bytes:
    return _require_native().mmr_v2_bag_hash(
        int(total_leaves),
        _to_bytes(right_acc),
        _to_bytes(left_peak),
    )


def mmr_v2_bag_peaks(total_leaves: int, peaks: Sequence[bytes | bytearray | str]) -> bytes:
    return _require_native().mmr_v2_bag_peaks(
        int(total_leaves),
        [_to_bytes(p) for p in peaks],
    )


def mmr_v2_peaks(leaves: Sequence[bytes | bytearray | str]) -> list[bytes]:
    return list(_require_native().mmr_v2_peaks([_to_bytes(leaf) for leaf in leaves]))


def mmr_v2_root(leaves: Sequence[bytes | bytearray | str]) -> bytes:
    return _require_native().mmr_v2_root([_to_bytes(leaf) for leaf in leaves])


def mmr_v2_inclusion_proof(
    leaves: Sequence[bytes | bytearray | str],
    leaf_index: int,
) -> dict[str, Any]:
    raw_json = _require_native().mmr_v2_inclusion_proof(
        [_to_bytes(leaf) for leaf in leaves],
        int(leaf_index),
    )
    return json.loads(raw_json)


def mmr_v2_verify_inclusion_proof(
    leaf: bytes | bytearray | str,
    proof: dict[str, Any],
    expected_root: bytes | bytearray | str,
) -> bool:
    if not isinstance(proof, dict):
        return False
    try:
        leaf_bytes = _to_bytes(leaf)
        root_bytes = _to_bytes(expected_root)
        proof_json = json.dumps(proof)
    except (TypeError, ValueError):
        return False
    return bool(_require_native().mmr_v2_verify_inclusion_proof(leaf_bytes, proof_json, root_bytes))


def mmr_v2_consistency_proof(
    leaves: Sequence[bytes | bytearray | str],
    old_size: int,
) -> dict[str, Any]:
    raw_json = _require_native().mmr_v2_consistency_proof(
        [_to_bytes(leaf) for leaf in leaves],
        int(old_size),
    )
    return json.loads(raw_json)


def mmr_v2_verify_consistency_proof(
    old_root: bytes | bytearray | str,
    new_root: bytes | bytearray | str,
    proof: dict[str, Any],
) -> bool:
    if not isinstance(proof, dict):
        return False
    try:
        old_bytes = _to_bytes(old_root)
        new_bytes = _to_bytes(new_root)
        proof_json = json.dumps(proof)
    except (TypeError, ValueError):
        return False
    return bool(_require_native().mmr_v2_verify_consistency_proof(old_bytes, new_bytes, proof_json))


# ---------------------------------------------------------------------------
# Perfil congelado arkhe-mmr@1 (arkhe-verify-core::mmr::inclusion)
# ---------------------------------------------------------------------------


def mmr_v1_size(leaf_count: int) -> int:
    return int(_require_native().mmr_v1_size(int(leaf_count)))


def mmr_v1_build_root_and_proof(
    leaves: Sequence[bytes | bytearray],
    target: int,
) -> tuple[bytes, list[dict[str, Any]]]:
    root, steps_json = _require_native().mmr_v1_build_root_and_proof(
        [bytes(leaf) for leaf in leaves],
        int(target),
    )
    return bytes(root), json.loads(steps_json)


def mmr_v1_verify_proof(
    leaf: bytes | bytearray,
    leaf_count: int,
    proof: Sequence[dict[str, Any]],
    expected_root: bytes | bytearray,
) -> bool:
    return bool(
        _require_native().mmr_v1_verify_proof(
            bytes(leaf),
            int(leaf_count),
            json.dumps(list(proof)),
            bytes(expected_root),
        )
    )


def mmr_v1_verify_proof_at(
    leaf: bytes | bytearray,
    leaf_count: int,
    leaf_index: int,
    proof: Sequence[dict[str, Any]],
    expected_root: bytes | bytearray,
) -> bool:
    return bool(
        _require_native().mmr_v1_verify_proof_at(
            bytes(leaf),
            int(leaf_count),
            int(leaf_index),
            json.dumps(list(proof)),
            bytes(expected_root),
        )
    )
