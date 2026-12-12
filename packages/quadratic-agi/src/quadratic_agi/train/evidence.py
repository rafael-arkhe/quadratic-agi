"""Canonical RSI step-delta evidence builder compatible with Rust `arkhe-ann-spec`."""

from __future__ import annotations

import json
import math
from typing import Any, Dict, List, Sequence

import blake3

RSI_STEP_DELTA_SCHEMA_VERSION = "arkhe.rsi.step_delta.v1"
METRIC_SCALE = 1_000_000.0


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _scale_metric(value: float, name: str) -> int:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"Metric '{name}' must be a finite number, got {value!r}.")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"Metric '{name}' is non-finite: {value!r}.")
    # Match Rust `(value * METRIC_SCALE).round() as i64` (round half away from zero)
    scaled = fval * METRIC_SCALE
    return int(math.floor(scaled + 0.5)) if scaled >= 0.0 else int(math.ceil(scaled - 0.5))


def _blake3_hex(data: bytes) -> str:
    return blake3.blake3(data).hexdigest()


def _blake3_bytes(data: bytes) -> bytes:
    return blake3.blake3(data).digest()


def _compute_transition_hash(
    previous_hash: bytes, winding_index: int, canonical_delta: bytes
) -> bytes:
    data = previous_hash + int(winding_index).to_bytes(8, "big", signed=False) + canonical_delta
    return _blake3_bytes(data)


def build_rsi_evidence_bundle(
    trajectories: Sequence[Dict[str, Any]],
    *,
    mode: str = "rlvr",
    optimizer: str = "quadratic_rlvr",
    dim: int = 4,
    seed: int = 0,
    quasi_periodic_modulus: int = 1024,
    script_version: str = "0.7.3",
    timestamp: str = "2026-01-01T00:00:00Z",
) -> Dict[str, Any]:
    """
    Converts Python training trajectories into a canonical `RsiEvidenceBundle`
    dict verifiable byte-for-byte by `arkhe_ann_spec::verify_rsi_evidence_bundle`.
    """
    if not trajectories:
        raise ValueError("Cannot build RSI evidence bundle from empty trajectories.")
    if quasi_periodic_modulus <= 0:
        raise ValueError("quasi_periodic_modulus must be > 0.")

    acc_hash = b"\x00" * 32
    winding_index = 0
    steps: List[Dict[str, Any]] = []
    concatenated_delta_digests = bytearray()

    last_purity = 1.0
    last_visibility = 1.0
    last_effective_rank = float(dim)

    for idx, item in enumerate(trajectories, start=1):
        raw_reward = item.get("reward", 0.0)
        if not isinstance(raw_reward, (int, float)) or isinstance(raw_reward, bool) or not math.isfinite(float(raw_reward)):
            raise ValueError(f"Non-finite reward at trajectory step {idx}: {raw_reward!r}")
        reward = float(raw_reward)
        loss = max(0.0, 1.0 - reward)
        grad_norm = loss
        entropy = 0.5 if reward == 0.0 else 0.1
        purity = 1.0 if reward > 0.0 else 0.5
        visibility = 1.0
        effective_rank = float(dim)

        last_purity = purity
        last_visibility = visibility
        last_effective_rank = effective_rank

        canonical_metrics = {
            "effective_rank_e6": _scale_metric(effective_rank, "effective_rank"),
            "entropy_e6": _scale_metric(entropy, "entropy"),
            "grad_norm_e6": _scale_metric(grad_norm, "grad_norm"),
            "loss_e6": _scale_metric(loss, "loss"),
            "purity_e6": _scale_metric(purity, "purity"),
            "visibility_e6": _scale_metric(visibility, "visibility"),
        }
        metric_delta_hash = _blake3_hex(_canonical_json_bytes(canonical_metrics))

        param_summary = {
            "episode": int(item.get("episode", idx - 1)),
            "kind": str(item.get("kind", "unknown")),
            "reward_e6": _scale_metric(reward, "reward"),
        }
        param_delta_hash = _blake3_hex(_canonical_json_bytes(param_summary))

        payload = {
            "effective_rank_e6": canonical_metrics["effective_rank_e6"],
            "entropy_e6": canonical_metrics["entropy_e6"],
            "grad_norm_e6": canonical_metrics["grad_norm_e6"],
            "loss_e6": canonical_metrics["loss_e6"],
            "metric_delta_hash": metric_delta_hash,
            "mode": mode,
            "optimizer": optimizer,
            "param_delta_hash": param_delta_hash,
            "purity_e6": canonical_metrics["purity_e6"],
            "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
            "script_version": script_version,
            "step_index": idx,
            "visibility_e6": canonical_metrics["visibility_e6"],
        }

        canonical_delta = _canonical_json_bytes(payload)
        delta_digest_bytes = _blake3_bytes(canonical_delta)
        delta_digest_hex = delta_digest_bytes.hex()
        concatenated_delta_digests.extend(delta_digest_bytes)

        previous_acc_hex = acc_hash.hex()
        next_index = (winding_index + 1) % quasi_periodic_modulus
        next_acc_hash = _compute_transition_hash(acc_hash, next_index, canonical_delta)

        steps.append(
            {
                "accumulator_hash": next_acc_hash.hex(),
                "delta_digest": delta_digest_hex,
                "payload": payload,
                "previous_accumulator_hash": previous_acc_hex,
                "winding_index": next_index,
            }
        )

        acc_hash = next_acc_hash
        winding_index = next_index

    final_accumulator_hash = acc_hash.hex()
    delta_bundle_digest = _blake3_hex(bytes(concatenated_delta_digests))

    s_measure = max(0.0, min(1.0, last_purity))
    nostr_state = {
        "dim": int(dim),
        "effective_rank_e6": _scale_metric(last_effective_rank, "effective_rank"),
        "mode": mode,
        "purity_e6": _scale_metric(last_purity, "purity"),
        "s_measure_e6": _scale_metric(s_measure, "s_measure"),
        "version": script_version,
        "visibility_e6": _scale_metric(last_visibility, "visibility"),
    }
    state_digest = _blake3_hex(_canonical_json_bytes(nostr_state))

    return {
        "dim": int(dim),
        "final_accumulator_hash": final_accumulator_hash,
        "mode": mode,
        "n_samples": len(trajectories),
        "nostr_event": {
            "content": {
                "accumulator_hash": final_accumulator_hash,
                "delta_bundle_digest": delta_bundle_digest,
                "dim": int(dim),
                "effective_rank": last_effective_rank,
                "lambda_ratio": None,
                "mode": mode,
                "purity": last_purity,
                "s_measure": s_measure,
                "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
                "state_digest": state_digest,
                "timestamp": timestamp,
                "version": script_version,
                "visibility": last_visibility,
            },
            "kind": 39000,
        },
        "optimizer": optimizer,
        "quasi_periodic_modulus": int(quasi_periodic_modulus),
        "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
        "script_version": script_version,
        "seed": int(seed),
        "steps": steps,
    }


def compute_eval_verdict_digest(bundle: Dict[str, Any]) -> str:
    """
    Returns the canonical 32-byte BLAKE3 hex digest binding a Python training
    evidence bundle to Rust `SelfImprovementProposal.eval_verdict_hash`.
    """
    final_hash = bundle.get("final_accumulator_hash")
    if not isinstance(final_hash, str) or len(final_hash) != 64:
        raise ValueError("Invalid RSI evidence bundle: missing 64-hex final_accumulator_hash.")
    bytes.fromhex(final_hash)
    return final_hash
