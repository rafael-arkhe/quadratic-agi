"""Unit tests for arkhe_ann_py PyO3 bindings."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

import arkhe_ann_py

FIXTURE_PATH = (
    Path(__file__).resolve().parents[4]
    / "tests"
    / "fixtures"
    / "rsi_step_delta_v3_3_sharp.json"
)


def _load_fixture_dict() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _rebuild_bundle_hashes(bundle: dict) -> dict:
    import blake3

    acc_hash = bytes(32)
    winding_index = 0
    modulus = int(bundle["quasi_periodic_modulus"])
    concat_digests = bytearray()

    for rec in bundle["steps"]:
        p = rec["payload"]
        metrics = {
            "effective_rank_e6": p["effective_rank_e6"],
            "entropy_e6": p["entropy_e6"],
            "grad_norm_e6": p["grad_norm_e6"],
            "loss_e6": p["loss_e6"],
            "purity_e6": p["purity_e6"],
            "visibility_e6": p["visibility_e6"],
        }
        p["metric_delta_hash"] = blake3.blake3(
            json.dumps(metrics, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        canonical_delta = json.dumps(p, sort_keys=True, separators=(",", ":")).encode("utf-8")
        delta_digest = blake3.blake3(canonical_delta).digest()
        rec["delta_digest"] = delta_digest.hex()
        concat_digests.extend(delta_digest)

        rec["previous_accumulator_hash"] = acc_hash.hex()
        winding_index = (winding_index + 1) % modulus
        rec["winding_index"] = winding_index
        acc_hash = blake3.blake3(
            acc_hash + winding_index.to_bytes(8, "big") + canonical_delta
        ).digest()
        rec["accumulator_hash"] = acc_hash.hex()

    bundle["final_accumulator_hash"] = acc_hash.hex()
    bundle["nostr_event"]["content"]["accumulator_hash"] = acc_hash.hex()
    bundle["nostr_event"]["content"]["delta_bundle_digest"] = blake3.blake3(
        bytes(concat_digests)
    ).hexdigest()
    return bundle


def test_verify_valid_rsi_fixture():
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    bundle = json.loads(raw)
    state = arkhe_ann_py.verify_rsi_evidence_bundle(raw)
    assert state.winding_index == 6
    assert state.accumulator_hash_hex == bundle["final_accumulator_hash"]
    assert len(state.invariant_roots) == 6


def test_verify_rejects_diverging_bundle_with_step_and_reason():
    bundle = _load_fixture_dict()
    bundle["steps"][2]["payload"]["loss_e6"] = (
        bundle["steps"][1]["payload"]["loss_e6"] + 500_000
    )
    _rebuild_bundle_hashes(bundle)

    with pytest.raises(arkhe_ann_py.ConvergenceViolationError) as exc_info:
        arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(json.dumps(bundle))
    msg = str(exc_info.value)
    assert "step=3" in msg
    assert "loss_delta_e6" in msg


def test_verify_with_stricter_bounds_rejects_step_1_grad_norm():
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    strict = arkhe_ann_py.ConvergenceBounds(
        max_weight_norm_fp=100 * arkhe_ann_py.FIXED_POINT_SCALE,
        max_loss_delta_fp=100_000,
        min_entropy_fp=0,
        max_entropy_fp=100 * arkhe_ann_py.FIXED_POINT_SCALE,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError) as exc_info:
        arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(raw, strict)
    assert "step=1" in str(exc_info.value)


def test_tampered_accumulator_state_json_rejected():
    state = arkhe_ann_py.WindingAccumulatorState(10, 4)
    state.wind_step(b"delta-1", arkhe_ann_py.StepMetrics.from_f64(1.0, -0.1, 0.5))
    serialized = json.loads(state.to_json())

    # Out-of-range winding_index
    bad_idx = copy.deepcopy(serialized)
    bad_idx["winding_index"] = 10
    with pytest.raises(arkhe_ann_py.AnnVerificationError):
        arkhe_ann_py.WindingAccumulatorState.from_json(json.dumps(bad_idx))

    # Head-hash mismatch
    bad_head = copy.deepcopy(serialized)
    bad_head["accumulator_hash"] = "ff" * 32
    with pytest.raises(arkhe_ann_py.AnnVerificationError):
        arkhe_ann_py.WindingAccumulatorState.from_json(json.dumps(bad_head))

    # Policy ceiling enforcement
    policy = arkhe_ann_py.ConvergenceBounds(
        max_weight_norm_fp=50 * arkhe_ann_py.FIXED_POINT_SCALE,
        max_loss_delta_fp=10_000,
        min_entropy_fp=0,
        max_entropy_fp=10 * arkhe_ann_py.FIXED_POINT_SCALE,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError):
        state.validate_with_policy(policy)
