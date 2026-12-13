"""Unit tests for arkhe_ann_py v2 PyO3 bindings."""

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


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_schema_constants_and_accumulator():
    assert arkhe_ann_py.SCHEMA_VERSION == "arkhe.rsi.step_delta.v2"
    assert arkhe_ann_py.RSI_STEP_DELTA_SCHEMA_VERSION == "arkhe.rsi.step_delta.v2"
    assert arkhe_ann_py.FIXED_POINT_SCALE == 1_000_000
    acc = arkhe_ann_py.WindingAccumulatorState(1000, 16)
    h0 = acc.accumulator_hash_hex
    assert h0 == "00" * 32
    metrics = arkhe_ann_py.StepMetrics(10_000_000, -50_000, 2_000_000)
    h1 = acc.wind_step(b"delta1", metrics)
    assert h1 != h0
    assert acc.winding_index == 1
    assert acc.verify_state_transition(h0, b"delta1", h1, 1, metrics)
    assert not acc.verify_state_transition(h0, b"delta2", h1, 1, metrics)


def test_verify_v2_fixture_and_tamper_detection():
    bundle = _load_fixture()
    trusted_pubkeys = [bundle["nostr_event"]["pubkey"]]
    raw = json.dumps(bundle)
    final_hash = arkhe_ann_py.verify_rsi_evidence_bundle_json(
        raw, trusted_pubkeys=trusted_pubkeys
    )
    assert final_hash == bundle["final_accumulator_hash"]

    state = arkhe_ann_py.verify_rsi_evidence_bundle(raw, trusted_pubkeys=trusted_pubkeys)
    assert state.winding_index == 6
    assert state.accumulator_hash_hex == bundle["final_accumulator_hash"]
    assert len(state.invariant_roots) == 6

    tampered = copy.deepcopy(bundle)
    tampered["steps"][1]["payload"]["entropy_e6"] += 1
    with pytest.raises(
        arkhe_ann_py.AnnVerificationError, match=r"step=2: metric_delta_hash_mismatch"
    ):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(
            json.dumps(tampered), trusted_pubkeys=trusted_pubkeys
        )

    tampered_acc = copy.deepcopy(bundle)
    tampered_acc["steps"][0]["accumulator_hash"] = "aa" * 32
    with pytest.raises(
        arkhe_ann_py.AnnVerificationError, match=r"step=1: accumulator_hash_mismatch"
    ):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(
            json.dumps(tampered_acc), trusted_pubkeys=trusted_pubkeys
        )


def test_verify_requires_non_empty_trusted_pubkeys_and_rejects_untrusted():
    bundle = _load_fixture()
    raw = json.dumps(bundle)
    untrusted_pk = ["11" * 32]

    # Omitting trusted_pubkeys must fail closed (TypeError)
    with pytest.raises(TypeError):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(raw)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        arkhe_ann_py.verify_rsi_evidence_bundle(raw)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(raw, None)  # type: ignore[call-arg]

    # Empty trusted_pubkeys must fail closed
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="empty_trusted_pubkeys"):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(raw, trusted_pubkeys=[])
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="empty_trusted_pubkeys"):
        arkhe_ann_py.verify_rsi_evidence_bundle(raw, trusted_pubkeys=[])
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="empty_trusted_pubkeys"):
        arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(raw, None, trusted_pubkeys=[])

    # Unlisted pubkey must fail closed
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="untrusted_nostr_pubkey"):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(raw, trusted_pubkeys=untrusted_pk)
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="untrusted_nostr_pubkey"):
        arkhe_ann_py.verify_rsi_evidence_bundle(raw, trusted_pubkeys=untrusted_pk)


def test_verify_with_stricter_policy_bounds_rejects_fixture():
    bundle = _load_fixture()
    trusted_pubkeys = [bundle["nostr_event"]["pubkey"]]
    raw = json.dumps(bundle)
    strict = arkhe_ann_py.ConvergenceBounds(
        max_weight_norm_fp=10 * arkhe_ann_py.FIXED_POINT_SCALE,
        max_loss_delta_fp=100_000,
        min_entropy_fp=0,
        max_entropy_fp=100 * arkhe_ann_py.FIXED_POINT_SCALE,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError):
        arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(
            raw, strict, trusted_pubkeys=trusted_pubkeys
        )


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
