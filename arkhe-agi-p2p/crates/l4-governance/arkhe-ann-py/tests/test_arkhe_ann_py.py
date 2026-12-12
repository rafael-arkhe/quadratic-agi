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
    assert arkhe_ann_py.FIXED_POINT_SCALE == 1_000_000
    acc = arkhe_ann_py.WindingAccumulatorState(1000, 16)
    h0 = acc.accumulator_hash_hex
    assert h0 == "00" * 32
    metrics = arkhe_ann_py.StepMetrics(10_000_000, -50_000, 2_000_000)
    h1 = acc.wind_step(b"delta1", metrics)
    assert h1 != h0
    assert acc.winding_index == 1
    assert acc.verify_state_transition(h0, b"delta1", h1, 1)
    assert not acc.verify_state_transition(h0, b"delta2", h1, 1)


def test_verify_v2_fixture_and_tamper_detection():
    bundle = _load_fixture()
    final_hash = arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(bundle))
    assert final_hash == bundle["final_accumulator_hash"]

    tampered = copy.deepcopy(bundle)
    tampered["steps"][1]["payload"]["entropy_e6"] += 1
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match=r"step=2: metric_delta_hash_mismatch"):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(tampered))

    tampered_acc = copy.deepcopy(bundle)
    tampered_acc["steps"][0]["accumulator_hash"] = "aa" * 32
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match=r"step=1: accumulator_hash_mismatch"):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(tampered_acc))
