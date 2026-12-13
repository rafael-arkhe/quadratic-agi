"""Unit tests for arkhe_ann_py v2 PyO3 bindings and signed GovernanceRegistry."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import arkhe_ann_py
import pytest

FIXTURES_DIR = Path(__file__).resolve().parents[4] / "tests" / "fixtures"
FIXTURE_PATH = FIXTURES_DIR / "rsi_step_delta_v3_3_sharp.json"
GENESIS_REGISTRY_PATH = FIXTURES_DIR / "test_genesis_governance_registry.json"
EPOCH2_REGISTRY_PATH = FIXTURES_DIR / "test_epoch2_governance_registry.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_genesis_registry() -> arkhe_ann_py.GovernanceRegistry:
    raw = GENESIS_REGISTRY_PATH.read_text(encoding="utf-8")
    return arkhe_ann_py.GovernanceRegistry.from_verified_json(raw)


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


def test_verify_v2_fixture_with_signed_registry_and_tamper_detection():
    bundle = _load_fixture()
    raw = json.dumps(bundle)
    registry = _load_genesis_registry()

    assert registry.chain_id == "arkhe-test-chain"
    assert registry.epoch == 1
    assert bundle["nostr_event"]["pubkey"] in registry.trusted_rsi_pubkeys

    # Calling without trust anchor must fail closed
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match=r"missing_trust_anchor"):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(raw)

    final_hash = arkhe_ann_py.verify_rsi_evidence_bundle_json(raw, registry=registry)
    assert final_hash == bundle["final_accumulator_hash"]

    final_hash_from_json = arkhe_ann_py.verify_rsi_evidence_bundle_json(
        raw, registry_json=GENESIS_REGISTRY_PATH.read_text(encoding="utf-8")
    )
    assert final_hash_from_json == bundle["final_accumulator_hash"]

    state = arkhe_ann_py.verify_rsi_evidence_bundle(raw, registry)
    assert state.winding_index == 6
    assert state.accumulator_hash_hex == bundle["final_accumulator_hash"]
    assert len(state.invariant_roots) == 6

    tampered = copy.deepcopy(bundle)
    tampered["steps"][1]["payload"]["entropy_e6"] += 1
    with pytest.raises(
        arkhe_ann_py.AnnVerificationError, match=r"step=2: metric_delta_hash_mismatch"
    ):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(tampered), registry=registry)

    tampered_acc = copy.deepcopy(bundle)
    tampered_acc["steps"][0]["accumulator_hash"] = "aa" * 32
    with pytest.raises(
        arkhe_ann_py.AnnVerificationError, match=r"step=1: accumulator_hash_mismatch"
    ):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(tampered_acc), registry=registry)


def test_registry_rotation_revokes_old_telemetry_key_and_blocks_downgrade():
    raw_bundle = FIXTURE_PATH.read_text(encoding="utf-8")
    genesis_raw = GENESIS_REGISTRY_PATH.read_text(encoding="utf-8")
    epoch2_raw = EPOCH2_REGISTRY_PATH.read_text(encoding="utf-8")

    genesis = arkhe_ann_py.verify_governance_registry_json(genesis_raw)
    epoch2 = arkhe_ann_py.verify_governance_registry_json(epoch2_raw, genesis)
    assert epoch2.epoch == 2
    assert "agent_4" in epoch2.admitted_agent_ids

    # Epoch 2 revokes epoch 1's BIP-340 telemetry pubkey -> bundle must be rejected!
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match=r"untrusted_nostr_pubkey"):
        arkhe_ann_py.verify_rsi_evidence_bundle(raw_bundle, epoch2)

    # Downgrade from epoch 2 back to epoch 1 must fail closed!
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match=r"GovernanceRegistry"):
        epoch2.verify_successor_json(genesis_raw)

    # Tampered genesis snapshot must be rejected!
    tampered_reg = json.loads(genesis_raw)
    tampered_reg["human_signatures"] = tampered_reg["human_signatures"][:1]
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match=r"GovernanceRegistry"):
        arkhe_ann_py.GovernanceRegistry.from_verified_json(json.dumps(tampered_reg))


def test_verify_with_stricter_policy_bounds_rejects_fixture():
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    registry = _load_genesis_registry()
    strict = arkhe_ann_py.ConvergenceBounds(
        max_weight_norm_fp=10 * arkhe_ann_py.FIXED_POINT_SCALE,
        max_loss_delta_fp=100_000,
        min_entropy_fp=0,
        max_entropy_fp=100 * arkhe_ann_py.FIXED_POINT_SCALE,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError):
        arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(raw, registry, strict)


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
