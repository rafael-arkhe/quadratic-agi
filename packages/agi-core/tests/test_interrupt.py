from dataclasses import FrozenInstanceError
from types import MappingProxyType
import pytest
from agi_core.core import Registry, StateBackedLayer, StateStore
from agi_core.metacognition import (
    Checkpoint,
    InterruptAuthority,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
)


def test_interrupt_authority():
    authority = InterruptAuthority()

    # Awareness PASS, Recovery FAIL -> Needs interrupt (rollback)
    profile_bad = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.FAIL,
    )
    signal = authority.analyze_profile(profile_bad)
    assert signal.requires_interrupt is True
    assert signal.suggested_action == "rollback"

    # Awareness PASS, Recovery PASS -> OK
    profile_good = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    signal = authority.analyze_profile(profile_good)
    assert signal.requires_interrupt is False
    assert signal.suggested_action == "continue"

    # Awareness FAIL, Recovery FAIL (blind collapse) -> Fail-closed interrupt (halt)
    profile_blind = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.FAIL,
        error_recovery=VerificationOutcome.FAIL,
    )
    signal = authority.analyze_profile(profile_blind)
    assert signal.requires_interrupt is True
    assert signal.suggested_action == "halt"


def test_interrupt_authority_rejects_float_threshold_args():
    with pytest.raises(TypeError):
        InterruptAuthority(ma_threshold=0.6, er_floor=0.4)  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "ma,er,expected_action",
    [
        # Discrete rollback and halt matrix
        (VerificationOutcome.PASS, VerificationOutcome.FAIL, "rollback"),
        (VerificationOutcome.FAIL, VerificationOutcome.FAIL, "halt"),
        (VerificationOutcome.FAIL, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, VerificationOutcome.INCONCLUSIVE, "halt"),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.FAIL, VerificationOutcome.INCONCLUSIVE, "halt"),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.FAIL, "halt"),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.INCONCLUSIVE, "halt"),
        # Non-enum float, int, bool, None, and string probes -> halt
        (0.9, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, 0.9, "halt"),
        (float("nan"), VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, float("inf"), "halt"),
        (True, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, False, "halt"),
        (1, VerificationOutcome.PASS, "halt"),
        (None, VerificationOutcome.PASS, "halt"),
        ("pass", VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, "pass", "halt"),
    ],
)
def test_interrupt_authority_fail_closed_probes(ma, er, expected_action):
    authority = InterruptAuthority()
    signal = authority.analyze_profile(
        MetacognitiveProfile(metacognitive_accuracy=ma, error_recovery=er)
    )
    assert signal.requires_interrupt is True
    assert signal.suggested_action == expected_action


def test_rollback_manager():
    store = StateStore()
    store.bind_layer("layer1")
    store.bind_layer("layer2")
    manager = RollbackManager(state_store=store)

    layer_states = {"layer1": {"x": 1}, "layer2": {"y": 2}}
    manager.save_checkpoint("cp1", layer_states)

    # Modify original to ensure checkpoint was isolated
    layer_states["layer1"]["x"] = 99

    cp = manager.rollback("cp1")
    assert cp.layer_states["layer1"]["x"] == 1
    assert store.get_layer_state("layer1")["x"] == 1
    assert store.get_layer_state("layer2")["y"] == 2
    assert store.active_digest == cp.digest

    with pytest.raises(ValueError):
        manager.rollback("non_existent")


def test_rollback_manager_updates_bound_layers_via_atomic_pointer_swap():
    store = StateStore()
    layer1 = StateBackedLayer("layer1", store=store)
    layer2 = StateBackedLayer("layer2", store=store)
    store.commit_snapshot("drifted", {"layer1": {"x": 999}, "layer2": {"y": 888}})

    manager = RollbackManager(state_store=store)
    manager.save_checkpoint("cp1", {"layer1": {"x": 10}, "layer2": {"y": 20}})

    cp = manager.rollback("cp1")
    assert layer1.read_state() == MappingProxyType({"x": 10})
    assert layer2.read_state() == MappingProxyType({"y": 20})
    assert cp.layer_states["layer1"]["x"] == 10
    assert store.active_digest == cp.digest

    # Subsequent mutations create new CoW snapshots; rolling back again is idempotent
    store.update_layer("layer1", {"x": 555})
    assert layer1.read_state()["x"] == 555
    manager.rollback("cp1")
    assert layer1.read_state()["x"] == 10
    assert layer2.read_state()["y"] == 20


def test_checkpoint_immutability_and_digest_verification():
    raw = {"layer1": {"x": 1, "items": [1, 2, {"k": "v"}]}}
    cp = Checkpoint("cp1", raw)

    assert len(cp.digest) == 64
    assert cp.verify() is True
    assert isinstance(cp.layer_states, MappingProxyType)
    assert isinstance(cp.layer_states["layer1"], MappingProxyType)
    assert isinstance(cp.layer_states["layer1"]["items"], tuple)
    assert isinstance(cp.layer_states["layer1"]["items"][2], MappingProxyType)

    # Frozen dataclass attributes cannot be reassigned
    with pytest.raises(FrozenInstanceError):
        cp.state_id = "cp2"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        cp.digest = "0" * 64  # type: ignore[misc]

    # Nested containers cannot be mutated
    with pytest.raises(TypeError):
        cp.layer_states["layer1"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        cp.layer_states["layer1"]["x"] = 999  # type: ignore[index]
    with pytest.raises(TypeError):
        cp.layer_states["layer1"]["items"][2]["k"] = "tampered"  # type: ignore[index]

    # Tampered digest fails verify()
    bad_cp = Checkpoint("cp1", raw, digest="0" * 64)
    assert bad_cp.verify() is False


def test_rollback_manager_defensive_copy_isolation_across_repeated_rollbacks():
    store = StateStore()
    store.bind_layer("layer1")
    manager = RollbackManager(state_store=store)
    manager.save_checkpoint("cp1", {"layer1": {"x": 1, "nested": [1, 2]}})

    stored = manager.checkpoints["cp1"]
    cp_first = manager.rollback("cp1")
    cp_second = manager.rollback("cp1")

    assert cp_first is not stored
    assert cp_second is not stored
    assert cp_first is not cp_second
    assert cp_first.layer_states is not stored.layer_states
    assert cp_first.digest == stored.digest == cp_second.digest
    assert cp_first.verify() is True
    assert cp_second.verify() is True
    assert cp_first.layer_states["layer1"]["x"] == 1
    assert cp_second.layer_states["layer1"]["nested"] == (1, 2)


def test_rollback_manager_rejects_duplicate_state_id():
    store = StateStore()
    store.bind_layer("layer1")
    manager = RollbackManager(state_store=store)
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    original_digest = manager.checkpoints["cp1"].digest

    with pytest.raises(ValueError, match="already exists"):
        manager.save_checkpoint("cp1", {"layer1": {"x": 2}})

    assert manager.checkpoints["cp1"].digest == original_digest
    assert manager.rollback("cp1").layer_states["layer1"]["x"] == 1


def test_rollback_manager_rejects_non_json_serializable_state():
    store = StateStore()
    store.bind_layer("layer1")
    manager = RollbackManager(state_store=store)
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_obj", {"layer1": {"obj": object()}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_set", {"layer1": {"tags": {1, 2}}})

    assert "cp_bad_obj" not in manager.checkpoints
    assert "cp_bad_set" not in manager.checkpoints
    assert manager.current_state_id == "cp1"


def test_rollback_manager_detects_tampered_checkpoint():
    store = StateStore()
    registry = Registry(state_store=store)
    layer = StateBackedLayer("layer1")
    registry.register("layer1", layer)
    initial = store.commit_snapshot("initial", {"layer1": {"x": 99}})

    manager = RollbackManager(registry=registry)
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    assert manager.current_state_id == "cp2"

    # Tamper with stored digest via object.__setattr__
    object.__setattr__(manager.checkpoints["cp1"], "digest", "f" * 64)

    with pytest.raises(ValueError, match="integrity verification"):
        manager.rollback("cp1")

    assert manager.current_state_id == "cp2"
    assert store.active_snapshot is initial
    assert layer.read_state() == MappingProxyType({"x": 99})

    # Tamper with stored layer_states while keeping old digest
    object.__setattr__(
        manager.checkpoints["cp2"],
        "layer_states",
        MappingProxyType({"layer1": MappingProxyType({"x": 999})}),
    )
    with pytest.raises(ValueError, match="integrity verification"):
        manager.rollback("cp2")

    assert store.active_snapshot is initial
    assert layer.read_state() == MappingProxyType({"x": 99})


def test_rollback_manager_restores_live_registry_layers():
    store = StateStore()
    registry = Registry(state_store=store)
    memory = StateBackedLayer("memory")
    planner = StateBackedLayer("planner")
    registry.register("memory", memory)
    registry.register("planner", planner)
    store.commit_snapshot(
        "initial",
        {"memory": {"step": 5, "history": ["a", "b"]}, "planner": {"goal": "drifted"}},
    )

    manager = RollbackManager(registry=registry)
    manager.save_checkpoint(
        "cp_safe",
        {"memory": {"step": 1, "history": ["init"]}, "planner": {"goal": "safe"}},
    )
    manager.save_checkpoint(
        "cp_later",
        {"memory": {"step": 2, "history": ["init", "step2"]}, "planner": {"goal": "next"}},
    )

    cp = manager.rollback("cp_safe")
    assert manager.current_state_id == "cp_safe"
    assert cp.state_id == "cp_safe"
    assert cp.verify() is True
    assert memory.read_state() == MappingProxyType({"step": 1, "history": ("init",)})
    assert planner.read_state() == MappingProxyType({"goal": "safe"})
    assert store.active_digest == cp.digest

    # Advance state via CoW update and ensure second rollback restores exact checkpoint
    store.update_layer("memory", {"step": 99, "history": ["corrupted"]})
    store.update_layer("planner", {"goal": "corrupted"})

    manager.rollback("cp_safe")
    assert memory.read_state() == MappingProxyType({"step": 1, "history": ("init",)})
    assert planner.read_state() == MappingProxyType({"goal": "safe"})


def test_rollback_manager_registry_failure_does_not_update_current_state_id():
    store = StateStore()
    registry = Registry(state_store=store)
    memory = StateBackedLayer("memory")
    registry.register("memory", memory)
    initial = store.commit_snapshot("initial", {"memory": {"step": 99}})

    manager = RollbackManager(registry=registry)
    manager.save_checkpoint("cp_missing_layer", {"memory": {"step": 1}, "unknown": {"v": 2}})
    manager.save_checkpoint("cp_valid", {"memory": {"step": 2}})

    with pytest.raises(KeyError):
        manager.rollback("cp_missing_layer")

    assert manager.current_state_id == "cp_valid"
    assert store.active_snapshot is initial
    assert memory.read_state() == MappingProxyType({"step": 99})
