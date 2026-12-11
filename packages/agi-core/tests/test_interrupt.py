from dataclasses import FrozenInstanceError
import math
from types import MappingProxyType
import pytest
from agi_core.core.registry import Registry
from agi_core.metacognition.interrupt import InterruptAuthority, MetacognitiveProfile
from agi_core.metacognition.rollback import Checkpoint, RollbackManager


def test_interrupt_authority():
    authority = InterruptAuthority(ma_threshold=0.6, er_floor=0.4)

    # High MA, Low ER -> Needs interrupt (rollback)
    profile_bad = MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.2)
    signal = authority.analyze_profile(profile_bad)
    assert signal.requires_interrupt is True
    assert signal.suggested_action == "rollback"

    # High MA, High ER -> OK
    profile_good1 = MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.6)
    signal = authority.analyze_profile(profile_good1)
    assert signal.requires_interrupt is False
    assert signal.suggested_action == "continue"

    # Low MA, Low ER (blind collapse) -> Fail-closed interrupt (halt)
    profile_blind = MetacognitiveProfile(metacognitive_accuracy=0.3, error_recovery=0.2)
    signal = authority.analyze_profile(profile_blind)
    assert signal.requires_interrupt is True
    assert signal.suggested_action == "halt"


@pytest.mark.parametrize(
    "ma_threshold,er_floor",
    [
        (float("nan"), 0.4),
        (0.6, float("nan")),
        (float("inf"), 0.4),
        (0.6, float("-inf")),
        (-0.1, 0.4),
        (1.1, 0.4),
        (0.6, -0.01),
        (0.6, 1.01),
        (True, 0.4),
        (0.6, False),
    ],
)
def test_interrupt_authority_init_rejects_invalid_thresholds(ma_threshold, er_floor):
    with pytest.raises(ValueError):
        InterruptAuthority(ma_threshold=ma_threshold, er_floor=er_floor)


@pytest.mark.parametrize(
    "ma,er,expected_action",
    [
        # NaN probes
        (float("nan"), 0.2, "halt"),
        (0.8, float("nan"), "halt"),
        (float("nan"), float("nan"), "halt"),
        # Inf / -Inf probes
        (float("inf"), 0.2, "halt"),
        (float("-inf"), 0.2, "halt"),
        (0.8, float("inf"), "halt"),
        (0.8, float("-inf"), "halt"),
        # Out-of-range probes
        (-0.1, 0.2, "halt"),
        (1.1, 0.2, "halt"),
        (0.8, -0.1, "halt"),
        (0.8, 1.1, "halt"),
        # Exact boundary probes
        (0.6, 0.4, "rollback"),
        (0.6, 0.2, "rollback"),
        (0.8, 0.4, "rollback"),
        # Blind failure probes (low MA, low ER)
        (0.2, 0.1, "halt"),
        (0.0, 0.0, "halt"),
        (0.3, 0.4, "halt"),
    ],
)
def test_interrupt_authority_fail_closed_probes(ma, er, expected_action):
    authority = InterruptAuthority(ma_threshold=0.6, er_floor=0.4)
    signal = authority.analyze_profile(
        MetacognitiveProfile(metacognitive_accuracy=ma, error_recovery=er)
    )
    assert signal.requires_interrupt is True
    assert signal.suggested_action == expected_action
    assert math.isfinite(authority.ma_threshold)
    assert math.isfinite(authority.er_floor)


def test_rollback_manager():
    manager = RollbackManager()

    layer_states = {"layer1": {"x": 1}, "layer2": {"y": 2}}
    manager.save_checkpoint("cp1", layer_states)

    # Modify original to ensure checkpoint was a copy
    layer_states["layer1"]["x"] = 99

    cp = manager.rollback("cp1")
    assert cp.layer_states["layer1"]["x"] == 1

    with pytest.raises(ValueError):
        manager.rollback("non_existent")


def test_rollback_manager_invokes_restore_hooks_with_isolated_copies():
    restored_layer1 = {}
    restored_layer2 = {}

    def restore_l1(state):
        restored_layer1.clear()
        restored_layer1.update(state)
        # Mutate received state to verify checkpoint isolation
        state["x"] = -1

    def restore_l2(state):
        restored_layer2.clear()
        restored_layer2.update(state)

    manager = RollbackManager(restore_hooks={"layer1": restore_l1})
    manager.register_restore_hook("layer2", restore_l2)
    manager.save_checkpoint("cp1", {"layer1": {"x": 10}, "layer2": {"y": 20}})

    cp = manager.rollback("cp1")
    assert restored_layer1 == {"x": 10}
    assert restored_layer2 == {"y": 20}
    assert cp.layer_states["layer1"]["x"] == 10

    # Second rollback remains idempotent despite mutation in restore_l1
    restored_layer1["x"] = 999
    manager.rollback("cp1")
    assert restored_layer1 == {"x": 10}


def test_rollback_manager_rejects_non_callable_hook():
    manager = RollbackManager()
    with pytest.raises(TypeError):
        manager.register_restore_hook("layer1", "not-callable")  # type: ignore[arg-type]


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
    manager = RollbackManager()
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
    manager = RollbackManager()
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    original_digest = manager.checkpoints["cp1"].digest

    with pytest.raises(ValueError, match="already exists"):
        manager.save_checkpoint("cp1", {"layer1": {"x": 2}})

    assert manager.checkpoints["cp1"].digest == original_digest
    assert manager.rollback("cp1").layer_states["layer1"]["x"] == 1


def test_rollback_manager_rejects_non_json_serializable_state():
    manager = RollbackManager()
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_obj", {"layer1": {"obj": object()}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_set", {"layer1": {"tags": {1, 2}}})

    assert "cp_bad_obj" not in manager.checkpoints
    assert "cp_bad_set" not in manager.checkpoints
    assert manager.current_state_id == "cp1"


def test_rollback_manager_detects_tampered_checkpoint():
    class LiveLayer:
        def __init__(self):
            self.state = {"x": 99}

        def restore_state(self, state):
            self.state = state

    layer = LiveLayer()
    registry = Registry()
    registry.register("layer1", layer)

    hook_called = False

    def on_restore(_state):
        nonlocal hook_called
        hook_called = True

    manager = RollbackManager(restore_hooks={"layer1": on_restore}, registry=registry)
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    assert manager.current_state_id == "cp2"

    # Tamper with stored digest via object.__setattr__
    object.__setattr__(manager.checkpoints["cp1"], "digest", "f" * 64)

    with pytest.raises(ValueError, match="integrity verification"):
        manager.rollback("cp1")

    assert manager.current_state_id == "cp2"
    assert layer.state == {"x": 99}
    assert hook_called is False

    # Tamper with stored layer_states while keeping old digest
    object.__setattr__(
        manager.checkpoints["cp2"],
        "layer_states",
        MappingProxyType({"layer1": MappingProxyType({"x": 999})}),
    )
    with pytest.raises(ValueError, match="integrity verification"):
        manager.rollback("cp2")

    assert layer.state == {"x": 99}
    assert hook_called is False


def test_rollback_manager_restores_live_registry_layers():
    class LiveLayer:
        def __init__(self, initial):
            self.state = initial
            self.restores = 0

        def restore_state(self, state):
            self.restores += 1
            self.state = state

    memory = LiveLayer({"step": 5, "history": ["a", "b"]})
    planner = LiveLayer({"goal": "drifted"})

    registry = Registry()
    registry.register("memory", memory)
    registry.register("planner", planner)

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
    assert memory.state == {"step": 1, "history": ["init"]}
    assert planner.state == {"goal": "safe"}
    assert memory.restores == 1
    assert planner.restores == 1

    # Mutate live layer state after rollback and ensure second rollback is isolated
    memory.state["history"].append("corrupted")
    planner.state["goal"] = "corrupted"

    manager.rollback("cp_safe")
    assert memory.state == {"step": 1, "history": ["init"]}
    assert planner.state == {"goal": "safe"}
    assert memory.restores == 2
    assert planner.restores == 2


def test_rollback_manager_registry_failure_does_not_update_current_state_id():
    class LiveLayer:
        def __init__(self, initial):
            self.state = initial

        def restore_state(self, state):
            self.state = state

    memory = LiveLayer({"step": 99})
    registry = Registry()
    registry.register("memory", memory)

    manager = RollbackManager(registry=registry)
    manager.save_checkpoint("cp_missing_layer", {"memory": {"step": 1}, "unknown": {"v": 2}})
    manager.save_checkpoint("cp_valid", {"memory": {"step": 2}})

    with pytest.raises(KeyError):
        manager.rollback("cp_missing_layer")

    assert manager.current_state_id == "cp_valid"
    assert memory.state == {"step": 99}
