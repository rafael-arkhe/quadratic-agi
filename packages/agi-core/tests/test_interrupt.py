import copy
from dataclasses import FrozenInstanceError
from types import MappingProxyType
import pytest
from agi_core.core import Registry, StateBackedLayer, StateStore
from agi_core.metacognition import (
    Checkpoint,
    InterruptAuthority,
    MetacognitiveProfile,
    RollbackCompensationError,
    RollbackManager,
    RollbackTaintedError,
    RollbackVerificationError,
    VerificationOutcome,
)


def _make_hooked_manager(layers: dict):
    """Helper creating a RollbackManager with restore+capture hook pairs backed by `layers`."""
    restore_hooks = {}
    capture_hooks = {}
    for name in layers:
        def _make_pair(layer_name: str):
            def restore(state):
                layers[layer_name] = copy.deepcopy(state)

            def capture():
                return copy.deepcopy(layers[layer_name])

            return restore, capture

        r_fn, c_fn = _make_pair(name)
        restore_hooks[name] = r_fn
        capture_hooks[name] = c_fn
    return RollbackManager(restore_hooks=restore_hooks, capture_hooks=capture_hooks)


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


def test_rollback_manager_invokes_restore_and_capture_hooks():
    restored_layer1 = {"x": 999}
    restored_layer2 = {"y": 888}

    def restore_l1(state):
        restored_layer1.clear()
        restored_layer1.update(state)
        # Mutate received state to verify checkpoint isolation
        state["x"] = -1

    def capture_l1():
        return copy.deepcopy(restored_layer1)

    def restore_l2(state):
        restored_layer2.clear()
        restored_layer2.update(state)

    def capture_l2():
        return copy.deepcopy(restored_layer2)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": capture_l1},
    )
    manager.register_restore_hook("layer2", restore_l2, capture_l2)
    manager.save_checkpoint("cp1", {"layer1": {"x": 10}, "layer2": {"y": 20}})

    cp = manager.rollback("cp1")
    assert restored_layer1 == {"x": 10}
    assert restored_layer2 == {"y": 20}
    assert cp.layer_states["layer1"]["x"] == 10

    # Rolling back again still sees clean unmutated state
    restored_layer1["x"] = 555
    manager.rollback("cp1")
    assert restored_layer1 == {"x": 10}


def test_rollback_manager_rejects_non_callable_or_missing_capture_hook():
    manager = RollbackManager()
    with pytest.raises(TypeError):
        manager.register_restore_hook("layer1", "not-callable", lambda: {})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        manager.register_restore_hook("layer1", lambda _s: None, "not-callable")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        manager.register_restore_hook("layer1", lambda _s: None)  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="matching capture hook"):
        RollbackManager(restore_hooks={"layer1": lambda _s: None})
    with pytest.raises(ValueError, match="without matching restore hooks"):
        RollbackManager(capture_hooks={"layer1": lambda: {}})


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


@pytest.mark.parametrize(
    "bad_states",
    [
        {1: {"x": "a"}},
        {"layer1": {1: "a"}},
        {"layer1": {"nested": [{2: "b"}]}},
        {"layer1": {True: "c"}},
    ],
)
def test_checkpoint_rejects_non_string_mapping_keys(bad_states):
    with pytest.raises(TypeError, match="must be str"):
        Checkpoint("cp_bad_keys", bad_states)  # type: ignore[arg-type]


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
    assert manager.is_tainted is False


def test_rollback_manager_rejects_unhooked_layers_without_mutation():
    live = {"layer1": {"step": 42}}
    manager = _make_hooked_manager(live)
    manager.save_checkpoint("cp_partial", {"layer1": {"step": 1}, "unhooked": {"step": 2}})

    with pytest.raises(KeyError, match="unhooked"):
        manager.rollback("cp_partial")

    assert live["layer1"] == {"step": 42}
    assert manager.is_tainted is False


def test_rollback_manager_compensates_layer1_when_layer2_raises():
    live = {"layer1": {"step": 100}, "layer2": {"step": 200}}

    def restore_l1(state):
        live["layer1"] = copy.deepcopy(state)

    def restore_l2(_state):
        raise RuntimeError("layer2 failure")

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1, "layer2": restore_l2},
        capture_hooks={
            "layer1": lambda: copy.deepcopy(live["layer1"]),
            "layer2": lambda: copy.deepcopy(live["layer2"]),
        },
    )
    manager.save_checkpoint("cp1", {"layer1": {"step": 1}, "layer2": {"step": 2}})
    manager.save_checkpoint("cp2", {"layer1": {"step": 10}, "layer2": {"step": 20}})
    assert manager.current_state_id == "cp2"

    with pytest.raises(RuntimeError, match="layer2 failure"):
        manager.rollback("cp1")

    # Layer 1 compensated back to pre-rollback state and current_state_id preserved
    assert live["layer1"] == {"step": 100}
    assert live["layer2"] == {"step": 200}
    assert manager.current_state_id == "cp2"
    assert manager.is_tainted is False


def test_rollback_manager_latches_taint_when_compensation_fails():
    live = {"layer1": {"step": 100}, "layer2": {"step": 200}}
    l1_calls = 0

    def restore_l1(state):
        nonlocal l1_calls
        l1_calls += 1
        if l1_calls == 2:
            raise RuntimeError("layer1 compensation exploded")
        live["layer1"] = copy.deepcopy(state)

    def restore_l2(_state):
        raise RuntimeError("layer2 failure")

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1, "layer2": restore_l2},
        capture_hooks={
            "layer1": lambda: copy.deepcopy(live["layer1"]),
            "layer2": lambda: copy.deepcopy(live["layer2"]),
        },
    )
    manager.save_checkpoint("cp1", {"layer1": {"step": 1}, "layer2": {"step": 2}})
    manager.save_checkpoint("cp2", {"layer1": {"step": 10}, "layer2": {"step": 20}})

    with pytest.raises(RollbackCompensationError, match="layer1 compensation exploded"):
        manager.rollback("cp1")

    assert manager.current_state_id == "cp2"
    assert manager.is_tainted is True
    assert manager.taint_reason is not None

    # Subsequent rollbacks and checkpoints are blocked until operator reset
    with pytest.raises(RollbackTaintedError):
        manager.rollback("cp2")
    with pytest.raises(RollbackTaintedError):
        manager.save_checkpoint("cp3", {"layer1": {"step": 3}, "layer2": {"step": 4}})

    # Explicit operator reset clears taint
    manager.reset_taint("verified state manually")
    assert manager.is_tainted is False
    assert manager.taint_reason is None


def test_rollback_manager_latches_taint_on_silent_noop_or_altered_restore():
    live = {"layer1": {"step": 99}}

    def silent_alter_restore(_state):
        # Alters state instead of restoring target
        live["layer1"] = {"step": 777}

    manager = RollbackManager(
        restore_hooks={"layer1": silent_alter_restore},
        capture_hooks={"layer1": lambda: copy.deepcopy(live["layer1"])},
    )
    manager.save_checkpoint("cp_safe", {"layer1": {"step": 1}})
    manager.save_checkpoint("cp_curr", {"layer1": {"step": 2}})

    with pytest.raises(RollbackVerificationError, match="Post-restore digest mismatch"):
        manager.rollback("cp_safe")

    assert manager.current_state_id == "cp_curr"
    assert manager.is_tainted is True

    with pytest.raises(RollbackTaintedError):
        manager.rollback("cp_safe")


def test_interrupt_authority_and_rollback_manager_attributes_are_sealed():
    authority = InterruptAuthority()
    with pytest.raises(AttributeError):
        authority.ma_threshold = 0.0  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        authority.er_floor = 0.0  # type: ignore[attr-defined]

    live = {"layer1": {"x": 1}}
    manager = _make_hooked_manager(live)
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    with pytest.raises(AttributeError):
        manager.checkpoints = {}  # type: ignore[misc]
    with pytest.raises(TypeError):
        manager.checkpoints["cp_injected"] = Checkpoint("cp_injected", {"layer1": {"x": 9}})  # type: ignore[index]
    with pytest.raises(AttributeError):
        manager.current_state_id = "tampered"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        manager.is_tainted = False  # type: ignore[misc]
    with pytest.raises(AttributeError):
        manager.registry = Registry()  # type: ignore[misc]
    with pytest.raises(TypeError):
        manager.restore_hooks["layer1"] = lambda _s: None  # type: ignore[index]
