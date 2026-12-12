import copy
from types import MappingProxyType
import pytest
from agi_core.core import Registry, RestorableLayer, StateBackedLayer, StateStore
from agi_core.core.registry import (
    CaptureRestoreLayer,
    RollbackCompensationError,
    RollbackVerificationError,
)


class DummyPlugin:
    pass


class RestoreOnlyPlugin:
    def restore_state(self, state) -> None:
        self.state = state


class StatefulLayer:
    def __init__(self, initial_state):
        self.state = copy.deepcopy(initial_state)
        self.restore_calls = 0

    def capture_state(self):
        return copy.deepcopy(self.state)

    def restore_state(self, state) -> None:
        self.restore_calls += 1
        self.state = copy.deepcopy(state)
        # Mutate received dict to verify deep-copy isolation from caller
        if isinstance(state, dict):
            state["mutated_by_layer"] = True


def test_registry_registration_and_resolution():
    registry = Registry()
    registry.register("dummy", DummyPlugin)

    resolved = registry.resolve("dummy")
    assert resolved is DummyPlugin
    assert registry.has_plugin("dummy") is True
    assert registry.has_plugin("non_existent") is False


def test_registry_resolve_missing():
    registry = Registry()
    with pytest.raises(KeyError):
        registry.resolve("non_existent")


def test_registry_restore_layers_atomically_updates_bound_layers():
    store = StateStore()
    registry = Registry(state_store=store)
    layer_a = StateBackedLayer("layer_a")
    layer_b = StateBackedLayer("layer_b")
    assert isinstance(layer_a, RestorableLayer)
    assert isinstance(StatefulLayer({}), CaptureRestoreLayer)
    assert not isinstance(DummyPlugin(), RestorableLayer)
    assert not isinstance(RestoreOnlyPlugin(), RestorableLayer)
    assert not isinstance(RestoreOnlyPlugin(), CaptureRestoreLayer)

    registry.register("layer_a", layer_a)
    registry.register("layer_b", layer_b)
    store.commit_snapshot("initial", {"layer_a": {"step": 99}, "layer_b": {"items": [9, 9]}})

    snapshot_input = {
        "layer_a": {"step": 1, "nested": {"v": 2}},
        "layer_b": {"items": [1, 2]},
    }
    restored = registry.restore_layers(snapshot_input, state_id="cp_restore")

    assert store.active_snapshot is restored
    assert layer_a.read_state()["step"] == 1
    assert layer_a.read_state()["nested"] == MappingProxyType({"v": 2})
    assert layer_b.read_state()["items"] == (1, 2)

    # Returned layer states are deeply frozen and cannot be mutated by readers
    with pytest.raises(TypeError):
        layer_a.read_state()["step"] = 999  # type: ignore[index]


def test_registry_restore_layers_missing_plugin_fails_without_partial_rollback():
    store = StateStore()
    registry = Registry(state_store=store)
    layer_a = StateBackedLayer("layer_a")
    registry.register("layer_a", layer_a)
    initial = store.commit_snapshot("initial", {"layer_a": {"step": 99}})

    with pytest.raises(KeyError):
        registry.restore_layers({"layer_a": {"step": 1}, "missing_layer": {"step": 2}})

    assert store.active_snapshot is initial
    assert layer_a.read_state() == MappingProxyType({"step": 99})


def test_registry_restore_layers_non_restorable_plugin_fails_without_partial_rollback():
    store = StateStore()
    registry = Registry(state_store=store)
    layer_a = StateBackedLayer("layer_a")
    registry.register("layer_a", layer_a)
    registry.register("dummy", DummyPlugin())
    registry.register("restore_only", RestoreOnlyPlugin())
    initial = store.commit_snapshot("initial", {"layer_a": {"step": 99}})

    with pytest.raises(TypeError):
        registry.restore_layers({"layer_a": {"step": 1}, "dummy": {"x": 2}})

    with pytest.raises(TypeError):
        registry.restore_layers({"layer_a": {"step": 1}, "restore_only": {"x": 2}})

    assert store.active_snapshot is initial
    assert layer_a.read_state() == MappingProxyType({"step": 99})


def test_registry_restore_layers_accepts_mapping_proxy():
    store = StateStore()
    registry = Registry(state_store=store)
    layer_a = StateBackedLayer("layer_a")
    registry.register("layer_a", layer_a)
    store.commit_snapshot("initial", {"layer_a": {"step": 99}})

    frozen_states = MappingProxyType({"layer_a": MappingProxyType({"step": 5})})
    registry.restore_layers(frozen_states, state_id="cp_frozen")

    assert layer_a.read_state()["step"] == 5


def test_registry_rejects_mismatched_layer_name():
    registry = Registry()
    layer = StateBackedLayer("actual_name")
    with pytest.raises(ValueError, match="does not match"):
        registry.register("different_name", layer)


def test_registry_restore_layers_compensates_on_mid_restore_failure():
    class FailingLayer:
        def __init__(self, initial_state):
            self.state = initial_state

        def capture_state(self):
            return copy.deepcopy(self.state)

        def restore_state(self, state) -> None:
            raise RuntimeError("layer 2 exploded")

    layer_a = StatefulLayer({"step": 99})
    layer_b = FailingLayer({"step": 88})
    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("layer_b", layer_b)

    with pytest.raises(RuntimeError, match="layer 2 exploded"):
        registry.restore_layers({"layer_a": {"step": 1}, "layer_b": {"step": 2}})

    # Layer 1 was restored to target and then compensated back to pre-rollback state
    assert layer_a.state == {"step": 99}
    assert layer_a.restore_calls == 2
    assert layer_b.state == {"step": 88}


def test_registry_restore_layers_raises_compensation_error_if_compensation_fails():
    class FailOnSecondRestoreLayer:
        def __init__(self, initial_state):
            self.state = copy.deepcopy(initial_state)
            self.calls = 0

        def capture_state(self):
            return copy.deepcopy(self.state)

        def restore_state(self, state) -> None:
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("compensation failed")
            self.state = copy.deepcopy(state)

    class AlwaysFailingLayer:
        def capture_state(self):
            return {"ok": False}

        def restore_state(self, state) -> None:
            raise RuntimeError("layer 2 failed")

    registry = Registry()
    registry.register("layer_a", FailOnSecondRestoreLayer({"step": 99}))
    registry.register("layer_b", AlwaysFailingLayer())

    with pytest.raises(RollbackCompensationError, match="compensation failed"):
        registry.restore_layers({"layer_a": {"step": 1}, "layer_b": {"step": 2}})


def test_registry_restore_layers_detects_silent_noop_and_compensates():
    class SilentNoOpLayer:
        def __init__(self, initial_state):
            self.state = copy.deepcopy(initial_state)

        def capture_state(self):
            return copy.deepcopy(self.state)

        def restore_state(self, state) -> None:
            # Silently ignores the restore request
            pass

    layer_a = StatefulLayer({"step": 99})
    layer_b = SilentNoOpLayer({"step": 88})
    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("layer_b", layer_b)

    with pytest.raises(RollbackVerificationError, match="Post-restore state mismatch"):
        registry.restore_layers({"layer_a": {"step": 1}, "layer_b": {"step": 2}})

    # Layer 1 compensated back to pre-rollback state
    assert layer_a.state == {"step": 99}
