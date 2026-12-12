import copy
from types import MappingProxyType
import pytest
from agi_core.core.registry import (
    Registry,
    RestorableLayer,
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


def test_registry_restore_layers_applies_deep_copied_states():
    layer_a = StatefulLayer({"step": 99})
    layer_b = StatefulLayer({"items": [9, 9]})
    assert isinstance(layer_a, RestorableLayer)
    assert not isinstance(DummyPlugin(), RestorableLayer)
    assert not isinstance(RestoreOnlyPlugin(), RestorableLayer)

    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("layer_b", layer_b)

    snapshot = {"layer_a": {"step": 1, "nested": {"v": 2}}, "layer_b": {"items": [1, 2]}}
    registry.restore_layers(snapshot)

    assert layer_a.restore_calls == 1
    assert layer_b.restore_calls == 1
    assert layer_a.state["step"] == 1
    assert layer_a.state["nested"] == {"v": 2}
    assert layer_b.state["items"] == [1, 2]
    # Caller snapshot was not mutated by StatefulLayer.restore_state
    assert "mutated_by_layer" not in snapshot["layer_a"]
    assert "mutated_by_layer" not in snapshot["layer_b"]


def test_registry_restore_layers_missing_plugin_fails_without_partial_rollback():
    layer_a = StatefulLayer({"step": 99})
    registry = Registry()
    registry.register("layer_a", layer_a)

    with pytest.raises(KeyError):
        registry.restore_layers({"layer_a": {"step": 1}, "missing_layer": {"step": 2}})

    assert layer_a.restore_calls == 0
    assert layer_a.state == {"step": 99}


def test_registry_restore_layers_non_restorable_plugin_fails_without_partial_rollback():
    layer_a = StatefulLayer({"step": 99})
    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("dummy", DummyPlugin())
    registry.register("restore_only", RestoreOnlyPlugin())

    with pytest.raises(TypeError):
        registry.restore_layers({"layer_a": {"step": 1}, "dummy": {"x": 2}})

    with pytest.raises(TypeError):
        registry.restore_layers({"layer_a": {"step": 1}, "restore_only": {"x": 2}})

    assert layer_a.restore_calls == 0
    assert layer_a.state == {"step": 99}


def test_registry_restore_layers_accepts_mapping_proxy():
    layer_a = StatefulLayer({"step": 99})
    registry = Registry()
    registry.register("layer_a", layer_a)

    frozen_states = MappingProxyType({"layer_a": MappingProxyType({"step": 5})})
    registry.restore_layers(frozen_states)

    assert layer_a.restore_calls == 1
    assert layer_a.state["step"] == 5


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
