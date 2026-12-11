from types import MappingProxyType
import pytest
from agi_core.core.registry import Registry, RestorableLayer


class DummyPlugin:
    pass


class StatefulLayer:
    def __init__(self, initial_state):
        self.state = initial_state
        self.restore_calls = 0

    def restore_state(self, state) -> None:
        self.restore_calls += 1
        self.state = state
        # Mutate received dict to verify deep-copy isolation from caller
        if isinstance(state, dict):
            state["mutated_by_layer"] = True


def test_registry_registration_and_resolution():
    registry = Registry()
    registry.register("dummy", DummyPlugin)

    resolved = registry.resolve("dummy")
    assert resolved is DummyPlugin


def test_registry_resolve_missing():
    registry = Registry()
    with pytest.raises(KeyError):
        registry.resolve("non_existent")


def test_registry_restore_layers_applies_deep_copied_states():
    layer_a = StatefulLayer({"step": 99})
    layer_b = StatefulLayer({"items": [9, 9]})
    assert isinstance(layer_a, RestorableLayer)
    assert not isinstance(DummyPlugin(), RestorableLayer)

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

    with pytest.raises(TypeError):
        registry.restore_layers({"layer_a": {"step": 1}, "dummy": {"x": 2}})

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
