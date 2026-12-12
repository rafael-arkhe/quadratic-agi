from types import MappingProxyType
import pytest
from agi_core.core import Registry, RestorableLayer, StateBackedLayer, StateStore


class DummyPlugin:
    pass


def test_registry_registration_and_resolution():
    registry = Registry()
    registry.register("dummy", DummyPlugin)

    resolved = registry.resolve("dummy")
    assert resolved is DummyPlugin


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
    assert not isinstance(DummyPlugin(), RestorableLayer)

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
    initial = store.commit_snapshot("initial", {"layer_a": {"step": 99}})

    with pytest.raises(TypeError):
        registry.restore_layers({"layer_a": {"step": 1}, "dummy": {"x": 2}})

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
