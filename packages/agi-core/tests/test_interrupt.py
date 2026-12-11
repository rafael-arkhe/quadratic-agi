import math
import pytest
from agi_core.metacognition.interrupt import InterruptAuthority, MetacognitiveProfile
from agi_core.metacognition.rollback import RollbackManager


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
