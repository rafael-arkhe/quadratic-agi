import pytest
from agi_core.metacognition.interrupt import InterruptAuthority, MetacognitiveProfile
from agi_core.metacognition.rollback import RollbackManager

def test_interrupt_authority():
    authority = InterruptAuthority(ma_threshold=0.6, er_floor=0.4)

    # High MA, Low ER -> Needs interrupt
    profile_bad = MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.2)
    signal = authority.analyze_profile(profile_bad)
    assert signal.requires_interrupt is True

    # High MA, High ER -> OK
    profile_good1 = MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.6)
    signal = authority.analyze_profile(profile_good1)
    assert signal.requires_interrupt is False

    # Low MA -> OK (not aware of uncertainty, so no interrupt from this specific check)
    profile_good2 = MetacognitiveProfile(metacognitive_accuracy=0.3, error_recovery=0.2)
    signal = authority.analyze_profile(profile_good2)
    assert signal.requires_interrupt is False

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
