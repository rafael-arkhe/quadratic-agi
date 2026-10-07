from arkhe_attestation import Attestation, GateDecision, evaluate

def test_evaluate_success():
    att = Attestation(
        name="test",
        item_count=1,
        falsifier_count=1,
        status="verified",
        artifact_hash="123",
        tree_commit="abc"
    )
    dec = evaluate(att)
    assert dec.allowed is True
