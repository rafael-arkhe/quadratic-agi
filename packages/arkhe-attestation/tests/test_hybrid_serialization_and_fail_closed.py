import json
from dataclasses import replace

import pytest
from arkhe_attestation import (
    Attestation,
    GateDecision,
    SignedAttestation,
    _native,
    evaluate,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)


def _sample_base_attestation() -> Attestation:
    base = Attestation(
        name="hybrid-verifier",
        item_count=3,
        falsifier_count=3,
        status="verified",
        artifact_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=8,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    return replace(base, record_hash=base.compute_digest())


def test_native_exports_exact_functions():
    expected = {
        "encode_attestation_cbor",
        "decode_attestation_cbor",
        "attestation_digest",
        "attestation_signing_message",
        "generate_ed25519_keypair",
        "derive_ed25519_public_key",
        "sign_ed25519",
        "verify_ed25519",
        "generate_mldsa65_keypair",
        "sign_mldsa65",
        "verify_mldsa65",
        "canonicalize_rfc0002_object",
        "evaluate_rfc0002_conformance",
        "blake3_digest",
        "blake3_hex",
        "mmr_v2_empty_root",
        "mmr_v2_leaf_hash",
        "mmr_v2_node_hash",
        "mmr_v2_bag_hash",
        "mmr_v2_bag_peaks",
        "mmr_v2_peaks",
        "mmr_v2_root",
        "mmr_v2_inclusion_proof",
        "mmr_v2_verify_inclusion_proof",
        "mmr_v2_consistency_proof",
        "mmr_v2_verify_consistency_proof",
        "mmr_v1_size",
        "mmr_v1_build_root_and_proof",
        "mmr_v1_verify_proof",
        "mmr_v1_verify_proof_at",
    }
    exported = {
        name
        for name in dir(_native)
        if not name.startswith("_") and callable(getattr(_native, name))
    }
    assert exported == expected


def test_hybrid_cbor_roundtrip_and_digest_invariance():
    base = _sample_base_attestation()
    base_digest = base.compute_digest()

    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    assert hybrid.compute_digest() == base_digest

    cbor = hybrid.to_canonical_cbor()
    decoded = Attestation.from_canonical_cbor(cbor)
    assert decoded == hybrid
    assert decoded.ed25519_public_key == ed_pk
    assert decoded.ed25519_signature == hybrid.ed25519_signature
    assert decoded.mldsa65_public_key == pq_pk
    assert decoded.mldsa65_signature == hybrid.mldsa65_signature
    assert decoded.compute_digest() == base_digest

    dec = evaluate(
        decoded,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=[pq_pk],
    )
    assert dec == GateDecision(allowed=True, reason="ok")


def test_hybrid_fields_serialized_in_attestation_and_signed_envelope_dicts():
    base = _sample_base_attestation()
    base_dict = base.to_dict()
    for field in (
        "ed25519_public_key",
        "ed25519_signature",
        "mldsa65_public_key",
        "mldsa65_signature",
    ):
        assert field not in base_dict

    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    hybrid_dict = hybrid.to_dict()
    assert hybrid_dict["ed25519_public_key"] == ed_pk.hex()
    assert hybrid_dict["ed25519_signature"] == hybrid.ed25519_signature.hex()
    assert hybrid_dict["mldsa65_public_key"] == pq_pk.hex()
    assert hybrid_dict["mldsa65_signature"] == hybrid.mldsa65_signature.hex()

    envelope = SignedAttestation.sign_mldsa65(hybrid, pq_sk, pq_pk)
    env_dict = envelope.to_dict()
    att_dict = env_dict["attestation"]
    assert att_dict["ed25519_public_key"] == ed_pk.hex()
    assert att_dict["ed25519_signature"] == hybrid.ed25519_signature.hex()
    assert att_dict["mldsa65_public_key"] == pq_pk.hex()
    assert att_dict["mldsa65_signature"] == hybrid.mldsa65_signature.hex()

    roundtripped = SignedAttestation.from_dict(env_dict)
    assert roundtripped.attestation == hybrid
    assert roundtripped.digest == base.compute_digest()


@pytest.mark.parametrize(
    "bad_keys",
    [
        None,
        b"raw-bytes-instead-of-sequence",
        "not-a-sequence-of-bytes",
        [],
        [b""],
        ["not-bytes"],
        [123],
    ],
)
def test_evaluate_hybrid_rejects_malformed_trusted_keys_fail_closed(bad_keys):
    base = _sample_base_attestation()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    dec_ed = evaluate(
        hybrid,
        trusted_ed25519_keys=bad_keys,  # type: ignore[arg-type]
        trusted_mldsa65_keys=[pq_pk],
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    dec_pq = evaluate(
        hybrid,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=bad_keys,  # type: ignore[arg-type]
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


def test_evaluate_hybrid_catches_verification_exceptions_fail_closed(monkeypatch):
    base = _sample_base_attestation()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    def _boom(*_args, **_kwargs):
        raise RuntimeError("falha simulada no kernel")

    monkeypatch.setattr(Attestation, "verify_ed25519", _boom)
    dec = evaluate(
        hybrid,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=[pq_pk],
    )
    assert dec.allowed is False
    assert "falha simulada no kernel" in dec.reason


def test_decode_attestation_cbor_no_duplicate_hybrid_json_keys():
    base = _sample_base_attestation()
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    hybrid = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    raw_json = _native.decode_attestation_cbor(hybrid.to_canonical_cbor())
    seen_keys: list[str] = []

    def _collect_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        seen_keys.extend(k for k, _ in pairs)
        return dict(pairs)

    parsed = json.loads(raw_json, object_pairs_hook=_collect_keys)
    assert len(seen_keys) == len(set(seen_keys))
    for field in (
        "ed25519_public_key",
        "ed25519_signature",
        "mldsa65_public_key",
        "mldsa65_signature",
    ):
        assert seen_keys.count(field) == 1
        assert field in parsed
