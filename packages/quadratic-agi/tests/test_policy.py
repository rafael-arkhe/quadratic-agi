"""Testes unitários para `VerificationPolicy` e implementações de `KeyProvider`."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest
from quadratic_agi.policy import (
    DEFAULT_ALLOWED_COGNITIVE_ACTIONS,
    DEFAULT_BLOCKED_ANCHORS,
    SECP256K1_N,
    EnvKeyProvider,
    EphemeralLabKeyProvider,
    KeyProvider,
    KeyProviderError,
    StaticKeyProvider,
    VerificationPolicy,
    generate_ephemeral_bip340_secret_key,
    parse_bip340_secret_key_hex,
    validate_bip340_secret_key_bytes,
)


def test_verification_policy_strict_defaults_and_immutability() -> None:
    strict = VerificationPolicy.strict()
    default_policy = VerificationPolicy()

    assert default_policy == strict
    assert strict.allow_deterministic_fallback is False
    assert strict.require_non_empty_constraints is True
    assert strict.allowed_cognitive_actions == (
        "MAINTAIN_STEADY_STATE",
        "OPTIMIZE_CONGESTION",
        "COLLECT_METRICS",
    )
    assert strict.allowed_cognitive_actions == DEFAULT_ALLOWED_COGNITIVE_ACTIONS
    assert strict.require_all_episodes_passed is True
    assert strict.require_explicit_trusted_keys is True
    assert strict.blocked_anchors == DEFAULT_BLOCKED_ANCHORS
    assert strict.max_prediction_error == 0.5
    assert strict.allow_ephemeral_signing_key is False
    assert strict.profile_name == "strict"
    assert strict.is_production is True

    with pytest.raises(FrozenInstanceError):
        strict.allow_deterministic_fallback = True  # type: ignore[misc]


def test_verification_policy_lab_profile_and_digest_auditability() -> None:
    strict = VerificationPolicy.strict()
    lab = VerificationPolicy.lab()

    assert lab.is_production is False
    assert lab.profile_name == "lab"
    assert lab.allow_ephemeral_signing_key is True
    assert lab.allow_deterministic_fallback is False

    strict_digest = strict.digest()
    lab_digest = lab.digest()
    assert len(strict_digest) == 64
    assert len(lab_digest) == 64
    assert strict_digest != lab_digest
    assert strict_digest == VerificationPolicy.strict().digest()

    custom_actions = VerificationPolicy(
        allowed_cognitive_actions=("MAINTAIN_STEADY_STATE",),
    )
    assert custom_actions.digest() != strict_digest
    assert custom_actions.is_action_allowed("MAINTAIN_STEADY_STATE") is True
    assert custom_actions.is_action_allowed("COLLECT_METRICS") is False


def test_verification_policy_validation_rejects_invalid_configurations() -> None:
    with pytest.raises(ValueError, match="allow_ephemeral_signing_key"):
        VerificationPolicy(is_production=True, allow_ephemeral_signing_key=True)

    with pytest.raises(ValueError, match="max_prediction_error"):
        VerificationPolicy(max_prediction_error=-0.1)

    with pytest.raises(ValueError, match="max_prediction_error"):
        VerificationPolicy(max_prediction_error=float("nan"))

    with pytest.raises(ValueError, match="allowed_cognitive_actions"):
        VerificationPolicy(allowed_cognitive_actions="MAINTAIN_STEADY_STATE")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="profile_name"):
        VerificationPolicy(profile_name="   ")


def test_bip340_secret_key_validation_and_parsing() -> None:
    valid_hex = "11" * 32
    parsed = parse_bip340_secret_key_hex(valid_hex)
    assert parsed == bytes.fromhex(valid_hex)

    with pytest.raises(KeyProviderError):
        parse_bip340_secret_key_hex("")

    with pytest.raises(KeyProviderError):
        parse_bip340_secret_key_hex("ab" * 16)

    with pytest.raises(KeyProviderError):
        parse_bip340_secret_key_hex("zz" * 32)

    # Zero e >= SECP256K1_N devem ser rejeitados
    with pytest.raises(KeyProviderError):
        parse_bip340_secret_key_hex("00" * 32)

    with pytest.raises(KeyProviderError):
        validate_bip340_secret_key_bytes(SECP256K1_N.to_bytes(32, "big"))

    ephemeral_a = generate_ephemeral_bip340_secret_key()
    ephemeral_b = generate_ephemeral_bip340_secret_key()
    assert len(ephemeral_a) == 32
    assert len(ephemeral_b) == 32
    assert ephemeral_a != ephemeral_b


def test_static_key_provider() -> None:
    provider = StaticKeyProvider(
        trusted_mldsa65_keys=[b"\x01\x02\x03"],
        bip340_signing_key_hex="22" * 32,
    )
    assert isinstance(provider, KeyProvider)
    assert provider.is_ephemeral is False
    assert provider.get_trusted_mldsa65_keys() == (b"\x01\x02\x03",)
    assert provider.get_bip340_signing_key() == bytes.fromhex("22" * 32)

    with pytest.raises(KeyProviderError):
        StaticKeyProvider(
            bip340_signing_key=bytes.fromhex("22" * 32),
            bip340_signing_key_hex="22" * 32,
        )

    with pytest.raises(KeyProviderError):
        StaticKeyProvider(trusted_mldsa65_keys=[b""])


def test_env_key_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARKHE_TRUSTED_MLDSA65_KEYS", raising=False)
    monkeypatch.delenv("ARKHE_BIP340_SIGNING_KEY_HEX", raising=False)

    provider = EnvKeyProvider()
    assert isinstance(provider, KeyProvider)
    assert provider.get_trusted_mldsa65_keys() == ()
    assert provider.get_bip340_signing_key() is None

    monkeypatch.setenv("ARKHE_TRUSTED_MLDSA65_KEYS", "aabbcc, 01020304")
    monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", "33" * 32)
    assert provider.get_trusted_mldsa65_keys() == (b"\xaa\xbb\xcc", b"\x01\x02\x03\x04")
    assert provider.get_bip340_signing_key() == bytes.fromhex("33" * 32)

    monkeypatch.setenv("ARKHE_TRUSTED_MLDSA65_KEYS", "not-hex")
    with pytest.raises(KeyProviderError):
        provider.get_trusted_mldsa65_keys()

    monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", "00" * 32)
    with pytest.raises(KeyProviderError):
        provider.get_bip340_signing_key()


def test_ephemeral_lab_key_provider_uses_csprng() -> None:
    p1 = EphemeralLabKeyProvider(trusted_mldsa65_keys=[b"\xaa"])
    p2 = EphemeralLabKeyProvider(trusted_mldsa65_keys=[b"\xaa"])
    assert isinstance(p1, KeyProvider)
    assert p1.is_ephemeral is True
    assert p1.get_trusted_mldsa65_keys() == (b"\xaa",)
    k1 = p1.get_bip340_signing_key()
    k2 = p2.get_bip340_signing_key()
    assert k1 is not None and k2 is not None
    assert len(k1) == 32 and len(k2) == 32
    assert k1 != k2


def test_top_level_exports_isolate_non_production_key_providers() -> None:
    import quadratic_agi
    from quadratic_agi import policy as policy_mod

    for exported in ("EnvKeyProvider", "KeyProvider", "KeyProviderError", "VerificationPolicy"):
        assert exported in quadratic_agi.__all__
        assert hasattr(quadratic_agi, exported)
        assert exported in policy_mod.__all__

    for isolated in ("StaticKeyProvider", "EphemeralLabKeyProvider"):
        assert isolated not in quadratic_agi.__all__
        assert not hasattr(quadratic_agi, isolated)
        assert isolated not in policy_mod.__all__
