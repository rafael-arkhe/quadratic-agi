"""Suíte parametrizada de contrato para implementações de `KeyProvider`.

Executa as mesmas invariantes de contrato (`get_trusted_mldsa65_keys()` e
`get_bip340_signing_key()`) contra `StaticKeyProvider`, `EphemeralLabKeyProvider`
e `EnvKeyProvider` (configurado via `monkeypatch.setenv`).
"""

from __future__ import annotations

import pytest
from quadratic_agi.policy import (
    SECP256K1_N,
    EnvKeyProvider,
    EphemeralLabKeyProvider,
    KeyProvider,
    KeyProviderError,
    StaticKeyProvider,
    validate_bip340_secret_key_bytes,
)

SAMPLE_MLDSA65_KEYS: tuple[bytes, ...] = (
    b"\xaa\xbb\xcc\xdd" * 8,
    b"\x01\x02\x03\x04" * 8,
)
SAMPLE_BIP340_KEY_HEX = "2a" * 32
SAMPLE_BIP340_KEY_BYTES = bytes.fromhex(SAMPLE_BIP340_KEY_HEX)

ALL_PROVIDER_KINDS = ("static", "ephemeral_lab", "env")
NON_EPHEMERAL_PROVIDER_KINDS = ("static", "env")


def _build_provider(
    kind: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    trusted_mldsa65_keys: tuple[bytes, ...] = (),
    bip340_signing_key_hex: str | None = None,
) -> KeyProvider:
    if kind == "static":
        return StaticKeyProvider(
            trusted_mldsa65_keys=trusted_mldsa65_keys,
            bip340_signing_key_hex=bip340_signing_key_hex,
        )
    if kind == "ephemeral_lab":
        return EphemeralLabKeyProvider(trusted_mldsa65_keys=trusted_mldsa65_keys)
    if kind == "env":
        if trusted_mldsa65_keys:
            monkeypatch.setenv(
                "ARKHE_TRUSTED_MLDSA65_KEYS",
                ",".join(key.hex() for key in trusted_mldsa65_keys),
            )
        else:
            monkeypatch.delenv("ARKHE_TRUSTED_MLDSA65_KEYS", raising=False)

        if bip340_signing_key_hex is not None:
            monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", bip340_signing_key_hex)
        else:
            monkeypatch.delenv("ARKHE_BIP340_SIGNING_KEY_HEX", raising=False)

        return EnvKeyProvider()
    raise AssertionError(f"Tipo de provedor desconhecido: {kind!r}")


@pytest.mark.parametrize("provider_kind", ALL_PROVIDER_KINDS)
def test_key_provider_runtime_protocol_and_ephemeral_flag(
    provider_kind: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _build_provider(
        provider_kind,
        monkeypatch,
        trusted_mldsa65_keys=SAMPLE_MLDSA65_KEYS,
        bip340_signing_key_hex=SAMPLE_BIP340_KEY_HEX,
    )

    assert isinstance(provider, KeyProvider)
    expected_ephemeral = provider_kind == "ephemeral_lab"
    assert getattr(provider, "is_ephemeral", False) is expected_ephemeral


@pytest.mark.parametrize("provider_kind", ALL_PROVIDER_KINDS)
def test_key_provider_trusted_mldsa65_keys_contract(
    provider_kind: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configured = _build_provider(
        provider_kind,
        monkeypatch,
        trusted_mldsa65_keys=SAMPLE_MLDSA65_KEYS,
        bip340_signing_key_hex=SAMPLE_BIP340_KEY_HEX,
    )
    keys_first = configured.get_trusted_mldsa65_keys()
    keys_second = configured.get_trusted_mldsa65_keys()

    assert isinstance(keys_first, tuple)
    assert all(isinstance(k, bytes) and len(k) > 0 for k in keys_first)
    assert keys_first == SAMPLE_MLDSA65_KEYS
    assert keys_second == keys_first

    empty = _build_provider(provider_kind, monkeypatch, trusted_mldsa65_keys=())
    empty_keys = empty.get_trusted_mldsa65_keys()
    assert isinstance(empty_keys, tuple)
    assert empty_keys == ()


@pytest.mark.parametrize("provider_kind", ALL_PROVIDER_KINDS)
def test_key_provider_bip340_signing_key_valid_and_idempotent(
    provider_kind: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _build_provider(
        provider_kind,
        monkeypatch,
        trusted_mldsa65_keys=SAMPLE_MLDSA65_KEYS,
        bip340_signing_key_hex=SAMPLE_BIP340_KEY_HEX,
    )

    sk_first = provider.get_bip340_signing_key()
    sk_second = provider.get_bip340_signing_key()

    assert sk_first is not None
    assert isinstance(sk_first, bytes)
    assert len(sk_first) == 32
    assert validate_bip340_secret_key_bytes(sk_first) == sk_first
    assert 1 <= int.from_bytes(sk_first, "big") < SECP256K1_N
    assert sk_second == sk_first

    if provider_kind != "ephemeral_lab":
        assert sk_first == SAMPLE_BIP340_KEY_BYTES


@pytest.mark.parametrize("provider_kind", NON_EPHEMERAL_PROVIDER_KINDS)
def test_non_ephemeral_key_provider_returns_none_when_bip340_unconfigured(
    provider_kind: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _build_provider(
        provider_kind,
        monkeypatch,
        trusted_mldsa65_keys=(),
        bip340_signing_key_hex=None,
    )
    assert provider.get_bip340_signing_key() is None


def test_ephemeral_lab_provider_generates_distinct_csprng_bip340_keys() -> None:
    p1 = EphemeralLabKeyProvider()
    p2 = EphemeralLabKeyProvider()
    sk1 = p1.get_bip340_signing_key()
    sk2 = p2.get_bip340_signing_key()

    assert sk1 is not None and sk2 is not None
    assert validate_bip340_secret_key_bytes(sk1) == sk1
    assert validate_bip340_secret_key_bytes(sk2) == sk2
    assert sk1 != sk2


@pytest.mark.parametrize("provider_kind", ALL_PROVIDER_KINDS)
def test_key_provider_rejects_invalid_mldsa65_keys_fail_closed(
    provider_kind: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if provider_kind == "static":
        with pytest.raises(KeyProviderError):
            StaticKeyProvider(trusted_mldsa65_keys=[b""])
        with pytest.raises(KeyProviderError):
            StaticKeyProvider(trusted_mldsa65_keys=b"raw-bytes")  # type: ignore[arg-type]
    elif provider_kind == "ephemeral_lab":
        with pytest.raises(KeyProviderError):
            EphemeralLabKeyProvider(trusted_mldsa65_keys=[b""])
        with pytest.raises(KeyProviderError):
            EphemeralLabKeyProvider(trusted_mldsa65_keys=b"raw-bytes")  # type: ignore[arg-type]
    elif provider_kind == "env":
        provider = EnvKeyProvider()
        for invalid_value in ("not-valid-hex", "aabb,,ccdd"):
            monkeypatch.setenv("ARKHE_TRUSTED_MLDSA65_KEYS", invalid_value)
            with pytest.raises(KeyProviderError):
                provider.get_trusted_mldsa65_keys()


@pytest.mark.parametrize("provider_kind", NON_EPHEMERAL_PROVIDER_KINDS)
@pytest.mark.parametrize(
    "invalid_hex",
    [
        "00" * 32,
        SECP256K1_N.to_bytes(32, "big").hex(),
        "ab" * 16,
        "zz" * 32,
    ],
)
def test_key_provider_rejects_invalid_bip340_key_fail_closed(
    provider_kind: str,
    invalid_hex: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if provider_kind == "static":
        with pytest.raises(KeyProviderError):
            StaticKeyProvider(bip340_signing_key_hex=invalid_hex)
    elif provider_kind == "env":
        monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", invalid_hex)
        provider = EnvKeyProvider()
        with pytest.raises(KeyProviderError):
            provider.get_bip340_signing_key()
