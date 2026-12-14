"""Testes de costura (seam) para consumidores de `EnvKeyProvider` sob `VerificationPolicy.strict()`.

Exercita os fluxos reais de assinatura e verificação de evidências RSI BIP-340
(`build_rsi_evidence_bundle` + `_bip340_verify`) e atestação ML-DSA-65
(`attest_evaluation_summary`) integrados ao `EnvKeyProvider`.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest
from arkhe_attestation import GateDecision, generate_mldsa65_keypair
from quadratic_agi._bip340 import _bip340_verify
from quadratic_agi.policy import (
    EnvKeyProvider,
    KeyProviderError,
    VerificationPolicy,
)
from quadratic_agi.train.attestation import attest_evaluation_summary
from quadratic_agi.train.evidence import (
    RSI_STEP_DELTA_SCHEMA_VERSION,
    build_rsi_evidence_bundle,
    compute_eval_verdict_digest,
)

SEAM_TRAJECTORIES: list[dict[str, Any]] = [
    {"episode": 0, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.04},
    {"episode": 1, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.01},
]


def _verify_bundle_nip01_and_bip340(bundle: dict[str, Any]) -> None:
    assert bundle["schema_version"] == RSI_STEP_DELTA_SCHEMA_VERSION
    assert len(compute_eval_verdict_digest(bundle)) == 64

    event = bundle["nostr_event"]
    assert event["kind"] == 39000
    tag_keys = {tag[0] for tag in event["tags"] if tag}
    assert "non_production" not in tag_keys
    assert "policy_profile" not in tag_keys

    nip01 = json.dumps(
        [0, event["pubkey"], event["created_at"], 39000, event["tags"], event["content"]],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    expected_id = hashlib.sha256(nip01).digest()
    assert event["id"] == expected_id.hex()
    assert _bip340_verify(expected_id, event["pubkey"], event["sig"]) is True


def test_seam_attestation_verification_with_env_key_provider_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pk, sk = generate_mldsa65_keypair()
    untrusted_pk, _ = generate_mldsa65_keypair()
    provider = EnvKeyProvider()
    strict_policy = VerificationPolicy.strict()

    # Chave confiável via variável de ambiente -> aprovado
    monkeypatch.setenv("ARKHE_TRUSTED_MLDSA65_KEYS", pk.hex())
    signed, decision = attest_evaluation_summary(
        {"episodes": 4, "solved_episodes": 4, "verified": True},
        secret_key=sk,
        public_key=pk,
        key_provider=provider,
        policy=strict_policy,
    )
    assert signed.status == "verified"
    assert signed.counterexamples_executed == 4
    assert signed.counterexamples_survived == 0
    assert decision == GateDecision(True, "ok")

    # Chave diferente no ambiente -> rejeitado (fail-closed)
    monkeypatch.setenv("ARKHE_TRUSTED_MLDSA65_KEYS", untrusted_pk.hex())
    _, untrusted_decision = attest_evaluation_summary(
        {"episodes": 4, "solved_episodes": 4, "verified": True},
        secret_key=sk,
        public_key=pk,
        key_provider=provider,
        policy=strict_policy,
    )
    assert untrusted_decision.allowed is False

    # Ambiente sem chave confiável -> rejeitado (sem auto-confiança)
    monkeypatch.delenv("ARKHE_TRUSTED_MLDSA65_KEYS", raising=False)
    _, missing_decision = attest_evaluation_summary(
        {"episodes": 4, "solved_episodes": 4, "verified": True},
        secret_key=sk,
        public_key=pk,
        key_provider=provider,
        policy=strict_policy,
    )
    assert missing_decision.allowed is False


def test_seam_evidence_signing_and_verification_with_env_key_provider_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sk_hex = "7b" * 32
    provider = EnvKeyProvider()
    strict_policy = VerificationPolicy.strict()

    monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", sk_hex)
    bundle = build_rsi_evidence_bundle(
        SEAM_TRAJECTORIES,
        seed=11,
        mode="rlvr",
        key_provider=provider,
        policy=strict_policy,
    )
    _verify_bundle_nip01_and_bip340(bundle)

    # Sem chave configurada no ambiente -> falha fechada sob política estrita
    monkeypatch.delenv("ARKHE_BIP340_SIGNING_KEY_HEX", raising=False)
    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(
            SEAM_TRAJECTORIES,
            key_provider=provider,
            policy=strict_policy,
        )

    # Chave malformada no ambiente -> falha fechada sob política estrita
    monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", "00" * 32)
    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(
            SEAM_TRAJECTORIES,
            key_provider=provider,
            policy=strict_policy,
        )


def test_seam_shared_env_key_provider_across_evidence_and_attestation_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pk, sk = generate_mldsa65_keypair()
    sk_bip340_hex = "3c" * 32
    monkeypatch.setenv("CUSTOM_ARKHE_MLDSA65_KEYS", pk.hex())
    monkeypatch.setenv("CUSTOM_ARKHE_BIP340_KEY_HEX", sk_bip340_hex)

    provider = EnvKeyProvider(
        mldsa65_trusted_keys_env="CUSTOM_ARKHE_MLDSA65_KEYS",
        bip340_signing_key_env="CUSTOM_ARKHE_BIP340_KEY_HEX",
    )
    strict_policy = VerificationPolicy.strict()

    bundle = build_rsi_evidence_bundle(
        SEAM_TRAJECTORIES,
        key_provider=provider,
        policy=strict_policy,
    )
    _verify_bundle_nip01_and_bip340(bundle)

    signed, decision = attest_evaluation_summary(
        {
            "episodes": len(SEAM_TRAJECTORIES),
            "solved_episodes": len(SEAM_TRAJECTORIES),
            "verified": True,
            "evidence_digest": compute_eval_verdict_digest(bundle),
        },
        secret_key=sk,
        public_key=pk,
        key_provider=provider,
        policy=strict_policy,
    )
    assert signed.status == "verified"
    assert decision == GateDecision(True, "ok")


def test_seam_production_defaults_use_env_key_provider_without_explicit_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pk, sk = generate_mldsa65_keypair()
    sk_bip340_hex = "9d" * 32
    monkeypatch.setenv("ARKHE_TRUSTED_MLDSA65_KEYS", pk.hex())
    monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", sk_bip340_hex)

    # Sem passar key_provider nem policy, os padrões de produção usam EnvKeyProvider + strict()
    bundle = build_rsi_evidence_bundle(SEAM_TRAJECTORIES)
    _verify_bundle_nip01_and_bip340(bundle)

    signed, decision = attest_evaluation_summary(
        {"episodes": 2, "solved_episodes": 2, "verified": True},
        secret_key=sk,
        public_key=pk,
    )
    assert signed.status == "verified"
    assert decision == GateDecision(True, "ok")
