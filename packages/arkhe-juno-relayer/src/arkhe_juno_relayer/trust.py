"""Validação fail-closed da declaração de confiança Axelar GMP (`axelar-trust-declaration.v1.json`)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .errors import REJECTED_INVALID_TRUST_DECLARATION

DEFAULT_FEEPAY_WALLET_LIMIT = 100
DEFAULT_AXELAR_VALIDATOR_SET_SIZE = 50
DEFAULT_TESTNET_CHAIN_ID = "uni-7"
DEFAULT_MAINNET_CHAIN_ID = "juno-1"


@dataclass(frozen=True)
class TrustDeclarationValidationResult:
    """Resultado determinístico da validação de declaração de confiança Axelar GMP."""

    valid: bool
    reason_code: str | None = None
    details: str = ""


def _reject(details: str) -> TrustDeclarationValidationResult:
    return TrustDeclarationValidationResult(
        valid=False,
        reason_code=REJECTED_INVALID_TRUST_DECLARATION,
        details=details,
    )


def _validate_canonical_v1(declaration: Mapping[str, Any]) -> TrustDeclarationValidationResult:
    """Valida o esquema canônico `axelar-trust-declaration.v1.json` de `arkhe-chain`."""
    profile = declaration.get("axelar_gmp_profile")
    if not isinstance(profile, Mapping):
        return _reject("bloco axelar_gmp_profile ausente ou inválido")

    if profile.get("validator_set_size") != DEFAULT_AXELAR_VALIDATOR_SET_SIZE:
        return _reject(
            f"validator_set_size deve ser {DEFAULT_AXELAR_VALIDATOR_SET_SIZE}; "
            f"obtido {profile.get('validator_set_size')}"
        )

    if profile.get("voting_mechanism") != "quadratic_voting":
        return _reject(
            f"voting_mechanism deve ser 'quadratic_voting'; obtido {profile.get('voting_mechanism')!r}"
        )

    threshold = profile.get("threshold")
    if (
        not isinstance(threshold, Mapping)
        or threshold.get("numerator") != 2
        or threshold.get("denominator") != 3
    ):
        return _reject(f"threshold deve ser 2/3; obtido {threshold!r}")

    target = declaration.get("target_network")
    if not isinstance(target, Mapping):
        return _reject("bloco target_network ausente ou inválido")

    if target.get("feepay_wallet_limit") != DEFAULT_FEEPAY_WALLET_LIMIT:
        return _reject(
            f"feepay_wallet_limit deve ser {DEFAULT_FEEPAY_WALLET_LIMIT}; "
            f"obtido {target.get('feepay_wallet_limit')!r}"
        )

    testnet_chain_id = target.get("testnet_chain_id")
    if testnet_chain_id is not None and testnet_chain_id != DEFAULT_TESTNET_CHAIN_ID:
        return _reject(
            f"testnet_chain_id deve ser {DEFAULT_TESTNET_CHAIN_ID!r}; obtido {testnet_chain_id!r}"
        )

    mainnet_chain_id = target.get("mainnet_chain_id")
    if mainnet_chain_id is not None and mainnet_chain_id != DEFAULT_MAINNET_CHAIN_ID:
        return _reject(
            f"mainnet_chain_id deve ser {DEFAULT_MAINNET_CHAIN_ID!r}; obtido {mainnet_chain_id!r}"
        )

    return TrustDeclarationValidationResult(valid=True, details="ok")


def _validate_legacy_schema(declaration: Mapping[str, Any]) -> TrustDeclarationValidationResult:
    """Valida o formato legado (`axelar_consensus_trust` + `destination_networks`) em modo fail-closed."""
    if declaration.get("bridge_protocol") != "axelar-gmp":
        return _reject("bridge_protocol deve ser 'axelar-gmp'")

    consensus = declaration.get("axelar_consensus_trust")
    if not isinstance(consensus, Mapping):
        return _reject("bloco axelar_consensus_trust ausente")

    if consensus.get("validator_set_size") != DEFAULT_AXELAR_VALIDATOR_SET_SIZE:
        return _reject(
            f"validator_set_size deve ser {DEFAULT_AXELAR_VALIDATOR_SET_SIZE}; "
            f"obtido {consensus.get('validator_set_size')}"
        )

    if consensus.get("voting_model") != "quadratic_voting":
        return _reject(
            f"voting_model deve ser 'quadratic_voting'; obtido {consensus.get('voting_model')}"
        )

    quorum = consensus.get("quorum_threshold")
    if (
        not isinstance(quorum, Mapping)
        or quorum.get("numerator") != 2
        or quorum.get("denominator") != 3
    ):
        return _reject("quorum_threshold deve ser 2/3")

    networks = declaration.get("destination_networks")
    if not isinstance(networks, list) or not networks:
        return _reject("destination_networks deve listar ao menos uma rede Juno")

    for net in networks:
        if not isinstance(net, Mapping):
            return _reject("entrada inválida em destination_networks")
        if (
            net.get("feepay_enabled") is not True
            or net.get("feepay_wallet_limit") != DEFAULT_FEEPAY_WALLET_LIMIT
        ):
            return _reject(
                f"x/feepay deve estar habilitado com feepay_wallet_limit == {DEFAULT_FEEPAY_WALLET_LIMIT}"
            )

    return TrustDeclarationValidationResult(valid=True, details="ok")


def _validate_onchain_get_trust_declaration(
    declaration: Mapping[str, Any],
) -> TrustDeclarationValidationResult:
    """Valida a resposta on-chain de `QueryMsg::GetTrustDeclaration {}` (`TrustDeclarationResponse`)."""
    inner = declaration.get("trust_declaration")
    if not isinstance(inner, Mapping):
        return _reject("bloco trust_declaration ausente ou nulo na resposta GetTrustDeclaration")

    validator_set_size = inner.get("validator_set_size")
    if (
        isinstance(validator_set_size, bool)
        or validator_set_size != DEFAULT_AXELAR_VALIDATOR_SET_SIZE
    ):
        return _reject(
            f"validator_set_size deve ser {DEFAULT_AXELAR_VALIDATOR_SET_SIZE}; "
            f"obtido {validator_set_size!r}"
        )

    if inner.get("voting_model") != "quadratic_voting":
        return _reject(
            f"voting_model deve ser 'quadratic_voting'; obtido {inner.get('voting_model')!r}"
        )

    quorum_num = inner.get("quorum_numerator")
    quorum_den = inner.get("quorum_denominator")
    if (
        isinstance(quorum_num, bool)
        or isinstance(quorum_den, bool)
        or quorum_num != 2
        or quorum_den != 3
    ):
        return _reject(f"quorum deve ser 2/3; obtido {quorum_num!r}/{quorum_den!r}")

    axelar_chain_id = inner.get("axelar_chain_id")
    if not isinstance(axelar_chain_id, str) or not axelar_chain_id.strip():
        return _reject("axelar_chain_id deve ser uma string não vazia")

    return TrustDeclarationValidationResult(valid=True, details="ok")


def validate_trust_declaration(declaration: Mapping[str, Any]) -> TrustDeclarationValidationResult:
    """Valida em modo fail-closed a declaração de confiança Axelar GMP.

    Aceita o esquema canônico `contracts/cosmwasm/receipt-anchor/axelar-trust-declaration.v1.json`
    (`axelar_gmp_profile` + `target_network` com `feepay_wallet_limit == 100`), a resposta on-chain
    de `QueryMsg::GetTrustDeclaration {}` (`trust_declaration`), e mantém suporte retrocompatível
    fail-closed ao formato legado (`axelar_consensus_trust` + `destination_networks`).
    """
    if not isinstance(declaration, Mapping):
        return _reject("declaração de confiança deve ser um mapeamento JSON")

    # Proposta 380 da Juno: qualquer sinalização explícita de hooks habilitados falha fechado.
    for key, value in declaration.items():
        if isinstance(key, str) and key.endswith("_hooks_enabled") and value is not False:
            return _reject(f"{key} deve ser False (Proposta 380 da Juno)")

    if "axelar_gmp_profile" in declaration:
        return _validate_canonical_v1(declaration)

    if "trust_declaration" in declaration:
        return _validate_onchain_get_trust_declaration(declaration)

    if "axelar_consensus_trust" in declaration:
        return _validate_legacy_schema(declaration)

    return _reject(
        "manifesto Axelar ausente de axelar_gmp_profile, trust_declaration e target_network"
    )


def validate_axelar_trust_declaration(manifest: Mapping[str, Any]) -> None:
    """Valida o manifesto canônico `axelar-trust-declaration.v1.json`, lançando exceção se inválido."""
    if not isinstance(manifest, Mapping) or not isinstance(
        manifest.get("axelar_gmp_profile"), Mapping
    ):
        raise TypeError("manifesto Axelar ausente de axelar_gmp_profile")
    result = _validate_canonical_v1(manifest)
    if not result.valid:
        raise ValueError(f"{result.reason_code}: {result.details}")
