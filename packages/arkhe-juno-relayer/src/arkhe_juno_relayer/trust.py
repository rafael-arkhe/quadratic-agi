"""Validação fail-closed da declaração de confiança Axelar GMP (`axelar-trust-declaration.v1.json`)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .errors import REJECTED_INVALID_TRUST_DECLARATION

DEFAULT_FEEPAY_WALLET_LIMIT = 100
DEFAULT_AXELAR_VALIDATOR_SET_SIZE = 50
DEFAULT_TESTNET_CHAIN_ID = "uni-7"
DEFAULT_MAINNET_CHAIN_ID = "juno-1"

ALLOWED_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "$schema",
        "schema_version",
        "contract",
        "target_network",
        "transport_mode",
        "direct_relayer_trust_assumption",
        "axelar_gmp_profile",
        "reason_codes",
    }
)
ALLOWED_GMP_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "status",
        "validator_set_size",
        "voting_mechanism",
        "threshold",
        "activation_procedure",
    }
)
ALLOWED_THRESHOLD_KEYS: frozenset[str] = frozenset({"numerator", "denominator"})
ALLOWED_TARGET_NETWORK_KEYS: frozenset[str] = frozenset(
    {"testnet_chain_id", "mainnet_chain_id", "feepay_wallet_limit"}
)
ALLOWED_TRUST_STATUSES: frozenset[str] = frozenset(
    {"inactive_until_governance_activation", "active"}
)
FORBIDDEN_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "PLACEHOLDER_TODO",
    "TODO",
    "TBD",
)
_REQUIRED_REASON_CODES: frozenset[str] = frozenset(
    {
        "REJECTED_HIGH_S_SIGNATURE",
        "REJECTED_RATE_LIMIT_EXCEEDED",
        "REJECTED_UNAUTHORIZED_RELAYER",
        "REJECTED_SPONSOR_EXHAUSTED",
        "REJECTED_AXELAR_NOT_CONFIGURED",
    }
)
_PLACEHOLDER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    + "|".join(re.escape(m) for m in FORBIDDEN_PLACEHOLDER_MARKERS)
    + r")(?![A-Za-z0-9])"
)


def _find_forbidden_placeholder(node: Any, path: str = "$") -> str | None:
    """Inspeciona recursivamente strings em busca de marcadores placeholder proibidos."""
    if isinstance(node, str):
        if "PLACEHOLDER_TODO" in node.upper():
            return f"{path} (PLACEHOLDER_TODO)"
        match = _PLACEHOLDER_TOKEN_RE.search(node)
        if match is not None:
            return f"{path} ({match.group(1)})"
        return None
    if isinstance(node, Mapping):
        for key, value in node.items():
            if isinstance(key, str):
                key_hit = _find_forbidden_placeholder(key, f"{path}.<key:{key}>")
                if key_hit is not None:
                    return key_hit
            value_hit = _find_forbidden_placeholder(value, f"{path}.{key}")
            if value_hit is not None:
                return value_hit
        return None
    if isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            item_hit = _find_forbidden_placeholder(item, f"{path}[{idx}]")
            if item_hit is not None:
                return item_hit
    return None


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
    """Valida o esquema canônico fechado `axelar-trust-declaration.v1.json` de `arkhe-chain`."""
    unknown_root = set(declaration.keys()) - ALLOWED_ROOT_KEYS
    if unknown_root:
        return _reject(f"chaves desconhecidas na raiz do manifesto: {sorted(unknown_root)}")

    placeholder_hit = _find_forbidden_placeholder(declaration)
    if placeholder_hit is not None:
        return _reject(f"marcador placeholder proibido detectado no manifesto: {placeholder_hit}")

    if "$schema" in declaration:
        schema_ref = declaration["$schema"]
        if not isinstance(schema_ref, str) or not schema_ref.strip():
            return _reject("$schema deve ser uma string não vazia")

    if "schema_version" in declaration and declaration["schema_version"] != "1.0.0":
        return _reject(f"schema_version deve ser '1.0.0'; obtido {declaration['schema_version']!r}")

    if "contract" in declaration and declaration["contract"] != "contracts/cosmwasm/receipt-anchor":
        return _reject(
            "contract deve ser 'contracts/cosmwasm/receipt-anchor'; "
            f"obtido {declaration['contract']!r}"
        )

    if (
        "transport_mode" in declaration
        and declaration["transport_mode"] != "direct_relayer_with_staged_axelar_gmp"
    ):
        return _reject(
            "transport_mode deve ser 'direct_relayer_with_staged_axelar_gmp'; "
            f"obtido {declaration['transport_mode']!r}"
        )

    if "direct_relayer_trust_assumption" in declaration:
        assumption = declaration["direct_relayer_trust_assumption"]
        if not isinstance(assumption, str) or len(assumption.strip()) < 20:
            return _reject(
                "direct_relayer_trust_assumption deve ser string com ao menos 20 caracteres"
            )

    if "reason_codes" in declaration:
        reason_codes = declaration["reason_codes"]
        if (
            not isinstance(reason_codes, list)
            or len(reason_codes) < 5
            or not all(isinstance(code, str) and code.strip() for code in reason_codes)
            or not _REQUIRED_REASON_CODES.issubset(set(reason_codes))
        ):
            return _reject(
                "reason_codes deve conter ao menos os 5 códigos normativos obrigatórios do schema"
            )

    profile = declaration.get("axelar_gmp_profile")
    if not isinstance(profile, Mapping):
        return _reject("bloco axelar_gmp_profile ausente ou inválido")

    unknown_profile = set(profile.keys()) - ALLOWED_GMP_PROFILE_KEYS
    if unknown_profile:
        return _reject(f"chaves desconhecidas em axelar_gmp_profile: {sorted(unknown_profile)}")

    if "status" in profile:
        status = profile["status"]
        if not isinstance(status, str) or status not in ALLOWED_TRUST_STATUSES:
            return _reject(
                f"status deve estar em {sorted(ALLOWED_TRUST_STATUSES)}; obtido {status!r}"
            )

    validator_set_size = profile.get("validator_set_size")
    if (
        isinstance(validator_set_size, bool)
        or not isinstance(validator_set_size, int)
        or validator_set_size != DEFAULT_AXELAR_VALIDATOR_SET_SIZE
    ):
        return _reject(
            f"validator_set_size deve ser {DEFAULT_AXELAR_VALIDATOR_SET_SIZE}; "
            f"obtido {validator_set_size!r}"
        )

    if profile.get("voting_mechanism") != "quadratic_voting":
        return _reject(
            f"voting_mechanism deve ser 'quadratic_voting'; obtido {profile.get('voting_mechanism')!r}"
        )

    threshold = profile.get("threshold")
    if not isinstance(threshold, Mapping):
        return _reject(f"threshold deve ser 2/3; obtido {threshold!r}")

    unknown_threshold = set(threshold.keys()) - ALLOWED_THRESHOLD_KEYS
    if unknown_threshold:
        return _reject(f"chaves desconhecidas em threshold: {sorted(unknown_threshold)}")

    numerator = threshold.get("numerator")
    denominator = threshold.get("denominator")
    if (
        isinstance(numerator, bool)
        or isinstance(denominator, bool)
        or numerator != 2
        or denominator != 3
    ):
        return _reject(f"threshold deve ser 2/3; obtido {threshold!r}")

    if "activation_procedure" in profile:
        procedure = profile["activation_procedure"]
        if (
            not isinstance(procedure, list)
            or len(procedure) < 2
            or not all(isinstance(step, str) and step.strip() for step in procedure)
        ):
            return _reject(
                "activation_procedure deve ser uma lista com ao menos 2 etapas não vazias"
            )

    target = declaration.get("target_network")
    if not isinstance(target, Mapping):
        return _reject("bloco target_network ausente ou inválido")

    unknown_target = set(target.keys()) - ALLOWED_TARGET_NETWORK_KEYS
    if unknown_target:
        return _reject(f"chaves desconhecidas em target_network: {sorted(unknown_target)}")

    feepay_limit = target.get("feepay_wallet_limit")
    if (
        isinstance(feepay_limit, bool)
        or not isinstance(feepay_limit, int)
        or feepay_limit != DEFAULT_FEEPAY_WALLET_LIMIT
    ):
        return _reject(
            f"feepay_wallet_limit deve ser {DEFAULT_FEEPAY_WALLET_LIMIT}; obtido {feepay_limit!r}"
        )

    testnet_chain_id = target.get("testnet_chain_id")
    if testnet_chain_id != DEFAULT_TESTNET_CHAIN_ID:
        return _reject(
            f"testnet_chain_id obrigatório deve ser {DEFAULT_TESTNET_CHAIN_ID!r}; "
            f"obtido {testnet_chain_id!r}"
        )

    mainnet_chain_id = target.get("mainnet_chain_id")
    if mainnet_chain_id != DEFAULT_MAINNET_CHAIN_ID:
        return _reject(
            f"mainnet_chain_id obrigatório deve ser {DEFAULT_MAINNET_CHAIN_ID!r}; "
            f"obtido {mainnet_chain_id!r}"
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


_ONCHAIN_TRUST_FIELDS: frozenset[str] = frozenset(
    {
        "validator_set_size",
        "voting_model",
        "quorum_numerator",
        "quorum_denominator",
        "axelar_chain_id",
    }
)


def _validate_onchain_trust_declaration(
    payload: Mapping[str, Any],
) -> TrustDeclarationValidationResult:
    """Valida a estrutura on-chain `AxelarTrustDeclaration` retornada por `GetTrustDeclaration`."""
    unknown_keys = set(payload.keys()) - _ONCHAIN_TRUST_FIELDS
    if unknown_keys:
        return _reject(f"campos desconhecidos em AxelarTrustDeclaration: {sorted(unknown_keys)}")

    validator_set_size = payload.get("validator_set_size")
    if (
        isinstance(validator_set_size, bool)
        or not isinstance(validator_set_size, int)
        or validator_set_size != DEFAULT_AXELAR_VALIDATOR_SET_SIZE
    ):
        return _reject(
            f"validator_set_size deve ser {DEFAULT_AXELAR_VALIDATOR_SET_SIZE}; "
            f"obtido {validator_set_size!r}"
        )

    voting_model = payload.get("voting_model")
    if voting_model != "quadratic_voting":
        return _reject(f"voting_model deve ser 'quadratic_voting'; obtido {voting_model!r}")

    quorum_numerator = payload.get("quorum_numerator")
    quorum_denominator = payload.get("quorum_denominator")
    if (
        isinstance(quorum_numerator, bool)
        or isinstance(quorum_denominator, bool)
        or quorum_numerator != 2
        or quorum_denominator != 3
    ):
        return _reject(f"quórum deve ser 2/3; obtido {quorum_numerator!r}/{quorum_denominator!r}")

    axelar_chain_id = payload.get("axelar_chain_id")
    if not isinstance(axelar_chain_id, str) or not axelar_chain_id.strip():
        return _reject("axelar_chain_id deve ser uma string não vazia")

    return TrustDeclarationValidationResult(valid=True, details="ok")


def validate_trust_declaration(declaration: Mapping[str, Any]) -> TrustDeclarationValidationResult:
    """Valida em modo fail-closed a declaração de confiança Axelar GMP.

    Aceita três formatos canônicos em modo fail-closed:
    - manifesto `contracts/cosmwasm/receipt-anchor/axelar-trust-declaration.v1.json`
      (`axelar_gmp_profile` + `target_network` com `feepay_wallet_limit == 100`);
    - resposta on-chain `QueryMsg::GetTrustDeclaration` (`TrustDeclarationResponse` com
      `trust_declaration` ou `AxelarTrustDeclaration` direto com `validator_set_size == 50`,
      `voting_model == "quadratic_voting"`, quórum `2/3` e `axelar_chain_id` não vazio);
    - formato legado (`axelar_consensus_trust` + `destination_networks`).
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
        inner = declaration.get("trust_declaration")
        if not isinstance(inner, Mapping):
            return _reject("trust_declaration ausente ou nulo na resposta GetTrustDeclaration")
        return _validate_onchain_trust_declaration(inner)

    if any(
        key in declaration
        for key in ("voting_model", "quorum_numerator", "quorum_denominator", "axelar_chain_id")
    ):
        return _validate_onchain_trust_declaration(declaration)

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
