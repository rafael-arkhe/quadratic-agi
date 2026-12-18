"""Testes de paridade cruzada entre os shims e o pacote canônico `arkhe-juno-relayer`.

Garante que `scripts/anchor_relayer.py`, `scripts/agievm/anchor_relayer.py` e
`packages/arkhe-juno-relayer` permaneçam alinhados aos contratos canônicos em
`rafael-arkhe/arkhe-chain` (`WormGraphReceiptAnchor.sol`, `error.rs` e
`axelar-trust-declaration.v1.json`).
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_RELAYER_PATH = ROOT / "scripts" / "anchor_relayer.py"
AGIEVM_RELAYER_PATH = ROOT / "scripts" / "agievm" / "anchor_relayer.py"
PACKAGE_SRC_PATH = ROOT / "packages" / "arkhe-juno-relayer" / "src"
PACKAGE_PYPROJECT_PATH = ROOT / "packages" / "arkhe-juno-relayer" / "pyproject.toml"
SIBLING_ARKHE_CHAIN_MANIFEST = (
    ROOT.parent
    / "arkhe-chain"
    / "contracts"
    / "cosmwasm"
    / "receipt-anchor"
    / "axelar-trust-declaration.v1.json"
)

# Topic0 canônico de WormGraphReceiptAnchor.sol:L44-L51:
# keccak256("ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)")
EXPECTED_RECEIPT_ANCHORED_TOPIC0 = (
    "0x9abe0d28dfaef3bc523ecadacf2e1259334157d7b30a9d68e486d56e6e2c5b82"
)
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N >> 1

# Códigos canônicos compartilhados com contracts/cosmwasm/receipt-anchor/src/error.rs.
REQUIRED_SHARED_REJECTION_CODES = frozenset(
    {
        "REJECTED_HIGH_S_SIGNATURE",
        "REJECTED_RATE_LIMIT_EXCEEDED",
        "REJECTED_UNAUTHORIZED_RELAYER",
        "REJECTED_DUPLICATE_RECEIPT",
        "REJECTED_UNKNOWN_EMITTER",
        "REJECTED_INVALID_SIGNATURE",
        "REJECTED_AXELAR_NOT_CONFIGURED",
    }
)

# Espelho do manifesto canônico contracts/cosmwasm/receipt-anchor/axelar-trust-declaration.v1.json
# em rafael-arkhe/arkhe-chain (mantido apenas como fixture de teste sem duplicar contratos).
CANONICAL_AXELAR_TRUST_DECLARATION_V1: dict[str, Any] = {
    "$schema": "./axelar-trust-declaration.schema.json",
    "schema_version": "1.0.0",
    "contract": "contracts/cosmwasm/receipt-anchor",
    "target_network": {
        "testnet_chain_id": "uni-7",
        "mainnet_chain_id": "juno-1",
        "feepay_wallet_limit": 100,
    },
    "transport_mode": "direct_relayer_with_staged_axelar_gmp",
    "direct_relayer_trust_assumption": (
        "Enquanto o hook Axelar GMP permanecer inativo, o modo de relayer direto depende de "
        "chaves de relayer gerenciadas pelo operador e listadas em allowed_relayers para "
        "vivacidade de transporte; a integridade criptográfica permanece garantida pela "
        "assinatura secp256k1 low-s do emissor ActionGate verificada on-chain."
    ),
    "axelar_gmp_profile": {
        "status": "inactive_until_governance_activation",
        "validator_set_size": 50,
        "voting_mechanism": "quadratic_voting",
        "threshold": {
            "numerator": 2,
            "denominator": 3,
        },
        "activation_procedure": [
            "ExecuteMsg::UpdateAllowedRelayers com o endereço do contrato receptor Axelar GMP",
            "ExecuteMsg::UpdateAxelarConfig com a configuração da ponte Axelar GMP e declaração de confiança sem migração de estado",
        ],
    },
    "reason_codes": [
        "REJECTED_HIGH_S_SIGNATURE",
        "REJECTED_RATE_LIMIT_EXCEEDED",
        "REJECTED_UNAUTHORIZED_RELAYER",
        "REJECTED_SPONSOR_EXHAUSTED",
        "REJECTED_AXELAR_NOT_CONFIGURED",
    ],
}


def _load_module(module_name: str, file_path: Path) -> ModuleType:
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def relayer_modules() -> tuple[ModuleType, ModuleType, ModuleType]:
    if str(PACKAGE_SRC_PATH) not in sys.path:
        sys.path.insert(0, str(PACKAGE_SRC_PATH))
    import arkhe_juno_relayer as package_mod

    scripts_mod = _load_module("_parity_scripts_anchor_relayer", SCRIPTS_RELAYER_PATH)
    agievm_mod = _load_module("_parity_agievm_anchor_relayer", AGIEVM_RELAYER_PATH)
    return scripts_mod, agievm_mod, package_mod


def _make_sig_bytes(r: int, s: int) -> bytes:
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def test_receipt_anchored_topic0_parity(
    relayer_modules: tuple[ModuleType, ModuleType, ModuleType],
) -> None:
    scripts_mod, agievm_mod, package_mod = relayer_modules
    assert scripts_mod.RECEIPT_ANCHORED_TOPIC0 == EXPECTED_RECEIPT_ANCHORED_TOPIC0
    assert agievm_mod.RECEIPT_ANCHORED_TOPIC0 == EXPECTED_RECEIPT_ANCHORED_TOPIC0
    assert package_mod.RECEIPT_ANCHORED_TOPIC0 == EXPECTED_RECEIPT_ANCHORED_TOPIC0
    assert scripts_mod.RECEIPT_ANCHORED_TOPIC0 == package_mod.RECEIPT_ANCHORED_TOPIC0


def test_default_juno_chain_id_is_uni_7_across_relayers(
    relayer_modules: tuple[ModuleType, ModuleType, ModuleType],
) -> None:
    scripts_mod, agievm_mod, package_mod = relayer_modules
    assert agievm_mod.DEFAULT_CHAIN_ID == "uni-7"
    assert scripts_mod.DEFAULT_CHAIN_ID == "uni-7"
    assert package_mod.DEFAULT_CHAIN_ID == "uni-7"

    agievm_cfg = agievm_mod.JunoRelayerConfig(
        contract_address="juno1contract",
        from_key="arkhe-relayer",
    )
    assert agievm_cfg.chain_id == "uni-7"

    scripts_cfg = scripts_mod.AnchorRelayerConfig(
        juno_contract_address="juno1contract",
        relayer_address="juno1relayer",
        trust_declaration=CANONICAL_AXELAR_TRUST_DECLARATION_V1,
    )
    assert scripts_cfg.juno_chain_id == "uni-7"


def test_low_s_and_r_bounds_parity_across_all_three_relayers(
    relayer_modules: tuple[ModuleType, ModuleType, ModuleType],
) -> None:
    scripts_mod, agievm_mod, package_mod = relayer_modules

    valid_cases = [
        _make_sig_bytes(1, 1),
        _make_sig_bytes(1, SECP256K1_HALF_N),
        _make_sig_bytes(SECP256K1_N - 1, SECP256K1_HALF_N),
    ]
    invalid_cases = [
        _make_sig_bytes(0, 1),
        _make_sig_bytes(0, SECP256K1_HALF_N),
        _make_sig_bytes(SECP256K1_N, 1),
        _make_sig_bytes(SECP256K1_N, SECP256K1_HALF_N),
        _make_sig_bytes(1, 0),
        _make_sig_bytes(1, SECP256K1_HALF_N + 1),
        _make_sig_bytes(1, SECP256K1_N - 1),
        _make_sig_bytes(1, SECP256K1_N),
    ]

    for mod in (scripts_mod, agievm_mod, package_mod):
        for sig in valid_cases:
            assert mod.is_low_s(sig) is True, f"{mod.__name__}.is_low_s rejeitou assinatura válida"
        for sig in invalid_cases:
            assert mod.is_low_s(sig) is False, (
                f"{mod.__name__}.is_low_s aceitou assinatura inválida"
            )

    out_of_range_r_and_s = [
        _make_sig_bytes(0, 1),
        _make_sig_bytes(SECP256K1_N, 1),
        _make_sig_bytes(1, 0),
        _make_sig_bytes(1, SECP256K1_N),
    ]
    for sig in out_of_range_r_and_s:
        with pytest.raises(ValueError):
            agievm_mod.normalize_low_s(sig)
        with pytest.raises(ValueError):
            package_mod.normalize_low_s(sig)


def test_canonical_rejection_codes_parity(
    relayer_modules: tuple[ModuleType, ModuleType, ModuleType],
) -> None:
    scripts_mod, agievm_mod, package_mod = relayer_modules

    scripts_codes = set(scripts_mod.CANONICAL_REJECTION_CODES)
    agievm_codes = set(agievm_mod.FAIL_CLOSED_REJECTION_CODES)
    package_codes = set(package_mod.CANONICAL_REJECTION_CODES)

    assert "REJECTED_GMP_INACTIVE" not in scripts_codes
    assert not hasattr(scripts_mod, "REJECTED_GMP_INACTIVE")

    for name, codes in (
        ("scripts/anchor_relayer.py", scripts_codes),
        ("scripts/agievm/anchor_relayer.py", agievm_codes),
        ("packages/arkhe-juno-relayer", package_codes),
    ):
        missing = REQUIRED_SHARED_REJECTION_CODES - codes
        assert not missing, f"{name} está sem os códigos canônicos: {sorted(missing)}"

    assert agievm_mod.classify_fail_closed_rejection("REJECTED_DUPLICATE_RECEIPT: dup") == (
        "REJECTED_DUPLICATE_RECEIPT"
    )
    assert agievm_mod.classify_fail_closed_rejection("REJECTED_AXELAR_NOT_CONFIGURED: missing") == (
        "REJECTED_AXELAR_NOT_CONFIGURED"
    )
    assert package_mod._extract_rejection_code("REJECTED_AXELAR_NOT_CONFIGURED: missing") == (
        "REJECTED_AXELAR_NOT_CONFIGURED"
    )


def test_axelar_trust_declaration_v1_acceptance_parity(
    relayer_modules: tuple[ModuleType, ModuleType, ModuleType],
    tmp_path: Path,
) -> None:
    scripts_mod, _, package_mod = relayer_modules

    manifests: list[dict[str, Any]] = [copy.deepcopy(CANONICAL_AXELAR_TRUST_DECLARATION_V1)]
    if SIBLING_ARKHE_CHAIN_MANIFEST.is_file():
        sibling_manifest = json.loads(SIBLING_ARKHE_CHAIN_MANIFEST.read_text(encoding="utf-8"))
        assert sibling_manifest == CANONICAL_AXELAR_TRUST_DECLARATION_V1
        manifests.append(sibling_manifest)

    for idx, manifest in enumerate(manifests):
        scripts_result = scripts_mod.validate_trust_declaration(manifest)
        assert scripts_result.valid is True, (
            f"scripts.validate_trust_declaration rejeitou v1.json: {scripts_result.details}"
        )

        manifest_file = tmp_path / f"axelar-trust-declaration-{idx}.v1.json"
        manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
        assert scripts_mod.main(["--validate-axelar-manifest", str(manifest_file)]) == 0

        result = package_mod.validate_trust_declaration(manifest)
        assert result.valid is True, (
            f"validate_trust_declaration rejeitou v1.json: {result.details}"
        )

    bad_cw_hooks = copy.deepcopy(CANONICAL_AXELAR_TRUST_DECLARATION_V1)
    bad_cw_hooks["cw_hooks_enabled"] = True
    res_hooks = package_mod.validate_trust_declaration(bad_cw_hooks)
    assert res_hooks.valid is False
    assert res_hooks.reason_code == package_mod.REJECTED_INVALID_TRUST_DECLARATION

    bad_limit = copy.deepcopy(CANONICAL_AXELAR_TRUST_DECLARATION_V1)
    bad_limit["target_network"]["feepay_wallet_limit"] = 999
    assert scripts_mod.validate_trust_declaration(bad_limit).valid is False
    assert package_mod.validate_trust_declaration(bad_limit).valid is False


def test_feepay_limits_and_cryptography_dependency_declared(
    relayer_modules: tuple[ModuleType, ModuleType, ModuleType],
) -> None:
    scripts_mod, agievm_mod, package_mod = relayer_modules

    assert scripts_mod.DEFAULT_FEEPAY_WALLET_LIMIT == 100
    assert agievm_mod.FEEPAY_ZERO_FEE == "0ujuno"
    assert package_mod.DEFAULT_FEEPAY_WALLET_LIMIT == 100
    assert package_mod.DEFAULT_FEEPAY_ZERO_FEE == "0ujuno"

    pyproject = tomllib.loads(PACKAGE_PYPROJECT_PATH.read_text(encoding="utf-8"))
    deps = pyproject.get("project", {}).get("dependencies", [])
    assert any(dep.strip().lower().startswith("cryptography") for dep in deps), (
        "packages/arkhe-juno-relayer/pyproject.toml deve declarar a dependência cryptography"
    )
