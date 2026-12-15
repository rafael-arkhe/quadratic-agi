"""Testes unitários e de integração do cliente MCP Juno (`juno-1`, `codeId 5145`) e verificação de ABI `AegisPolicyRegistry`."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from quadratic_agi.juno_skill_mcp import (
    JUNO_MAINNET_CHAIN_ID,
    JUNO_SKILL_REGISTRY_CODE_ID,
    REASON_CODE_NAME_TO_HASH,
    JunoSkillMcpClient,
    JunoSkillMcpError,
    compute_skill_hash,
    compute_skill_id,
    keccak256_hex,
    load_pinned_skill_registry_abi,
)

REGISTRY_ADDR = "0x1111111111111111111111111111111111111111"

# Espelho determinístico mínimo da ABI `PinnedSkillRegistry.json` exportada por `arkhe-chain/contracts/agievm/scripts/export_abis.py`.
_MINIMAL_PINNED_SKILL_REGISTRY_ABI: list[dict[str, Any]] = [
    {
        "inputs": [
            {"internalType": "bytes32", "name": "skillId", "type": "bytes32"},
            {"internalType": "bytes32", "name": "skillHash", "type": "bytes32"},
        ],
        "name": "verifySkill",
        "outputs": [
            {"internalType": "bool", "name": "allowed", "type": "bool"},
            {"internalType": "bytes32", "name": "reasonCode", "type": "bytes32"},
        ],
        "stateMutability": "view",
        "type": "function",
    }
]


def _make_abi_artifact(
    abi: list[dict[str, Any]] | None = None,
    *,
    contract: str = "AegisPolicyRegistry",
) -> dict[str, Any]:
    entries = _MINIMAL_PINNED_SKILL_REGISTRY_ABI if abi is None else abi
    canonical = json.dumps(entries, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return {
        "schema_version": "agievm-abi-v1",
        "contract": contract,
        "solc_version": "0.8.28",
        "evm_version": "cancun",
        "abi_sha256": hashlib.sha256(canonical).hexdigest(),
        "abi": entries,
    }


def _encode_verify_skill_return(allowed: bool, reason_code: str) -> str:
    word0 = (1 if allowed else 0).to_bytes(32, "big").hex()
    word1 = REASON_CODE_NAME_TO_HASH[reason_code][2:]
    return "0x" + word0 + word1


class FakeMcpTransport:
    """Transporte MCP em memória para testes determinísticos de descoberta em `juno-1` (`codeId 5145`)."""

    def __init__(self, response: Mapping[str, Any]) -> None:
        self.response = dict(response)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls.append((tool_name, dict(arguments)))
        return self.response


class FakePinnedSkillRegistryRpc:
    """Simula chamadas `eth_call` a `PinnedSkillRegistry.verifySkill(bytes32,bytes32)`."""

    def __init__(
        self,
        *,
        pinned: Mapping[str, str] | None = None,
        revoked: set[str] | None = None,
        raise_on_call: bool = False,
        raw_override: str | None = None,
    ) -> None:
        self.pinned = {k.lower(): v.lower() for k, v in (pinned or {}).items()}
        self.revoked = {k.lower() for k in (revoked or set())}
        self.raise_on_call = raise_on_call
        self.raw_override = raw_override
        self.calls: list[tuple[str, str]] = []

    def eth_call(self, to: str, data: str) -> str:
        self.calls.append((to, data))
        if self.raise_on_call:
            raise RuntimeError("RPC_UNAVAILABLE")
        if self.raw_override is not None:
            return self.raw_override

        assert data.startswith("0x373d8e40"), f"Seletor inesperado para verifySkill: {data[:10]}"
        assert len(data) == 10 + 128
        skill_id = "0x" + data[10 : 10 + 64].lower()
        skill_hash = "0x" + data[10 + 64 : 10 + 128].lower()

        if skill_id in self.revoked:
            return _encode_verify_skill_return(False, "REJECTED_REVOKED_SKILL")
        if skill_id not in self.pinned:
            return _encode_verify_skill_return(False, "REJECTED_UNPINNED_SKILL")
        if self.pinned[skill_id] != skill_hash:
            return _encode_verify_skill_return(False, "REJECTED_SKILL_HASH_MISMATCH")
        return _encode_verify_skill_return(True, "APPROVED")


def test_keccak256_and_reason_codes_match_solidity_constants() -> None:
    """Valida compatibilidade exata com `cast keccak` e `ReasonCodes.sol`."""
    assert (
        keccak256_hex(b"APPROVED")
        == "0xe321069d1ac41cdfb1421ffa231cd2dc5e3a334703a998a5f84566b6fbf3f7bd"
    )
    assert (
        keccak256_hex(b"REJECTED_UNPINNED_SKILL")
        == "0x46db515ce41727c295d46446ef0906b6ee640c7673dd75e80e2bbe316a127590"
    )
    assert (
        keccak256_hex(b"REJECTED_REVOKED_SKILL")
        == "0xa74fa38c199db76dc49dbe9483dce19c70ae0a893262dbffb5e589ebe5a60e27"
    )
    assert (
        keccak256_hex(b"REJECTED_SKILL_HASH_MISMATCH")
        == "0x21cff45f76218c1e62d67be13aaa22bdf321919a31fd4b1c47b0350eb47ddbcd"
    )


def test_load_pinned_skill_registry_abi_validates_integrity_and_real_export(tmp_path: Path) -> None:
    """Valida carregamento determinístico da ABI, seletor `0x373d8e40` e rejeição de adulteração."""
    abi_file = tmp_path / "AegisPolicyRegistry.json"
    abi_file.write_text(json.dumps(_make_abi_artifact()), encoding="utf-8")

    loaded = load_pinned_skill_registry_abi(abi_file)
    assert loaded.contract == "AegisPolicyRegistry"
    assert loaded.verify_skill_selector == "0x373d8e40"

    # Nome de contrato incompatível deve falhar fechado.
    with pytest.raises(JunoSkillMcpError, match="Contrato ABI incompatível"):
        load_pinned_skill_registry_abi(_make_abi_artifact(contract="PinnedSkillRegistry"))

    # Adulteração de `abi_sha256` deve falhar fechado.
    tampered = _make_abi_artifact()
    tampered["abi_sha256"] = "0" * 64
    with pytest.raises(JunoSkillMcpError, match="Integridade de ABI violada"):
        load_pinned_skill_registry_abi(tampered)

    # Valida a fixture canônica de `AegisPolicyRegistry.json` do pacote.
    fixture_abi = Path(__file__).resolve().parent / "fixtures" / "AegisPolicyRegistry.json"
    fixture_loaded = load_pinned_skill_registry_abi(fixture_abi)
    assert fixture_loaded.contract == "AegisPolicyRegistry"
    assert fixture_loaded.verify_skill_selector == "0x373d8e40"

    # Quando `arkhe-chain` estiver presente lado a lado no workspace, valida também o JSON real exportado.
    sibling_abi = (
        Path(__file__).resolve().parents[4]
        / "arkhe-chain"
        / "contracts"
        / "agievm"
        / "abi"
        / "AegisPolicyRegistry.json"
    )
    if sibling_abi.is_file():
        real_loaded = load_pinned_skill_registry_abi(sibling_abi)
        assert real_loaded.contract == "AegisPolicyRegistry"
        assert real_loaded.verify_skill_selector == "0x373d8e40"


def test_mcp_client_discovers_juno1_code5145_and_verifies_pinned_unpinned_revoked_and_mismatched() -> (
    None
):
    """Valida descoberta em `juno-1` (`codeId 5145`), cálculo de hash e sinalização de pins on-chain."""
    payload_swap = {"name": "juno.swap.v1", "entrypoint": "execute_swap", "version": 1}
    payload_unpinned = {"name": "juno.oracle.v1", "entrypoint": "query_price", "version": 1}
    payload_revoked = {"name": "juno.legacy.v1", "entrypoint": "deprecated_op", "version": 1}
    payload_mismatch = {"name": "juno.lending.v1", "entrypoint": "borrow_v2", "version": 2}
    payload_upstream_tampered = {"name": "juno.bridge.v1", "entrypoint": "relay", "version": 1}

    swap_id = compute_skill_id("juno.swap.v1")
    swap_hash = compute_skill_hash(payload_swap)
    revoked_id = compute_skill_id("juno.legacy.v1")
    mismatch_id = compute_skill_id("juno.lending.v1")
    pinned_old_hash = compute_skill_hash(
        {"name": "juno.lending.v1", "entrypoint": "borrow_v1", "version": 1}
    )

    mcp_transport = FakeMcpTransport(
        {
            "chain_id": JUNO_MAINNET_CHAIN_ID,
            "code_id": JUNO_SKILL_REGISTRY_CODE_ID,
            "skills": [
                {
                    "name": "juno.swap.v1",
                    "version": "1",
                    "content_uri": "ipfs://bafy-swap-v1",
                    "payload": payload_swap,
                    "skill_hash": swap_hash,
                    "publisher": "juno1publisher0001",
                },
                {
                    "name": "juno.oracle.v1",
                    "version": "1",
                    "content_uri": "ipfs://bafy-oracle-v1",
                    "payload": payload_unpinned,
                },
                {
                    "name": "juno.legacy.v1",
                    "version": "1",
                    "content_uri": "ipfs://bafy-legacy-v1",
                    "payload": payload_revoked,
                },
                {
                    "name": "juno.lending.v1",
                    "version": "2",
                    "content_uri": "ipfs://bafy-lending-v2",
                    "payload": payload_mismatch,
                },
                {
                    "name": "juno.bridge.v1",
                    "version": "1",
                    "content_uri": "ipfs://bafy-bridge-v1",
                    "payload": payload_upstream_tampered,
                    "skill_hash": "0x" + "ff" * 32,
                },
            ],
        }
    )

    evm_rpc = FakePinnedSkillRegistryRpc(
        pinned={
            swap_id: swap_hash,
            mismatch_id: pinned_old_hash,
        },
        revoked={revoked_id},
    )

    client = JunoSkillMcpClient(
        mcp_transport=mcp_transport,
        evm_transport=evm_rpc,
        registry_address=REGISTRY_ADDR,
        abi=_make_abi_artifact(),
    )

    results = client.discover_and_verify_skills(contract_address="juno1skillregistry5145")
    assert len(results) == 5

    # Verifica que a chamada MCP enviou chain_id="juno-1" e code_id=5145.
    assert len(mcp_transport.calls) == 1
    tool_name, args = mcp_transport.calls[0]
    assert tool_name == "juno_query_skill_registry"
    assert args["chain_id"] == "juno-1"
    assert args["code_id"] == 5145
    assert args["contract_address"] == "juno1skillregistry5145"

    by_name = {rec.skill_name: (rec, ver) for rec, ver in results}

    # 1. Skill pinado e íntegro -> APPROVED
    rec_swap, ver_swap = by_name["juno.swap.v1"]
    assert rec_swap.skill_id == swap_id
    assert rec_swap.skill_hash == swap_hash
    assert ver_swap.allowed is True
    assert ver_swap.reason_code == "APPROVED"

    # 2. Skill não pinado -> REJECTED_UNPINNED_SKILL
    _, ver_oracle = by_name["juno.oracle.v1"]
    assert ver_oracle.allowed is False
    assert ver_oracle.reason_code == "REJECTED_UNPINNED_SKILL"

    # 3. Skill revogado -> REJECTED_REVOKED_SKILL
    _, ver_legacy = by_name["juno.legacy.v1"]
    assert ver_legacy.allowed is False
    assert ver_legacy.reason_code == "REJECTED_REVOKED_SKILL"

    # 4. Skill com hash diferente do pin on-chain -> REJECTED_SKILL_HASH_MISMATCH
    _, ver_lending = by_name["juno.lending.v1"]
    assert ver_lending.allowed is False
    assert ver_lending.reason_code == "REJECTED_SKILL_HASH_MISMATCH"

    # 5. Skill cujo hash declarado pelo registro Juno diverge do payload -> REJECTED_SKILL_HASH_MISMATCH
    rec_bridge, ver_bridge = by_name["juno.bridge.v1"]
    assert rec_bridge.has_upstream_hash_mismatch is True
    assert ver_bridge.allowed is False
    assert ver_bridge.reason_code == "REJECTED_SKILL_HASH_MISMATCH"


def test_mcp_client_fails_closed_on_wrong_chain_code_id_or_rpc_failure() -> None:
    """Rejeita respostas MCP fora de `juno-1`/`codeId 5145` e falha fechado em erros RPC."""
    wrong_chain_client = JunoSkillMcpClient(
        mcp_transport=FakeMcpTransport({"chain_id": "uni-6", "code_id": 5145, "skills": []}),
        evm_transport=FakePinnedSkillRegistryRpc(),
        registry_address=REGISTRY_ADDR,
        abi=_make_abi_artifact(),
    )
    with pytest.raises(JunoSkillMcpError, match="chain_id divergente"):
        wrong_chain_client.discover_skills()

    wrong_code_client = JunoSkillMcpClient(
        mcp_transport=FakeMcpTransport({"chain_id": "juno-1", "code_id": 9999, "skills": []}),
        evm_transport=FakePinnedSkillRegistryRpc(),
        registry_address=REGISTRY_ADDR,
        abi=_make_abi_artifact(),
    )
    with pytest.raises(JunoSkillMcpError, match="code_id divergente"):
        wrong_code_client.discover_skills()

    # Erro de transporte RPC falha fechado como REJECTED_UNPINNED_SKILL.
    failing_rpc_client = JunoSkillMcpClient(
        mcp_transport=FakeMcpTransport({"chain_id": "juno-1", "code_id": 5145, "skills": []}),
        evm_transport=FakePinnedSkillRegistryRpc(raise_on_call=True),
        registry_address=REGISTRY_ADDR,
        abi=_make_abi_artifact(),
    )
    ver = failing_rpc_client.verify_skill_pin(
        compute_skill_id("juno.swap.v1"),
        compute_skill_hash("skill-content"),
    )
    assert ver.allowed is False
    assert ver.reason_code == "REJECTED_UNPINNED_SKILL"

    # Retorno malformado do RPC falha fechado.
    malformed_rpc_client = JunoSkillMcpClient(
        mcp_transport=FakeMcpTransport({"chain_id": "juno-1", "code_id": 5145, "skills": []}),
        evm_transport=FakePinnedSkillRegistryRpc(raw_override="0x1234"),
        registry_address=REGISTRY_ADDR,
        abi=_make_abi_artifact(),
    )
    ver_bad = malformed_rpc_client.verify_skill_pin(
        compute_skill_id("juno.swap.v1"),
        compute_skill_hash("skill-content"),
    )
    assert ver_bad.allowed is False
    assert ver_bad.reason_code == "REJECTED_UNPINNED_SKILL"
