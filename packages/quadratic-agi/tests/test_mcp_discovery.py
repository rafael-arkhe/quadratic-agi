"""Testes unitários e de integração do cliente MCP de descoberta Juno (`juno-1`, `codeId 5145`)
e verificação de pin contra a ABI exportada `AegisPolicyRegistry.json`.
"""

from __future__ import annotations

import base64
import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from quadratic_agi.mcp_discovery import (
    JUNO_MAINNET_CHAIN_ID,
    JUNO_SKILL_REGISTRY_CODE_ID,
    REASON_CODE_APPROVED,
    REASON_CODE_REVOKED_SKILL,
    REASON_CODE_SKILL_HASH_MISMATCH,
    REASON_CODE_UNPINNED_SKILL,
    AegisPolicyRegistryAbi,
    JunoSkillRegistryClient,
    McpDiscoveryError,
    SkillDiscoveryMcpClient,
    compute_skill_hash,
    compute_skill_id,
    keccak256_hex,
)

FIXTURE_ABI_PATH = Path(__file__).resolve().parent / "fixtures" / "AegisPolicyRegistry.json"
REGISTRY_ADDR = "0x1111111111111111111111111111111111111111"
JUNO_CONTRACT_ADDR = "juno1skillregistry5145mainnetcontract0000000000000000000000"


def _encode_verify_skill_return(allowed: bool, reason_code_hex: str) -> str:
    allowed_word = f"{1 if allowed else 0:064x}"
    reason_word = reason_code_hex.lower().removeprefix("0x")
    return "0x" + allowed_word + reason_word


def test_keccak256_matches_solidity_reason_codes_and_selector() -> None:
    abi = AegisPolicyRegistryAbi.from_file(FIXTURE_ABI_PATH)
    assert abi.verify_skill_selector == "0x373d8e40"
    assert (
        REASON_CODE_APPROVED == "0xe321069d1ac41cdfb1421ffa231cd2dc5e3a334703a998a5f84566b6fbf3f7bd"
    )
    assert (
        REASON_CODE_UNPINNED_SKILL
        == "0x46db515ce41727c295d46446ef0906b6ee640c7673dd75e80e2bbe316a127590"
    )
    assert (
        REASON_CODE_REVOKED_SKILL
        == "0xa74fa38c199db76dc49dbe9483dce19c70ae0a893262dbffb5e589ebe5a60e27"
    )
    assert (
        REASON_CODE_SKILL_HASH_MISMATCH
        == "0x21cff45f76218c1e62d67be13aaa22bdf321919a31fd4b1c47b0350eb47ddbcd"
    )
    assert keccak256_hex("APPROVED") == REASON_CODE_APPROVED


def test_exported_aegis_policy_registry_abi_integrity_and_functions() -> None:
    abi = AegisPolicyRegistryAbi.from_file(FIXTURE_ABI_PATH)
    assert abi.schema_version == "agievm-abi-v1"
    for fn_name in (
        "pinSkill",
        "revokeSkill",
        "emergencyRevokeSkill",
        "cancelEmergencyRevokeSkill",
        "verifySkill",
        "getSkillPin",
        "governance",
        "relayer",
    ):
        assert abi.has_function(fn_name), f"Função ausente na ABI: {fn_name}"

    # Adulteração de abi_sha256 falha em modo fail-closed.
    payload = json.loads(FIXTURE_ABI_PATH.read_text(encoding="utf-8"))
    payload["abi_sha256"] = "0" * 64
    with pytest.raises(McpDiscoveryError, match="integridade"):
        AegisPolicyRegistryAbi(payload)


def test_juno_mainnet_code_id_5145_discovery_and_mcp_verification() -> None:
    manifest_v1 = {
        "name": "juno.swap.v1",
        "version": "1.2.0",
        "manifest_uri": "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill.json",
        "publisher": "juno1publisher0000000000000000000000000000000",
    }
    manifest_revoked = {
        "name": "juno.oracle.legacy",
        "version": "0.9.0",
        "manifest_uri": "ipfs://bafybeirevokedskillmanifest/skill.json",
        "publisher": "juno1publisher0000000000000000000000000000000",
    }

    expected_id_v1 = compute_skill_id(
        "juno.swap.v1",
        chain_id=JUNO_MAINNET_CHAIN_ID,
        code_id=JUNO_SKILL_REGISTRY_CODE_ID,
        contract_address=JUNO_CONTRACT_ADDR,
    )
    expected_hash_v1 = compute_skill_hash(manifest_v1)
    expected_id_revoked = compute_skill_id(
        "juno.oracle.legacy",
        chain_id=JUNO_MAINNET_CHAIN_ID,
        code_id=JUNO_SKILL_REGISTRY_CODE_ID,
        contract_address=JUNO_CONTRACT_ADDR,
    )
    expected_hash_revoked = compute_skill_hash(manifest_revoked)

    seen_urls: list[str] = []

    def fake_http_get(url: str, timeout: float) -> dict[str, Any]:
        seen_urls.append(url)
        if url.endswith(f"/cosmwasm/wasm/v1/code/{JUNO_SKILL_REGISTRY_CODE_ID}/contracts"):
            return {"contracts": [JUNO_CONTRACT_ADDR]}
        if f"/cosmwasm/wasm/v1/contract/{JUNO_CONTRACT_ADDR}/smart/" in url:
            encoded = url.split("/smart/", 1)[1]
            decoded_query = json.loads(
                base64.b64decode(urllib.parse.unquote(encoded)).decode("utf-8")
            )
            if "list_skills" in decoded_query:
                return {"data": {"skills": [manifest_v1, manifest_revoked]}}
            if decoded_query == {"get_skill": {"name": "juno.swap.v1"}}:
                return {"data": {"skill": manifest_v1}}
        raise AssertionError(f"URL inesperada: {url}")

    abi = AegisPolicyRegistryAbi.from_file(FIXTURE_ABI_PATH)
    calldata_v1 = abi.encode_verify_skill(expected_id_v1, expected_hash_v1)
    calldata_revoked = abi.encode_verify_skill(expected_id_revoked, expected_hash_revoked)
    tampered_hash = "0x" + "ff" * 32
    calldata_mismatch = abi.encode_verify_skill(expected_id_v1, tampered_hash)
    unknown_id = compute_skill_id("juno.unknown.v1", contract_address=JUNO_CONTRACT_ADDR)
    calldata_unpinned = abi.encode_verify_skill(unknown_id, expected_hash_v1)

    def fake_rpc_call(rpc_url: str, method: str, params: list[Any], timeout: float) -> str:
        assert method == "eth_call"
        call_obj = params[0]
        assert call_obj["to"] == REGISTRY_ADDR
        data = call_obj["data"]
        if data == calldata_v1:
            return _encode_verify_skill_return(True, REASON_CODE_APPROVED)
        if data == calldata_revoked:
            return _encode_verify_skill_return(False, REASON_CODE_REVOKED_SKILL)
        if data == calldata_mismatch:
            return _encode_verify_skill_return(False, REASON_CODE_SKILL_HASH_MISMATCH)
        if data == calldata_unpinned:
            return _encode_verify_skill_return(False, REASON_CODE_UNPINNED_SKILL)
        raise AssertionError(f"Calldata inesperado: {data}")

    client = SkillDiscoveryMcpClient.from_abi_path(
        abi_path=FIXTURE_ABI_PATH,
        registry_address=REGISTRY_ADDR,
        evm_rpc_url="http://127.0.0.1:8545",
        juno_lcd_url="https://juno-lcd.local",
        http_get=fake_http_get,
        rpc_call=fake_rpc_call,
    )

    # 1. MCP tools/list expõe ferramentas de descoberta e verificação.
    tools_resp = client.handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = {tool["name"] for tool in tools_resp["result"]["tools"]}
    assert tool_names == {"discover_juno_skills", "verify_skill_pin"}

    # 2. MCP tools/call -> discover_juno_skills consulta juno-1 codeId 5145 e verifica no AegisPolicyRegistry.
    discover_resp = client.handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "discover_juno_skills", "arguments": {"limit": 10}},
        }
    )
    skills = discover_resp["result"]["skills"]
    assert len(skills) == 2
    assert any(
        f"/cosmwasm/wasm/v1/code/{JUNO_SKILL_REGISTRY_CODE_ID}/contracts" in u for u in seen_urls
    )

    assert skills[0]["chain_id"] == "juno-1"
    assert skills[0]["code_id"] == 5145
    assert skills[0]["skill_id"] == expected_id_v1
    assert skills[0]["skill_hash"] == expected_hash_v1
    assert skills[0]["pin_status"]["allowed"] is True
    assert skills[0]["pin_status"]["reason_name"] == "APPROVED"

    assert skills[1]["skill_id"] == expected_id_revoked
    assert skills[1]["pin_status"]["allowed"] is False
    assert skills[1]["pin_status"]["reason_name"] == "REJECTED_REVOKED_SKILL"

    # 3. MCP tools/call -> verify_skill_pin distingue hash divergente e skill não pinado.
    mismatch_resp = client.handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "verify_skill_pin",
                "arguments": {"skill_id": expected_id_v1, "skill_hash": tampered_hash},
            },
        }
    )
    assert mismatch_resp["result"]["pin_status"]["allowed"] is False
    assert mismatch_resp["result"]["pin_status"]["reason_name"] == "REJECTED_SKILL_HASH_MISMATCH"

    unpinned_resp = client.handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "verify_skill_pin",
                "arguments": {"skill_id": unknown_id, "skill_hash": expected_hash_v1},
            },
        }
    )
    assert unpinned_resp["result"]["pin_status"]["allowed"] is False
    assert unpinned_resp["result"]["pin_status"]["reason_name"] == "REJECTED_UNPINNED_SKILL"

    # 4. Consulta direta de manifesto individual.
    single = client.juno_client.fetch_skill_manifest(JUNO_CONTRACT_ADDR, "juno.swap.v1")
    assert single.skill_id == expected_id_v1
    assert single.skill_hash == expected_hash_v1


def test_juno_client_rejects_wrong_chain_id_or_code_id() -> None:
    with pytest.raises(McpDiscoveryError, match="Chain ID"):
        JunoSkillRegistryClient(chain_id="uni-6")

    with pytest.raises(McpDiscoveryError, match="codeId"):
        JunoSkillRegistryClient(code_id=9999)


def test_aegis_policy_registry_abi_rejects_legacy_contract_name_and_loads_sibling_export() -> None:
    """Rejeita contrato legado `PinnedSkillRegistry` e valida o JSON canônico de `arkhe-chain` quando presente."""
    payload = json.loads(FIXTURE_ABI_PATH.read_text(encoding="utf-8"))
    payload["contract"] = "PinnedSkillRegistry"
    with pytest.raises(McpDiscoveryError, match="AegisPolicyRegistry"):
        AegisPolicyRegistryAbi(payload)

    sibling_abi = (
        Path(__file__).resolve().parents[4]
        / "arkhe-chain"
        / "contracts"
        / "agievm"
        / "abi"
        / "AegisPolicyRegistry.json"
    )
    if sibling_abi.is_file():
        real_abi = AegisPolicyRegistryAbi.from_file(sibling_abi)
        assert real_abi.schema_version == "agievm-abi-v1"
        assert real_abi.verify_skill_selector == "0x373d8e40"


def test_pin_verifier_fails_closed_on_rpc_error_malformed_return_and_inconsistent_reason() -> None:
    """Falha fechada em erro RPC, retorno ABI malformado ou `allowed=True` sem `APPROVED`."""
    abi = AegisPolicyRegistryAbi.from_file(FIXTURE_ABI_PATH)
    skill_id = compute_skill_id("juno.swap.v1")
    skill_hash = compute_skill_hash({"name": "juno.swap.v1", "version": 1})

    # 1. Erro de transporte RPC gera McpDiscoveryError fail-closed.
    def failing_rpc(_url: str, _method: str, _params: list[Any], _timeout: float) -> str:
        raise RuntimeError("RPC_UNAVAILABLE")

    client = SkillDiscoveryMcpClient.from_abi_path(
        abi_path=FIXTURE_ABI_PATH,
        registry_address=REGISTRY_ADDR,
        evm_rpc_url="http://127.0.0.1:8545",
        rpc_call=failing_rpc,
    )
    with pytest.raises(McpDiscoveryError, match="RPC_UNAVAILABLE"):
        client.pin_verifier.verify_skill(skill_id, skill_hash)

    # 2. Retorno ABI malformado gera McpDiscoveryError fail-closed.
    with pytest.raises(McpDiscoveryError, match="Retorno ABI inválido"):
        abi.decode_verify_skill_result(
            "0x1234",
            skill_id=skill_id,
            skill_hash=skill_hash,
            registry_address=REGISTRY_ADDR,
        )

    # 3. Defesa em profundidade: allowed=True com reasonCode != APPROVED força allowed=False.
    inconsistent_raw = _encode_verify_skill_return(True, REASON_CODE_REVOKED_SKILL)
    status = abi.decode_verify_skill_result(
        inconsistent_raw,
        skill_id=skill_id,
        skill_hash=skill_hash,
        registry_address=REGISTRY_ADDR,
    )
    assert status.allowed is False
    assert status.reason_name == "REJECTED_REVOKED_SKILL"


def test_package_init_exports_canonical_mcp_discovery_symbols() -> None:
    """Garante que `quadratic_agi.__all__` exporta os símbolos canônicos de `mcp_discovery` sem duplicatas."""
    import quadratic_agi

    assert len(quadratic_agi.__all__) == len(set(quadratic_agi.__all__))
    for symbol in quadratic_agi.__all__:
        assert hasattr(quadratic_agi, symbol), f"Símbolo ausente em quadratic_agi: {symbol}"
    for expected in (
        "AegisPolicyRegistryAbi",
        "AegisSkillPinVerifier",
        "JunoSkillRegistryClient",
        "SkillDiscoveryMcpClient",
        "SkillPinStatus",
        "McpDiscoveryError",
        "keccak256",
        "keccak256_hex",
    ):
        assert expected in quadratic_agi.__all__

