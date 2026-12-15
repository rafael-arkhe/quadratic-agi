"""Cliente MCP ativo de descoberta de skills na Juno mainnet (`juno-1`, `codeId 5145`)
e verificação fail-closed de pin on-chain via ABI exportada do `AegisPolicyRegistry`.

Este módulo não duplica contratos Solidity: consome exclusivamente o artefato JSON
determinístico `AegisPolicyRegistry.json` exportado pelo `arkhe-chain` e realiza
descoberta CosmWasm no `skill-registry` da rede `juno-1` (`codeId 5145`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

JUNO_MAINNET_CHAIN_ID = "juno-1"
JUNO_SKILL_REGISTRY_CODE_ID = 5145
DEFAULT_JUNO_LCD_URL = "https://rest.cosmos.directory/juno"
DEFAULT_HTTP_TIMEOUT_SECS = 10.0

_KECCAK_ROUND_CONSTANTS: tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_KECCAK_ROTATION_OFFSETS: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_ROUND_CONSTANTS:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _KECCAK_ROTATION_OFFSETS[x][y]
                )

        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    ((~b[((x + 1) % 5) + 5 * y]) & _MASK64) & b[((x + 2) % 5) + 5 * y]
                )

        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Calcula o resumo Keccak-256 original compatível com EVM/Solidity (`keccak256`)."""
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes | str) -> str:
    """Retorna o resumo Keccak-256 com prefixo `0x`."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return "0x" + keccak256(raw).hex()


REASON_CODE_APPROVED = keccak256_hex("APPROVED")
REASON_CODE_UNPINNED_SKILL = keccak256_hex("REJECTED_UNPINNED_SKILL")
REASON_CODE_REVOKED_SKILL = keccak256_hex("REJECTED_REVOKED_SKILL")
REASON_CODE_SKILL_HASH_MISMATCH = keccak256_hex("REJECTED_SKILL_HASH_MISMATCH")

REASON_CODE_NAMES: Mapping[str, str] = {
    REASON_CODE_APPROVED: "APPROVED",
    REASON_CODE_UNPINNED_SKILL: "REJECTED_UNPINNED_SKILL",
    REASON_CODE_REVOKED_SKILL: "REJECTED_REVOKED_SKILL",
    REASON_CODE_SKILL_HASH_MISMATCH: "REJECTED_SKILL_HASH_MISMATCH",
}


class McpDiscoveryError(RuntimeError):
    """Erro fail-closed de descoberta Juno, ABI ou verificação on-chain de skills."""


def _normalize_bytes32(value: str | bytes, field_name: str) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 32:
            raise McpDiscoveryError(
                f"{field_name} deve ter exatamente 32 bytes, obtido {len(raw)}."
            )
        return "0x" + raw.hex()
    if not isinstance(value, str):
        raise McpDiscoveryError(f"{field_name} deve ser string hexadecimal ou bytes.")
    cleaned = value.strip().lower()
    cleaned = cleaned.removeprefix("0x")
    if len(cleaned) != 64:
        raise McpDiscoveryError(
            f"{field_name} hexadecimal deve ter 64 dígitos, obtido {len(cleaned)}."
        )
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise McpDiscoveryError(f"{field_name} contém hexadecimal inválido: {exc}") from exc
    return "0x" + cleaned


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def compute_skill_id(
    name: str,
    *,
    chain_id: str = JUNO_MAINNET_CHAIN_ID,
    code_id: int = JUNO_SKILL_REGISTRY_CODE_ID,
    contract_address: str = "",
) -> str:
    """Calcula `skillId` determinístico (`bytes32`) para um skill descoberto no Juno."""
    normalized_name = name.strip()
    if not normalized_name:
        raise McpDiscoveryError("Nome do skill não pode ser vazio.")
    if contract_address.strip():
        preimage = f"{chain_id}:{code_id}:{contract_address.strip()}:{normalized_name}"
    else:
        preimage = f"{chain_id}:{code_id}:{normalized_name}"
    return keccak256_hex(preimage)


def compute_skill_hash(manifest: Mapping[str, Any] | str | bytes) -> str:
    """Calcula `skillHash` determinístico (`bytes32` SHA-256) sobre o manifesto canônico do skill."""
    if isinstance(manifest, (bytes, bytearray)):
        payload = bytes(manifest)
    elif isinstance(manifest, str):
        payload = manifest.encode("utf-8")
    elif isinstance(manifest, Mapping):
        payload = _canonical_json_bytes(dict(manifest))
    else:
        raise McpDiscoveryError("Manifesto de skill deve ser Mapping, str ou bytes.")
    return "0x" + hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class DiscoveredSkill:
    """Registro normalizado de um skill descoberto no `skill-registry` da Juno (`codeId 5145`)."""

    chain_id: str
    code_id: int
    contract_address: str
    name: str
    version: str
    manifest_uri: str
    publisher: str
    skill_id: str
    skill_hash: str
    raw_manifest: Mapping[str, Any]


@dataclass(frozen=True)
class SkillPinStatus:
    """Resultado decodificado de `AegisPolicyRegistry.verifySkill(bytes32,bytes32)`."""

    allowed: bool
    reason_code: str
    reason_name: str
    skill_id: str
    skill_hash: str
    registry_address: str


class AegisPolicyRegistryAbi:
    """Carregador e codificador determinístico para a ABI exportada `AegisPolicyRegistry.json`."""

    def __init__(self, payload: Mapping[str, Any]) -> None:
        if payload.get("contract") != "AegisPolicyRegistry":
            raise McpDiscoveryError(
                f"ABI incompatível: esperado contrato 'AegisPolicyRegistry', obtido {payload.get('contract')!r}."
            )
        abi = payload.get("abi")
        if not isinstance(abi, list) or not abi:
            raise McpDiscoveryError("Campo 'abi' ausente ou vazio em AegisPolicyRegistry.json.")

        expected_sha256 = payload.get("abi_sha256")
        if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
            raise McpDiscoveryError("Campo 'abi_sha256' inválido em AegisPolicyRegistry.json.")
        computed_sha256 = hashlib.sha256(
            json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).hexdigest()
        if computed_sha256 != expected_sha256:
            raise McpDiscoveryError(
                f"Falha de integridade em AegisPolicyRegistry.json: esperado {expected_sha256}, obtido {computed_sha256}."
            )

        schema_version = str(payload.get("schema_version", ""))
        if schema_version != "agievm-abi-v1":
            raise McpDiscoveryError(
                f"schema_version incompatível em AegisPolicyRegistry.json: esperado 'agievm-abi-v1', obtido {schema_version!r}."
            )
        self.schema_version = schema_version
        self.abi_sha256 = expected_sha256
        self.abi = abi
        self._verify_skill_entry = self._find_function(
            "verifySkill",
            expected_inputs=("bytes32", "bytes32"),
            expected_outputs=("bool", "bytes32"),
        )
        self.verify_skill_selector = "0x" + keccak256(b"verifySkill(bytes32,bytes32)")[:4].hex()

    @classmethod
    def from_file(cls, abi_path: str | Path) -> AegisPolicyRegistryAbi:
        path = Path(abi_path)
        if not path.is_file():
            raise McpDiscoveryError(f"Arquivo ABI não encontrado: {path}")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise McpDiscoveryError(f"Falha ao ler ABI JSON '{path}': {exc}") from exc
        if not isinstance(payload, Mapping):
            raise McpDiscoveryError(f"Conteúdo de '{path}' não é um objeto JSON.")
        return cls(payload)

    def _find_function(
        self,
        name: str,
        *,
        expected_inputs: tuple[str, ...],
        expected_outputs: tuple[str, ...],
    ) -> Mapping[str, Any]:
        for entry in self.abi:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("type") != "function" or entry.get("name") != name:
                continue
            inputs = tuple(str(item.get("type", "")) for item in entry.get("inputs", []))
            outputs = tuple(str(item.get("type", "")) for item in entry.get("outputs", []))
            if inputs == expected_inputs and outputs == expected_outputs:
                return entry
        raise McpDiscoveryError(
            f"Função ABI '{name}({','.join(expected_inputs)}) -> ({','.join(expected_outputs)})' ausente em AegisPolicyRegistry.json."
        )

    def has_function(self, name: str) -> bool:
        return any(
            isinstance(entry, Mapping)
            and entry.get("type") == "function"
            and entry.get("name") == name
            for entry in self.abi
        )

    def encode_verify_skill(self, skill_id: str | bytes, skill_hash: str | bytes) -> str:
        """Codifica calldata ABI para `verifySkill(bytes32,bytes32)`."""
        norm_id = _normalize_bytes32(skill_id, "skill_id")[2:]
        norm_hash = _normalize_bytes32(skill_hash, "skill_hash")[2:]
        return f"{self.verify_skill_selector}{norm_id}{norm_hash}"

    def decode_verify_skill_result(
        self,
        raw_hex: str,
        *,
        skill_id: str,
        skill_hash: str,
        registry_address: str,
    ) -> SkillPinStatus:
        """Decodifica o retorno ABI `(bool allowed, bytes32 reasonCode)` de `verifySkill`."""
        if not isinstance(raw_hex, str):
            raise McpDiscoveryError("Retorno de eth_call deve ser string hexadecimal.")
        cleaned = raw_hex.strip().lower()
        cleaned = cleaned.removeprefix("0x")
        if len(cleaned) != 128:
            raise McpDiscoveryError(
                f"Retorno ABI inválido para verifySkill: esperado 64 bytes (128 hex), obtido {len(cleaned)}."
            )
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise McpDiscoveryError(f"Retorno hexadecimal inválido de verifySkill: {exc}") from exc

        allowed_word = int.from_bytes(raw[:32], "big")
        if allowed_word not in (0, 1):
            raise McpDiscoveryError(f"Valor booleano ABI inválido em verifySkill: {allowed_word}")
        allowed = allowed_word == 1
        reason_code = "0x" + raw[32:64].hex()
        reason_name = REASON_CODE_NAMES.get(reason_code, "UNKNOWN_REASON_CODE")
        if allowed and reason_code != REASON_CODE_APPROVED:
            # Defesa em profundidade fail-closed: aprovação exige reasonCode canônico APPROVED.
            allowed = False
        return SkillPinStatus(
            allowed=allowed,
            reason_code=reason_code,
            reason_name=reason_name,
            skill_id=_normalize_bytes32(skill_id, "skill_id"),
            skill_hash=_normalize_bytes32(skill_hash, "skill_hash"),
            registry_address=registry_address,
        )


HttpGetFn = Callable[[str, float], Mapping[str, Any]]
JsonRpcFn = Callable[[str, str, list[Any], float], Any]


def _default_http_get_json(url: str, timeout: float) -> Mapping[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise McpDiscoveryError(f"Falha ao consultar endpoint HTTP '{url}': {exc}") from exc
    if not isinstance(data, Mapping):
        raise McpDiscoveryError(f"Resposta HTTP de '{url}' não é um objeto JSON.")
    return data


def _default_json_rpc_call(rpc_url: str, method: str, params: list[Any], timeout: float) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise McpDiscoveryError(
            f"Falha na chamada JSON-RPC '{method}' em '{rpc_url}': {exc}"
        ) from exc
    if not isinstance(body, Mapping):
        raise McpDiscoveryError(f"Resposta JSON-RPC inválida de '{rpc_url}'.")
    if "error" in body and body["error"] is not None:
        raise McpDiscoveryError(f"Erro JSON-RPC em '{method}': {body['error']}")
    if "result" not in body:
        raise McpDiscoveryError(f"Resposta JSON-RPC sem campo 'result' para '{method}'.")
    return body["result"]


class JunoSkillRegistryClient:
    """Cliente CosmWasm REST/LCD para descoberta de skills na Juno mainnet (`juno-1`, `codeId 5145`)."""

    def __init__(
        self,
        *,
        lcd_url: str = DEFAULT_JUNO_LCD_URL,
        chain_id: str = JUNO_MAINNET_CHAIN_ID,
        code_id: int = JUNO_SKILL_REGISTRY_CODE_ID,
        timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
        http_get: HttpGetFn | None = None,
    ) -> None:
        if chain_id != JUNO_MAINNET_CHAIN_ID:
            raise McpDiscoveryError(
                f"Chain ID inválido: esperado '{JUNO_MAINNET_CHAIN_ID}', obtido '{chain_id}'."
            )
        if code_id != JUNO_SKILL_REGISTRY_CODE_ID:
            raise McpDiscoveryError(
                f"codeId inválido: esperado {JUNO_SKILL_REGISTRY_CODE_ID}, obtido {code_id}."
            )
        self.lcd_url = lcd_url.rstrip("/")
        self.chain_id = chain_id
        self.code_id = code_id
        self.timeout_secs = timeout_secs
        self._http_get = http_get or _default_http_get_json

    def list_registry_contracts(self) -> list[str]:
        """Lista os endereços de contratos instanciados a partir do `codeId 5145` em `juno-1`."""
        url = f"{self.lcd_url}/cosmwasm/wasm/v1/code/{self.code_id}/contracts"
        payload = self._http_get(url, self.timeout_secs)
        contracts = payload.get("contracts")
        if not isinstance(contracts, list):
            raise McpDiscoveryError(
                f"Resposta CosmWasm sem lista 'contracts' para codeId {self.code_id}."
            )
        return [str(addr).strip() for addr in contracts if str(addr).strip()]

    def query_smart(self, contract_address: str, query_msg: Mapping[str, Any]) -> Mapping[str, Any]:
        """Executa uma smart query CosmWasm codificada em Base64."""
        addr = contract_address.strip()
        if not addr:
            raise McpDiscoveryError("Endereço do contrato skill-registry não pode ser vazio.")
        encoded_msg = base64.b64encode(_canonical_json_bytes(dict(query_msg))).decode("ascii")
        quoted_msg = urllib.parse.quote(encoded_msg, safe="")
        url = f"{self.lcd_url}/cosmwasm/wasm/v1/contract/{addr}/smart/{quoted_msg}"
        payload = self._http_get(url, self.timeout_secs)
        data = payload.get("data")
        if not isinstance(data, Mapping):
            raise McpDiscoveryError(
                f"Smart query CosmWasm em '{addr}' retornou campo 'data' inválido."
            )
        return data

    def discover_skills(
        self,
        *,
        contract_address: str | None = None,
        limit: int = 50,
    ) -> list[DiscoveredSkill]:
        """Descobre skills publicados no `skill-registry` (`codeId 5145`) na rede `juno-1`."""
        contracts = [contract_address] if contract_address else self.list_registry_contracts()
        discovered: list[DiscoveredSkill] = []
        for addr in contracts:
            data = self.query_smart(addr, {"list_skills": {"limit": int(limit)}})
            raw_items = data.get("skills", [])
            if not isinstance(raw_items, list):
                raise McpDiscoveryError(f"Campo 'skills' inválido no contrato '{addr}'.")
            for item in raw_items:
                if not isinstance(item, Mapping):
                    continue
                discovered.append(self._normalize_skill(addr, item))
        return discovered

    def fetch_skill_manifest(
        self,
        contract_address: str,
        skill_name: str,
    ) -> DiscoveredSkill:
        """Consulta o manifesto de um skill específico pelo nome no contrato `skill-registry`."""
        name = skill_name.strip()
        if not name:
            raise McpDiscoveryError("Nome do skill não pode ser vazio.")
        data = self.query_smart(contract_address, {"get_skill": {"name": name}})
        skill_payload = data.get("skill", data)
        if not isinstance(skill_payload, Mapping):
            raise McpDiscoveryError(
                f"Manifesto inválido para skill '{name}' em '{contract_address}'."
            )
        return self._normalize_skill(contract_address, skill_payload)

    def _normalize_skill(self, contract_address: str, item: Mapping[str, Any]) -> DiscoveredSkill:
        name = str(item.get("name", "")).strip()
        if not name:
            raise McpDiscoveryError("Registro de skill sem campo 'name'.")
        version = str(item.get("version", "0.0.0")).strip()
        manifest_uri = str(item.get("manifest_uri", item.get("uri", ""))).strip()
        publisher = str(item.get("publisher", item.get("owner", ""))).strip()
        explicit_hash = item.get("skill_hash") or item.get("sha256")
        if isinstance(explicit_hash, str) and explicit_hash.strip():
            skill_hash = _normalize_bytes32(explicit_hash, "skill_hash")
        else:
            skill_hash = compute_skill_hash(item)
        skill_id = compute_skill_id(
            name,
            chain_id=self.chain_id,
            code_id=self.code_id,
            contract_address=contract_address,
        )
        return DiscoveredSkill(
            chain_id=self.chain_id,
            code_id=self.code_id,
            contract_address=contract_address,
            name=name,
            version=version,
            manifest_uri=manifest_uri,
            publisher=publisher,
            skill_id=skill_id,
            skill_hash=skill_hash,
            raw_manifest=dict(item),
        )


class AegisSkillPinVerifier:
    """Verificador on-chain de pin de skills via `eth_call` usando a ABI `AegisPolicyRegistry.json`."""

    def __init__(
        self,
        *,
        abi: AegisPolicyRegistryAbi,
        registry_address: str,
        evm_rpc_url: str,
        timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
        rpc_call: JsonRpcFn | None = None,
    ) -> None:
        addr = registry_address.strip()
        if not addr.startswith("0x") or len(addr) != 42:
            raise McpDiscoveryError(f"Endereço EVM inválido para AegisPolicyRegistry: {addr!r}")
        self.abi = abi
        self.registry_address = addr
        self.evm_rpc_url = evm_rpc_url
        self.timeout_secs = timeout_secs
        self._rpc_call = rpc_call or _default_json_rpc_call

    def verify_skill(self, skill_id: str | bytes, skill_hash: str | bytes) -> SkillPinStatus:
        """Executa `eth_call` para `AegisPolicyRegistry.verifySkill(skillId, skillHash)`."""
        norm_id = _normalize_bytes32(skill_id, "skill_id")
        norm_hash = _normalize_bytes32(skill_hash, "skill_hash")
        calldata = self.abi.encode_verify_skill(norm_id, norm_hash)
        try:
            result = self._rpc_call(
                self.evm_rpc_url,
                "eth_call",
                [{"to": self.registry_address, "data": calldata}, "latest"],
                self.timeout_secs,
            )
        except McpDiscoveryError:
            raise
        except Exception as exc:
            raise McpDiscoveryError(
                f"Falha fail-closed na chamada RPC eth_call para '{self.registry_address}': {exc}"
            ) from exc
        return self.abi.decode_verify_skill_result(
            str(result),
            skill_id=norm_id,
            skill_hash=norm_hash,
            registry_address=self.registry_address,
        )


class SkillDiscoveryMcpClient:
    """Cliente MCP ativo que integra descoberta Juno (`juno-1`, `codeId 5145`) e verificação no `AegisPolicyRegistry`."""

    def __init__(
        self,
        *,
        juno_client: JunoSkillRegistryClient,
        pin_verifier: AegisSkillPinVerifier,
    ) -> None:
        self.juno_client = juno_client
        self.pin_verifier = pin_verifier

    @classmethod
    def from_abi_path(
        cls,
        *,
        abi_path: str | Path,
        registry_address: str,
        evm_rpc_url: str,
        juno_lcd_url: str = DEFAULT_JUNO_LCD_URL,
        http_get: HttpGetFn | None = None,
        rpc_call: JsonRpcFn | None = None,
    ) -> SkillDiscoveryMcpClient:
        abi = AegisPolicyRegistryAbi.from_file(abi_path)
        juno_client = JunoSkillRegistryClient(lcd_url=juno_lcd_url, http_get=http_get)
        pin_verifier = AegisSkillPinVerifier(
            abi=abi,
            registry_address=registry_address,
            evm_rpc_url=evm_rpc_url,
            rpc_call=rpc_call,
        )
        return cls(juno_client=juno_client, pin_verifier=pin_verifier)

    def discover_and_verify(
        self,
        *,
        contract_address: str | None = None,
        limit: int = 50,
    ) -> list[tuple[DiscoveredSkill, SkillPinStatus]]:
        """Descobre skills no `juno-1` `codeId 5145` e consulta o status de pin on-chain para cada um."""
        skills = self.juno_client.discover_skills(contract_address=contract_address, limit=limit)
        return [
            (skill, self.pin_verifier.verify_skill(skill.skill_id, skill.skill_hash))
            for skill in skills
        ]

    def list_mcp_tools(self) -> list[dict[str, Any]]:
        """Retorna os descritores de ferramentas MCP expostas pelo cliente de descoberta."""
        return [
            {
                "name": "discover_juno_skills",
                "description": "Descobre skills no skill-registry da Juno mainnet (juno-1, codeId 5145) e verifica o pin no AegisPolicyRegistry.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "contract_address": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                    },
                },
            },
            {
                "name": "verify_skill_pin",
                "description": "Verifica em modo fail-closed (skillId, skillHash) contra AegisPolicyRegistry.verifySkill.",
                "inputSchema": {
                    "type": "object",
                    "required": ["skill_id", "skill_hash"],
                    "properties": {
                        "skill_id": {"type": "string"},
                        "skill_hash": {"type": "string"},
                    },
                },
            },
        ]

    def handle_mcp_request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Processa uma requisição MCP JSON-RPC 2.0 (`tools/list` ou `tools/call`)."""
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        if not isinstance(params, Mapping):
            raise McpDiscoveryError("Campo 'params' MCP deve ser um objeto.")

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_mcp_tools()}}

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, Mapping):
                raise McpDiscoveryError("Campo 'arguments' MCP deve ser um objeto.")

            if tool_name == "discover_juno_skills":
                results = self.discover_and_verify(
                    contract_address=arguments.get("contract_address"),
                    limit=int(arguments.get("limit", 50)),
                )
                serialized = [
                    {
                        "chain_id": skill.chain_id,
                        "code_id": skill.code_id,
                        "contract_address": skill.contract_address,
                        "name": skill.name,
                        "version": skill.version,
                        "manifest_uri": skill.manifest_uri,
                        "publisher": skill.publisher,
                        "skill_id": skill.skill_id,
                        "skill_hash": skill.skill_hash,
                        "pin_status": {
                            "allowed": status.allowed,
                            "reason_code": status.reason_code,
                            "reason_name": status.reason_name,
                            "registry_address": status.registry_address,
                        },
                    }
                    for skill, status in results
                ]
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(serialized, sort_keys=True)}
                        ],
                        "skills": serialized,
                    },
                }

            if tool_name == "verify_skill_pin":
                status = self.pin_verifier.verify_skill(
                    arguments["skill_id"],
                    arguments["skill_hash"],
                )
                payload = {
                    "allowed": status.allowed,
                    "reason_code": status.reason_code,
                    "reason_name": status.reason_name,
                    "skill_id": status.skill_id,
                    "skill_hash": status.skill_hash,
                    "registry_address": status.registry_address,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                        "pin_status": payload,
                    },
                }

            raise McpDiscoveryError(f"Ferramenta MCP desconhecida: {tool_name!r}")

        raise McpDiscoveryError(f"Método MCP não suportado: {method!r}")


def resolve_default_abi_path(env: Mapping[str, str] | None = None) -> Path | None:
    """Resolve o caminho de `AegisPolicyRegistry.json` via `AEGIS_POLICY_REGISTRY_ABI_PATH`."""
    source = env if env is not None else os.environ
    raw = source.get("AEGIS_POLICY_REGISTRY_ABI_PATH", "").strip()
    if raw:
        return Path(raw)
    return None
