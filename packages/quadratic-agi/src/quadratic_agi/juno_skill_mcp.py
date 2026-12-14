"""Cliente MCP e de descoberta Juno (`juno-1`, `codeId 5145`) com verificação contra `PinnedSkillRegistry`.

Este módulo implementa a fronteira off-chain do Pilar 1 da integração Arkhe–Juno:
- Consulta o registro `skill-registry` (`codeId 5145`) na mainnet Juno (`juno-1`) via MCP.
- Calcula `skillId` (`keccak256`) e `skillHash` (`SHA-256`) canônicos de forma determinística.
- Carrega e valida a integridade SHA-256 da ABI exportada `PinnedSkillRegistry.json` de `arkhe-chain`.
- Codifica chamadas `verifySkill(bytes32,bytes32)` e decodifica veredictos fail-closed
  (`APPROVED`, `REJECTED_UNPINNED_SKILL`, `REJECTED_REVOKED_SKILL`, `REJECTED_SKILL_HASH_MISMATCH`).
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

JUNO_MAINNET_CHAIN_ID = "juno-1"
JUNO_SKILL_REGISTRY_CODE_ID = 5145
JUNO_SKILL_REGISTRY_NAME = "skill-registry"
DEFAULT_MCP_DISCOVERY_TOOL = "juno_query_skill_registry"
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_CONTRACT_NAME = "PinnedSkillRegistry"

# Constantes de rodada Keccak-f[1600] (FIPS 202 / padrão Ethereum Keccak-256 com padding 0x01).
_KECCAK_RC: tuple[int, ...] = (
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

_KECCAK_ROTATIONS: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                state[x + 5 * y] ^= dx

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _KECCAK_ROTATIONS[x][y]
                )

        for x in range(5):
            for y in range(5):
                idx = x + 5 * y
                state[idx] = b[idx] ^ (
                    (~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y]
                )

        state[0] ^= rc


def keccak256_bytes(data: bytes) -> bytes:
    """Calcula o resumo Keccak-256 compatível com EVM/Solidity sem dependências externas."""
    rate = 136  # 1088 bits
    state = [0] * 25

    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)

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


def keccak256_hex(data: bytes) -> str:
    """Retorna o resumo Keccak-256 prefixado com `0x` (66 caracteres)."""
    return "0x" + keccak256_bytes(data).hex()


REASON_CODE_NAMES: tuple[str, ...] = (
    "APPROVED",
    "REJECTED_UNPINNED_SKILL",
    "REJECTED_REVOKED_SKILL",
    "REJECTED_SKILL_HASH_MISMATCH",
)

REASON_CODE_HASH_TO_NAME: dict[str, str] = {
    keccak256_hex(name.encode("utf-8")): name for name in REASON_CODE_NAMES
}

REASON_CODE_NAME_TO_HASH: dict[str, str] = {
    name: digest for digest, name in REASON_CODE_HASH_TO_NAME.items()
}


class JunoSkillMcpError(RuntimeError):
    """Erro fail-closed de descoberta MCP, integridade de ABI ou verificação de pin."""


def normalize_bytes32(value: str) -> str:
    """Normaliza uma string hexadecimal `bytes32` para o formato canônico `0x` + 64 dígitos minúsculos."""
    if not isinstance(value, str):
        raise JunoSkillMcpError(
            f"Valor bytes32 inválido: esperado str, recebido {type(value).__name__}."
        )
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if len(raw) != 64:
        raise JunoSkillMcpError(
            f"Valor bytes32 deve possuir exatamente 64 dígitos hexadecimais: {value!r}"
        )
    try:
        bytes.fromhex(raw)
    except ValueError as exc:
        raise JunoSkillMcpError(f"Valor bytes32 não é hexadecimal válido: {value!r}") from exc
    return "0x" + raw


def canonical_skill_payload_bytes(payload: bytes | str | Mapping[str, Any]) -> bytes:
    """Converte o conteúdo de um skill para bytes UTF-8 canônicos determinísticos."""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    if isinstance(payload, Mapping):
        return json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    raise JunoSkillMcpError(f"Tipo de payload de skill não suportado: {type(payload).__name__}")


def compute_skill_id(skill_name: str) -> str:
    """Calcula o `skillId` canônico `keccak256(bytes(skill_name))` compatível com `PinnedSkillRegistry`."""
    if not isinstance(skill_name, str) or not skill_name.strip():
        raise JunoSkillMcpError("skill_name deve ser uma string não vazia.")
    return keccak256_hex(skill_name.encode("utf-8"))


def compute_skill_hash(payload: bytes | str | Mapping[str, Any]) -> str:
    """Calcula o `skillHash` canônico SHA-256 (`0x` + 64 hex) sobre o payload normalizado do skill."""
    raw = canonical_skill_payload_bytes(payload)
    if not raw:
        raise JunoSkillMcpError("Payload do skill não pode ser vazio.")
    return "0x" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class JunoSkillRecord:
    """Registro de skill descoberto no `skill-registry` (`codeId 5145`) da mainnet Juno (`juno-1`)."""

    skill_name: str
    skill_id: str
    skill_hash: str
    version: str
    content_uri: str = ""
    contract_address: str = ""
    publisher: str = ""
    chain_id: str = JUNO_MAINNET_CHAIN_ID
    code_id: int = JUNO_SKILL_REGISTRY_CODE_ID
    declared_skill_hash: str | None = None

    @property
    def has_upstream_hash_mismatch(self) -> bool:
        """Indica divergência entre o hash declarado pelo registro Juno e o hash calculado localmente."""
        return (
            self.declared_skill_hash is not None
            and self.declared_skill_hash.lower() != self.skill_hash.lower()
        )


@dataclass(frozen=True)
class SkillPinVerification:
    """Resultado da verificação on-chain via `PinnedSkillRegistry.verifySkill(bytes32,bytes32)`."""

    skill_id: str
    skill_hash: str
    allowed: bool
    reason_code: str
    reason_code_hash: str
    abi_sha256: str


@dataclass(frozen=True)
class PinnedSkillRegistryAbi:
    """ABI validada e determinística de `PinnedSkillRegistry.json` exportada por `arkhe-chain`."""

    contract: str
    schema_version: str
    solc_version: str
    evm_version: str
    abi_sha256: str
    abi: tuple[Mapping[str, Any], ...]
    verify_skill_selector: str

    def encode_verify_skill(self, skill_id: str, skill_hash: str) -> str:
        """Codifica calldata ABI para `verifySkill(bytes32,bytes32)`."""
        norm_id = normalize_bytes32(skill_id)[2:]
        norm_hash = normalize_bytes32(skill_hash)[2:]
        return f"{self.verify_skill_selector}{norm_id}{norm_hash}"

    def decode_verify_skill_result(
        self, raw_hex: str, *, skill_id: str, skill_hash: str
    ) -> SkillPinVerification:
        """Decodifica o retorno ABI `(bool allowed, bytes32 reasonCode)` em modo fail-closed."""
        norm_id = normalize_bytes32(skill_id)
        norm_hash = normalize_bytes32(skill_hash)

        if not isinstance(raw_hex, str):
            return SkillPinVerification(
                skill_id=norm_id,
                skill_hash=norm_hash,
                allowed=False,
                reason_code="REJECTED_UNPINNED_SKILL",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_UNPINNED_SKILL"],
                abi_sha256=self.abi_sha256,
            )

        cleaned = raw_hex.strip().lower()
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]

        if len(cleaned) != 128:
            return SkillPinVerification(
                skill_id=norm_id,
                skill_hash=norm_hash,
                allowed=False,
                reason_code="REJECTED_UNPINNED_SKILL",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_UNPINNED_SKILL"],
                abi_sha256=self.abi_sha256,
            )

        try:
            raw_bytes = bytes.fromhex(cleaned)
        except ValueError:
            return SkillPinVerification(
                skill_id=norm_id,
                skill_hash=norm_hash,
                allowed=False,
                reason_code="REJECTED_UNPINNED_SKILL",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_UNPINNED_SKILL"],
                abi_sha256=self.abi_sha256,
            )

        bool_word = int.from_bytes(raw_bytes[:32], "big")
        if bool_word not in (0, 1):
            return SkillPinVerification(
                skill_id=norm_id,
                skill_hash=norm_hash,
                allowed=False,
                reason_code="REJECTED_UNPINNED_SKILL",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_UNPINNED_SKILL"],
                abi_sha256=self.abi_sha256,
            )

        allowed = bool_word == 1
        reason_hash = "0x" + raw_bytes[32:64].hex()
        reason_name = REASON_CODE_HASH_TO_NAME.get(reason_hash, "REJECTED_UNKNOWN_REASON")

        if allowed and reason_name != "APPROVED":
            # Defesa em profundidade fail-closed: aprovação exige razão canônica APPROVED.
            allowed = False

        return SkillPinVerification(
            skill_id=norm_id,
            skill_hash=norm_hash,
            allowed=allowed,
            reason_code=reason_name,
            reason_code_hash=reason_hash,
            abi_sha256=self.abi_sha256,
        )


def load_pinned_skill_registry_abi(
    source: str | Path | Mapping[str, Any],
) -> PinnedSkillRegistryAbi:
    """Carrega e valida o artefato JSON `PinnedSkillRegistry.json` exportado por `arkhe-chain`."""
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise JunoSkillMcpError(f"Arquivo de ABI não encontrado: {path}")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise JunoSkillMcpError(f"Falha ao ler JSON de ABI em {path}: {exc}") from exc
    elif isinstance(source, Mapping):
        payload = dict(source)
    else:
        raise JunoSkillMcpError(f"Origem de ABI inválida: {type(source).__name__}")

    schema_version = str(payload.get("schema_version", ""))
    if schema_version != EXPECTED_ABI_SCHEMA_VERSION:
        raise JunoSkillMcpError(
            f"schema_version incompatível: esperado {EXPECTED_ABI_SCHEMA_VERSION!r}, recebido {schema_version!r}"
        )

    contract = str(payload.get("contract", ""))
    if contract != EXPECTED_CONTRACT_NAME:
        raise JunoSkillMcpError(
            f"Contrato ABI incompatível: esperado {EXPECTED_CONTRACT_NAME!r}, recebido {contract!r}"
        )

    abi_entries = payload.get("abi")
    if not isinstance(abi_entries, list) or not abi_entries:
        raise JunoSkillMcpError("Campo `abi` ausente ou vazio em PinnedSkillRegistry.json.")

    canonical_abi = json.dumps(abi_entries, separators=(",", ":"), sort_keys=True).encode("utf-8")
    computed_sha256 = hashlib.sha256(canonical_abi).hexdigest()
    declared_sha256 = str(payload.get("abi_sha256", "")).strip().lower()
    if declared_sha256 != computed_sha256:
        raise JunoSkillMcpError(
            f"Integridade de ABI violada: abi_sha256 declarado ({declared_sha256}) != calculado ({computed_sha256})."
        )

    verify_fn = None
    for entry in abi_entries:
        if (
            isinstance(entry, Mapping)
            and entry.get("type") == "function"
            and entry.get("name") == "verifySkill"
        ):
            inputs = entry.get("inputs", [])
            outputs = entry.get("outputs", [])
            input_types = [
                str(item.get("type", "")) for item in inputs if isinstance(item, Mapping)
            ]
            output_types = [
                str(item.get("type", "")) for item in outputs if isinstance(item, Mapping)
            ]
            if input_types == ["bytes32", "bytes32"] and output_types == ["bool", "bytes32"]:
                verify_fn = entry
                break

    if verify_fn is None:
        raise JunoSkillMcpError(
            "Função obrigatória `verifySkill(bytes32,bytes32) returns (bool,bytes32)` ausente na ABI."
        )

    selector = "0x" + keccak256_bytes(b"verifySkill(bytes32,bytes32)")[:4].hex()
    return PinnedSkillRegistryAbi(
        contract=contract,
        schema_version=schema_version,
        solc_version=str(payload.get("solc_version", "")),
        evm_version=str(payload.get("evm_version", "")),
        abi_sha256=computed_sha256,
        abi=tuple(abi_entries),
        verify_skill_selector=selector,
    )


@runtime_checkable
class McpTransport(Protocol):
    """Protocolo de transporte para invocação de ferramentas MCP."""

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        """Invoca uma ferramenta MCP e retorna o payload JSON estruturado."""
        ...


@runtime_checkable
class EvmRpcTransport(Protocol):
    """Protocolo mínimo de transporte JSON-RPC EVM para `eth_call`."""

    def eth_call(self, to: str, data: str) -> str:
        """Executa uma leitura `eth_call` e retorna os bytes de saída em hexadecimal (`0x...`)."""
        ...


class HttpMcpTransport:
    """Transporte MCP HTTP JSON-RPC 2.0 (`tools/call`) usando biblioteca padrão Python."""

    def __init__(self, endpoint_url: str, *, timeout_secs: float = 10.0) -> None:
        if not endpoint_url or not endpoint_url.startswith(("http://", "https://")):
            raise JunoSkillMcpError(f"Endpoint MCP inválido: {endpoint_url!r}")
        self.endpoint_url = endpoint_url
        self.timeout_secs = timeout_secs
        self._req_id = 0

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        self._req_id += 1
        envelope = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": dict(arguments)},
        }
        body = json.dumps(envelope, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
                raw = resp.read().decode("utf-8")
        except (urllib.error.URLError, OSError) as exc:
            raise JunoSkillMcpError(
                f"Falha ao consultar servidor MCP em {self.endpoint_url}: {exc}"
            ) from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise JunoSkillMcpError(f"Resposta MCP não é JSON válido: {exc}") from exc

        if not isinstance(parsed, Mapping):
            raise JunoSkillMcpError("Resposta MCP inválida: objeto JSON esperado.")
        if "error" in parsed and parsed["error"] is not None:
            raise JunoSkillMcpError(f"Servidor MCP retornou erro: {parsed['error']}")
        result = parsed.get("result")
        if not isinstance(result, Mapping):
            raise JunoSkillMcpError("Resposta MCP ausente ou sem objeto `result`.")
        return result


class HttpEvmRpcTransport:
    """Transporte JSON-RPC 2.0 HTTP para leituras `eth_call` em nós EVM."""

    def __init__(self, rpc_url: str, *, timeout_secs: float = 10.0) -> None:
        if not rpc_url or not rpc_url.startswith(("http://", "https://")):
            raise JunoSkillMcpError(f"URL RPC EVM inválida: {rpc_url!r}")
        self.rpc_url = rpc_url
        self.timeout_secs = timeout_secs
        self._req_id = 0

    def eth_call(self, to: str, data: str) -> str:
        self._req_id += 1
        envelope = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "eth_call",
            "params": [{"to": to, "data": data}, "latest"],
        }
        body = json.dumps(envelope, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
                raw = resp.read().decode("utf-8")
        except (urllib.error.URLError, OSError) as exc:
            raise JunoSkillMcpError(f"Falha em `eth_call` para {self.rpc_url}: {exc}") from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise JunoSkillMcpError(f"Resposta EVM RPC inválida: {exc}") from exc

        if not isinstance(parsed, Mapping):
            raise JunoSkillMcpError("Resposta EVM RPC inválida: objeto JSON esperado.")
        if "error" in parsed and parsed["error"] is not None:
            raise JunoSkillMcpError(f"Erro retornado por `eth_call`: {parsed['error']}")
        result = parsed.get("result")
        if not isinstance(result, str):
            raise JunoSkillMcpError("Campo `result` inválido na resposta de `eth_call`.")
        return result


class JunoSkillMcpClient:
    """Cliente MCP de descoberta no Juno (`juno-1`, `codeId 5145`) e verificação on-chain via `PinnedSkillRegistry`."""

    def __init__(
        self,
        *,
        mcp_transport: McpTransport,
        evm_transport: EvmRpcTransport,
        registry_address: str,
        abi: PinnedSkillRegistryAbi | str | Path | Mapping[str, Any],
        chain_id: str = JUNO_MAINNET_CHAIN_ID,
        code_id: int = JUNO_SKILL_REGISTRY_CODE_ID,
        discovery_tool: str = DEFAULT_MCP_DISCOVERY_TOOL,
    ) -> None:
        if chain_id != JUNO_MAINNET_CHAIN_ID:
            raise JunoSkillMcpError(
                f"Cadeia Juno não suportada: esperado {JUNO_MAINNET_CHAIN_ID!r}, recebido {chain_id!r}."
            )
        if int(code_id) != JUNO_SKILL_REGISTRY_CODE_ID:
            raise JunoSkillMcpError(
                f"codeId do skill-registry incompatível: esperado {JUNO_SKILL_REGISTRY_CODE_ID}, recebido {code_id}."
            )
        if (
            not isinstance(registry_address, str)
            or not registry_address.startswith("0x")
            or len(registry_address) != 42
        ):
            raise JunoSkillMcpError(
                f"Endereço de PinnedSkillRegistry inválido: {registry_address!r}"
            )

        self.mcp_transport = mcp_transport
        self.evm_transport = evm_transport
        self.registry_address = registry_address
        self.abi = (
            abi if isinstance(abi, PinnedSkillRegistryAbi) else load_pinned_skill_registry_abi(abi)
        )
        self.chain_id = chain_id
        self.code_id = int(code_id)
        self.discovery_tool = discovery_tool

    def discover_skills(
        self,
        *,
        contract_address: str = "",
        limit: int = 50,
    ) -> list[JunoSkillRecord]:
        """Consulta o `skill-registry` (`codeId 5145`) em `juno-1` via MCP e calcula hashes canônicos."""
        arguments: dict[str, Any] = {
            "chain_id": self.chain_id,
            "code_id": self.code_id,
            "registry": JUNO_SKILL_REGISTRY_NAME,
            "limit": int(limit),
        }
        if contract_address:
            arguments["contract_address"] = contract_address

        response = self.mcp_transport.call_tool(self.discovery_tool, arguments)
        if not isinstance(response, Mapping):
            raise JunoSkillMcpError("Resposta de descoberta MCP inválida.")

        resp_chain_id = str(response.get("chain_id", ""))
        if resp_chain_id != self.chain_id:
            raise JunoSkillMcpError(
                f"chain_id divergente na resposta MCP: esperado {self.chain_id!r}, recebido {resp_chain_id!r}."
            )

        resp_code_id = response.get("code_id")
        if resp_code_id != self.code_id:
            raise JunoSkillMcpError(
                f"code_id divergente na resposta MCP: esperado {self.code_id}, recebido {resp_code_id!r}."
            )

        raw_skills = response.get("skills")
        if not isinstance(raw_skills, Sequence) or isinstance(raw_skills, (str, bytes, bytearray)):
            raise JunoSkillMcpError("Campo `skills` ausente ou inválido na resposta MCP.")

        records: list[JunoSkillRecord] = []
        for item in raw_skills:
            if not isinstance(item, Mapping):
                raise JunoSkillMcpError("Registro de skill malformado na resposta MCP.")

            skill_name = str(item.get("name") or item.get("skill_name") or "").strip()
            if not skill_name:
                raise JunoSkillMcpError("Registro de skill sem `name` ou `skill_name`.")

            raw_skill_id = item.get("skill_id")
            skill_id = (
                normalize_bytes32(str(raw_skill_id))
                if raw_skill_id is not None and str(raw_skill_id).strip()
                else compute_skill_id(skill_name)
            )

            payload = item.get("payload")
            if payload is None:
                payload = item.get("content")
            if payload is None:
                raise JunoSkillMcpError(
                    f"Registro de skill {skill_name!r} sem `payload` ou `content`."
                )

            computed_hash = compute_skill_hash(payload)

            declared_raw = item.get("skill_hash")
            declared_hash = (
                normalize_bytes32(str(declared_raw))
                if declared_raw is not None and str(declared_raw).strip()
                else None
            )

            records.append(
                JunoSkillRecord(
                    skill_name=skill_name,
                    skill_id=skill_id,
                    skill_hash=computed_hash,
                    version=str(item.get("version", "1")),
                    content_uri=str(item.get("content_uri", "")),
                    contract_address=str(item.get("contract_address", contract_address)),
                    publisher=str(item.get("publisher", "")),
                    chain_id=resp_chain_id,
                    code_id=int(resp_code_id),
                    declared_skill_hash=declared_hash,
                )
            )

        return records

    def verify_skill_pin(self, skill_id: str, skill_hash: str) -> SkillPinVerification:
        """Verifica em modo fail-closed o status de pin em `PinnedSkillRegistry.verifySkill`."""
        norm_id = normalize_bytes32(skill_id)
        norm_hash = normalize_bytes32(skill_hash)
        calldata = self.abi.encode_verify_skill(norm_id, norm_hash)

        try:
            raw_return = self.evm_transport.eth_call(self.registry_address, calldata)
        except Exception:
            return SkillPinVerification(
                skill_id=norm_id,
                skill_hash=norm_hash,
                allowed=False,
                reason_code="REJECTED_UNPINNED_SKILL",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_UNPINNED_SKILL"],
                abi_sha256=self.abi.abi_sha256,
            )

        return self.abi.decode_verify_skill_result(
            raw_return, skill_id=norm_id, skill_hash=norm_hash
        )

    def verify_discovered_skill(self, record: JunoSkillRecord) -> SkillPinVerification:
        """Valida consistência local de hash e verifica o pin on-chain para um `JunoSkillRecord`."""
        if record.has_upstream_hash_mismatch:
            return SkillPinVerification(
                skill_id=record.skill_id,
                skill_hash=record.skill_hash,
                allowed=False,
                reason_code="REJECTED_SKILL_HASH_MISMATCH",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_SKILL_HASH_MISMATCH"],
                abi_sha256=self.abi.abi_sha256,
            )
        return self.verify_skill_pin(record.skill_id, record.skill_hash)

    def discover_and_verify_skills(
        self,
        *,
        contract_address: str = "",
        limit: int = 50,
    ) -> list[tuple[JunoSkillRecord, SkillPinVerification]]:
        """Executa descoberta completa no Juno `juno-1` (`codeId 5145`) e verificação on-chain dos pins."""
        records = self.discover_skills(contract_address=contract_address, limit=limit)
        return [(record, self.verify_discovered_skill(record)) for record in records]
