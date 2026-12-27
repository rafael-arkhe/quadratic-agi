"""Protocolos de transporte e construtores de mensagens CosmWasm para `ReceiptAnchor` na Juno.

Alinhado com `contracts/cosmwasm/receipt-anchor/src/msg.rs`:
- `ExecuteMsg::AnchorReceipt` (transporte direto patrocinado via `x/feepay`)
- `ExecuteMsg::ExecuteAxelarGmp` (transporte preparado para ponte Axelar GMP)
- `ExecuteMsg::CommitPrereg` (compromisso imutável pré-registrado de protocolo ACAL)
"""

from __future__ import annotations

import base64
import ipaddress
import json
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .errors import RelayerRejectionError, extract_rejection_reason_code
from .payloads import (
    MAX_U32 as MAX_U32,
)
from .payloads import (
    VALID_FUNCTIONAL_EVIDENCE_PROVENANCES as VALID_FUNCTIONAL_EVIDENCE_PROVENANCES,
)
from .payloads import (
    VALID_TAU_LABELS as VALID_TAU_LABELS,
)
from .payloads import (
    XCLOCK_DECISION_HEALTHY as XCLOCK_DECISION_HEALTHY,
)
from .payloads import (
    XCLOCK_DECISION_REJECTED_INDETERMINATE as XCLOCK_DECISION_REJECTED_INDETERMINATE,
)
from .payloads import (
    ZERO_PROOF_HASH as ZERO_PROOF_HASH,
)
from .payloads import (
    FunctionalEvidencePayload as FunctionalEvidencePayload,
)
from .payloads import (
    JailRecoveryCapability as JailRecoveryCapability,
)
from .payloads import (
    LivenessEnvelopeSnapshot as LivenessEnvelopeSnapshot,
)
from .payloads import (
    _normalize_xclock_proof_hash as _normalize_xclock_proof_hash,
)
from .payloads import (
    _parse_non_negative_int as _parse_non_negative_int,
)
from .payloads import (
    _serialize_functional_evidence as _serialize_functional_evidence,
)
from .payloads import (
    _validate_hex32_non_zero as _validate_hex32_non_zero,
)
from .payloads import (
    build_anchor_receipt_msg as build_anchor_receipt_msg,
)
from .payloads import (
    build_axelar_gmp_execute_msg as build_axelar_gmp_execute_msg,
)
from .payloads import (
    build_commit_prereg_msg as build_commit_prereg_msg,
)
from .payloads import (
    build_xclock_heartbeat_payload as build_xclock_heartbeat_payload,
)

DEFAULT_JUNOD_BIN = "junod"
DEFAULT_CHAIN_ID = "uni-7"
DEFAULT_NODE = "https://rpc.uni.junonetwork.io:443"
DEFAULT_GAS = "auto"
DEFAULT_BROADCAST_MODE = "sync"
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BACKOFF_SECONDS = 1.0
DEFAULT_TIMEOUT_SECONDS = 10.0

FEEPAY_ZERO_FEE = "0ujuno"
DEFAULT_FEEPAY_ZERO_FEE = FEEPAY_ZERO_FEE

MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)
_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")


def _validate_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_ips: bool,
    allow_loopback: bool = True,
) -> bool:
    """Valida um endereço IP em O(1) contra IMDS, link-local, RFC1918, CGNAT, ULA e reservados."""
    effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    if effective_ip.is_loopback:
        if not allow_loopback:
            raise ValueError(
                f"FAIL_CLOSED: endereço loopback bloqueado por política SSRF/DNS rebinding ({effective_ip})."
            )
        return True
    if (
        effective_ip in _BLOCKED_METADATA_IPS
        or effective_ip.is_link_local
        or effective_ip.is_unspecified
        or effective_ip.is_multicast
        or effective_ip.is_reserved
    ):
        raise ValueError(
            f"FAIL_CLOSED: endereço IP bloqueado por política SSRF/metadata/reservado ({effective_ip})."
        )
    if not allow_private_ips:
        is_cgnat = (
            isinstance(effective_ip, ipaddress.IPv4Address) and effective_ip in _CGNAT_NETWORK
        )
        is_ula = isinstance(effective_ip, ipaddress.IPv6Address) and effective_ip in _ULA_NETWORK
        if effective_ip.is_private or is_cgnat or is_ula or not effective_ip.is_global:
            raise ValueError(
                f"FAIL_CLOSED: endereço IP privado/CGNAT/ULA bloqueado por política SSRF ({effective_ip})."
            )
    return False


def validate_rpc_url(
    url: str,
    *,
    allow_loopback_http: bool = True,
    allow_private_ips: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Valida URL HTTP/RPC em modo fail-closed contra SSRF, metadata/link-local, IPs privados, DNS rebinding e HTTP inseguro."""
    if not isinstance(url, str):
        raise ValueError("FAIL_CLOSED: URL RPC/LCD deve ser string válida.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("FAIL_CLOSED: URL RPC/LCD contém caracteres de controle inválidos.")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("FAIL_CLOSED: URL RPC/LCD vazia ou com espaços inválidos.")
    if "\\" in cleaned:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD não pode conter barra invertida.")

    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD deve usar esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD não pode conter credenciais embutidas.")
    if not parsed.hostname:
        raise ValueError("FAIL_CLOSED: URL RPC/LCD sem hostname válido.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("FAIL_CLOSED: porta inválida na URL RPC/LCD.") from exc

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(
            f"FAIL_CLOSED: host de destino bloqueado por política SSRF/metadata ({host or 'vazio'})."
        )

    is_loopback = False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        is_loopback = host == "localhost"
        if resolve_dns:
            effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)
            try:
                addrinfos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError(
                    f"FAIL_CLOSED: falha na resolução DNS do host '{host}': {exc}"
                ) from exc
            if not addrinfos:
                raise ValueError(
                    f"FAIL_CLOSED: resolução DNS não retornou endereços para o host '{host}'."
                )
            for addrinfo in addrinfos:
                sockaddr = addrinfo[4]
                if not sockaddr:
                    raise ValueError(
                        f"FAIL_CLOSED: registro DNS inválido retornado para o host '{host}'."
                    )
                raw_ip = str(sockaddr[0]).split("%", 1)[0]
                try:
                    resolved_ip = ipaddress.ip_address(raw_ip)
                except ValueError as exc:
                    raise ValueError(
                        f"FAIL_CLOSED: endereço IP inválido na resolução DNS de '{host}': {raw_ip!r}"
                    ) from exc
                _validate_ip_address(
                    resolved_ip,
                    allow_private_ips=allow_private_ips,
                    allow_loopback=is_loopback,
                )
    else:
        is_loopback = _validate_ip_address(
            ip_obj,
            allow_private_ips=allow_private_ips,
            allow_loopback=True,
        )

    if parsed.scheme == "http" and (not is_loopback or not allow_loopback_http):
        raise ValueError(
            "FAIL_CLOSED: URL RPC/LCD não-loopback exige esquema https://."
            if not is_loopback
            else "FAIL_CLOSED: HTTP em loopback desabilitado (exige https://)."
        )
    return cleaned


_validate_rpc_url = validate_rpc_url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Bloqueia qualquer redirecionamento HTTP (3xx) em modo fail-closed."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, msg, headers, newurl
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        del req, fp, msg, headers
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def build_hardened_httpx_client(
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    headers: Mapping[str, str] | None = None,
    max_connections: int | None = None,
    max_keepalive_connections: int | None = None,
    limits: httpx.Limits | None = None,
    transport: httpx.BaseTransport | None = None,
    trust_env: bool = False,
) -> httpx.Client:
    """Fábrica canônica de `httpx.Client` endurecido (`follow_redirects=False` e `trust_env=False`)."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("FAIL_CLOSED: timeout deve ser um número positivo.")
    if not isinstance(trust_env, bool):
        raise ValueError("FAIL_CLOSED: trust_env deve ser booleano.")
    resolved_limits = limits
    if resolved_limits is None and (
        max_connections is not None or max_keepalive_connections is not None
    ):
        resolved_limits = httpx.Limits(
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
        )
    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": False,
        "trust_env": trust_env,
    }
    if headers is not None:
        client_kwargs["headers"] = dict(headers)
    if resolved_limits is not None:
        client_kwargs["limits"] = resolved_limits
    if transport is not None:
        client_kwargs["transport"] = transport
    return httpx.Client(**client_kwargs)


def _read_bounded(stream: Any, max_bytes: int = MAX_RPC_RESPONSE_BYTES) -> bytes:
    """Lê no máximo `max_bytes` bytes de `stream`, falhando fechado se o limite for excedido."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("FAIL_CLOSED: max_bytes deve ser um inteiro positivo.")
    buf = bytearray()
    remaining = max_bytes + 1
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RuntimeError(
                f"FAIL_CLOSED: resposta HTTP/RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
            )
        remaining = (max_bytes + 1) - len(buf)
    return bytes(buf)


def read_bounded_httpx_response(
    response: Any,
    max_bytes: int = MAX_RPC_RESPONSE_BYTES,
) -> bytes:
    """Valida status no-redirect e lê resposta `httpx` via `iter_bytes()` com limite máximo de bytes."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("FAIL_CLOSED: max_bytes deve ser um inteiro positivo.")
    status_code = getattr(response, "status_code", None)
    if status_code is not None and 300 <= int(status_code) < 400:
        raise RuntimeError(
            f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {int(status_code)})."
        )
    response.raise_for_status()
    headers = getattr(response, "headers", None)
    if headers is not None:
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                declared_len = int(str(content_length).strip())
            except ValueError:
                declared_len = -1
            if declared_len > max_bytes:
                raise RuntimeError(
                    f"FAIL_CLOSED: resposta HTTP/RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
                )
    buf = bytearray()
    for chunk in response.iter_bytes():
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RuntimeError(
                f"FAIL_CLOSED: resposta HTTP/RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
            )
    return bytes(buf)


class CommandResult(Protocol):
    """Protocolo mínimo compatível com `subprocess.CompletedProcess`."""

    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> str | bytes | None: ...

    @property
    def stderr(self) -> str | bytes | None: ...


CommandRunner = Callable[[Sequence[str], float], CommandResult]


class EnvCommandRunner(Protocol):
    """Protocolo de executor de comandos que aceita ambiente isolado (`env`)."""

    def __call__(
        self,
        cmd: Sequence[str],
        timeout_seconds: float,
        *,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult: ...


class JunoAxelarTransport(Protocol):
    """Protocolo de transporte para submissão Axelar GMP e consultas no `ReceiptAnchor` na Juno."""

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::ExecuteAxelarGmp` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetAnchorState {}` no contrato `ReceiptAnchor`."""
        ...

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetReceipt { receipt_hash }` no contrato `ReceiptAnchor`."""
        ...


class JunoReceiptTransport(Protocol):
    """Protocolo unificado de transporte para submissão direta (`AnchorReceipt`) e Axelar GMP."""

    def submit_anchor_receipt(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::AnchorReceipt` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        """Submete `ExecuteMsg::ExecuteAxelarGmp` com taxa `fee` (`0ujuno` sob `x/feepay`)."""
        ...

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetAnchorState {}` no contrato `ReceiptAnchor`."""
        ...

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        """Consulta `QueryMsg::GetReceipt { receipt_hash }` no contrato `ReceiptAnchor`."""
        ...


@dataclass(frozen=True)
class JunoRelayerConfig:
    """Configuração de submissão CLI do relayer de ancoragem na rede Juno (`x/feepay`)."""

    contract_address: str
    from_key: str
    chain_id: str = DEFAULT_CHAIN_ID
    node: str = DEFAULT_NODE
    junod_bin: str = DEFAULT_JUNOD_BIN
    gas: str = DEFAULT_GAS
    broadcast_mode: str = DEFAULT_BROADCAST_MODE
    keyring_backend: str | None = None
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    normalize_signature: bool = True
    fallback_nodes: tuple[str, ...] = ()
    ledger_retention_seconds: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.contract_address, str) or not self.contract_address.strip():
            raise ValueError("contract_address deve ser uma string não vazia.")
        if not isinstance(self.from_key, str) or not self.from_key.strip():
            raise ValueError("from_key deve ser uma string não vazia.")
        if not isinstance(self.node, str) or not self.node.strip():
            raise ValueError("node deve ser uma string não vazia.")
        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 0
        ):
            raise ValueError("max_retries deve ser um inteiro >= 0.")
        if isinstance(self.retry_backoff_seconds, bool) or self.retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds deve ser >= 0.")
        if isinstance(self.timeout_seconds, bool) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser > 0.")
        if self.ledger_retention_seconds is not None and (
            isinstance(self.ledger_retention_seconds, bool)
            or not isinstance(self.ledger_retention_seconds, int)
            or self.ledger_retention_seconds <= 0
        ):
            raise ValueError("FAIL_CLOSED: ledger_retention_seconds deve ser um inteiro > 0.")
        if isinstance(self.fallback_nodes, (str, bytes)):
            raise ValueError("fallback_nodes deve ser uma sequência de strings de URL.")
        primary_node = self.node.strip()
        normalized_fallbacks: list[str] = []
        for fallback in self.fallback_nodes:
            if not isinstance(fallback, str):
                raise ValueError("fallback_nodes deve conter apenas strings de URL.")
            cleaned = fallback.strip()
            if cleaned and cleaned != primary_node and cleaned not in normalized_fallbacks:
                normalized_fallbacks.append(cleaned)
        object.__setattr__(self, "node", primary_node)
        object.__setattr__(self, "fallback_nodes", tuple(normalized_fallbacks))

    @property
    def endpoints(self) -> tuple[str, ...]:
        """Retorna a sequência ordenada de endpoints RPC (`node` primário + `fallback_nodes`)."""
        return (self.node, *self.fallback_nodes)


def build_junod_execute_cmd(
    config: JunoRelayerConfig,
    msg: Mapping[str, Any],
    *,
    node: str | None = None,
) -> list[str]:
    """Monta o comando `junod tx wasm execute` com `--fees 0ujuno` (`x/feepay`)."""
    encoded_msg = json.dumps(msg, separators=(",", ":"), sort_keys=True, allow_nan=False)
    target_node = node.strip() if isinstance(node, str) and node.strip() else config.node
    cmd = [
        config.junod_bin,
        "tx",
        "wasm",
        "execute",
        config.contract_address,
        encoded_msg,
        "--from",
        config.from_key,
        "--chain-id",
        config.chain_id,
        "--node",
        target_node,
        "--fees",
        FEEPAY_ZERO_FEE,
        "--gas",
        config.gas,
        "--broadcast-mode",
        config.broadcast_mode,
        "--output",
        "json",
        "-y",
    ]
    if config.keyring_backend:
        cmd.extend(["--keyring-backend", config.keyring_backend])
    return cmd


def default_command_runner(
    cmd: Sequence[str],
    timeout_seconds: float,
    *,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Executa um comando `junod` via `subprocess.run` sem shell interativo."""
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        env=env,
    )


class JunoReceiptAnchorClient:
    """Cliente direto para submissão e consulta ao contrato CosmWasm `ReceiptAnchor` na Juno."""

    def __init__(
        self,
        *,
        lcd_url: str,
        rpc_url: str,
        contract_address: str,
        chain_id: str = DEFAULT_CHAIN_ID,
        relayer_key_name: str = "arkhe-relayer",
        timeout_secs: float = 15.0,
        http_get: Callable[[str, float], dict[str, Any]] | None = None,
        tx_submitter: Callable[[dict[str, Any]], str] | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.lcd_url = validate_rpc_url(lcd_url).rstrip("/")
        self.rpc_url = validate_rpc_url(rpc_url).rstrip("/")
        self.contract_address = contract_address
        self.chain_id = chain_id
        self.relayer_key_name = relayer_key_name
        self.timeout_secs = timeout_secs
        self._http_get = http_get or self._default_http_get
        self._tx_submitter = tx_submitter
        self._runner = runner or default_command_runner

    @staticmethod
    def _default_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        validated_url = validate_rpc_url(url)
        req = urllib.request.Request(
            validated_url,
            headers={"Accept": "application/json"},
            method="GET",
        )
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout_secs) as resp:
            status = getattr(resp, "status", None)
            if status is not None and 300 <= int(status) < 400:
                raise RuntimeError(
                    f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {int(status)})."
                )
            raw = _read_bounded(resp, MAX_RPC_RESPONSE_BYTES)
        from .juno_skill_mcp import strict_json_loads

        return strict_json_loads(raw)

    @staticmethod
    def build_anchor_receipt_msg(
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str,
        signature: bytes | str,
        model_id: str | None = None,
        chat_seed: str | None = None,
        functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Monta o payload JSON de `ExecuteMsg::AnchorReceipt` compatível com o contrato CosmWasm."""
        return build_anchor_receipt_msg(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
            model_id=model_id,
            chat_seed=chat_seed,
            functional_evidence=functional_evidence,
        )

    def submit_execute_msg(self, msg: dict[str, Any]) -> str:
        """Submete qualquer `ExecuteMsg` (`AnchorReceipt` ou `ExecuteAxelarGmp`) via `x/feepay`."""
        try:
            if self._tx_submitter is not None:
                return self._tx_submitter(msg)
            return self._submit_via_junod(msg)
        except RelayerRejectionError:
            raise
        except Exception as exc:
            reason_code = extract_rejection_reason_code(str(exc))
            raise RelayerRejectionError(reason_code, str(exc)) from exc

    @staticmethod
    def build_commit_prereg_msg(
        prereg_id: str,
        protocol_hash: str,
        seed_count: int,
    ) -> dict[str, Any]:
        """Monta o payload JSON de `ExecuteMsg::CommitPrereg` compatível com o contrato CosmWasm."""
        return build_commit_prereg_msg(
            prereg_id=prereg_id,
            protocol_hash=protocol_hash,
            seed_count=seed_count,
        )

    def submit_commit_prereg(
        self,
        *,
        prereg_id: str,
        protocol_hash: str,
        seed_count: int,
    ) -> str:
        """Submete `CommitPrereg` diretamente à Juno (patrocinado via `x/feepay` com `--fees 0ujuno`)."""
        msg = self.build_commit_prereg_msg(
            prereg_id=prereg_id,
            protocol_hash=protocol_hash,
            seed_count=seed_count,
        )
        return self.submit_execute_msg(msg)

    def submit_anchor_receipt(
        self,
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str,
        signature: bytes | str,
        model_id: str | None = None,
        chat_seed: str | None = None,
        functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
    ) -> str:
        """Submete `AnchorReceipt` diretamente à Juno (patrocinado via `x/feepay` com `--fees 0ujuno`)."""
        msg = self.build_anchor_receipt_msg(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
            model_id=model_id,
            chat_seed=chat_seed,
            functional_evidence=functional_evidence,
        )
        return self.submit_execute_msg(msg)

    def _submit_via_junod(self, msg: dict[str, Any]) -> str:
        cmd = [
            DEFAULT_JUNOD_BIN,
            "tx",
            "wasm",
            "execute",
            self.contract_address,
            json.dumps(msg, separators=(",", ":"), sort_keys=True, allow_nan=False),
            "--from",
            self.relayer_key_name,
            "--chain-id",
            self.chain_id,
            "--node",
            self.rpc_url,
            "--gas",
            "250000",
            "--fees",
            FEEPAY_ZERO_FEE,
            "--output",
            "json",
            "-y",
        ]
        proc = self._runner(cmd, self.timeout_secs)
        stdout = (
            proc.stdout.decode("utf-8", errors="replace")
            if isinstance(proc.stdout, bytes)
            else (proc.stdout or "")
        )
        stderr = (
            proc.stderr.decode("utf-8", errors="replace")
            if isinstance(proc.stderr, bytes)
            else (proc.stderr or "")
        )
        combined = f"{stdout}\n{stderr}".strip()
        if proc.returncode != 0:
            reason_code = extract_rejection_reason_code(combined)
            raise RelayerRejectionError(reason_code, combined)
        from .juno_skill_mcp import strict_json_loads

        parsed = strict_json_loads(stdout)
        code = int(parsed.get("code", 0))
        if code != 0:
            raw_log = str(parsed.get("raw_log", combined))
            reason_code = extract_rejection_reason_code(raw_log)
            raise RelayerRejectionError(reason_code, raw_log)
        return str(parsed.get("txhash", ""))

    def smart_query(
        self,
        query_msg: dict[str, Any],
        *,
        contract_address: str | None = None,
    ) -> dict[str, Any]:
        """Executa uma consulta smart CosmWasm via Juno LCD REST API."""
        target_contract = (
            contract_address.strip()
            if isinstance(contract_address, str) and contract_address.strip()
            else self.contract_address
        )
        encoded = base64.b64encode(
            json.dumps(
                query_msg,
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8")
        ).decode("ascii")
        quoted = urllib.parse.quote(encoded, safe="")
        url = f"{self.lcd_url}/cosmwasm/wasm/v1/contract/{target_contract}/smart/{quoted}"
        body = self._http_get(url, self.timeout_secs)
        return dict(body.get("data", body))

    def query_receipt(self, receipt_hash: str) -> dict[str, Any] | None:
        data = self.smart_query({"get_receipt": {"receipt_hash": receipt_hash}})
        return data.get("receipt")

    def query_anchor_state(self) -> dict[str, Any]:
        return self.smart_query({"get_anchor_state": {}})

    def query_liveness_envelope(
        self,
        *,
        now_secs: int | None = None,
        contract_address: str | None = None,
    ) -> LivenessEnvelopeSnapshot:
        """Consulta `QueryMsg::EvaluateLivenessEnvelope { now_secs }` no supervisor `x/clock` v2."""
        evaluated_now = (
            int(time.time())
            if now_secs is None
            else _parse_non_negative_int(now_secs, field_name="now_secs")
        )
        data = self.smart_query(
            {"evaluate_liveness_envelope": {"now_secs": evaluated_now}},
            contract_address=contract_address,
        )
        return LivenessEnvelopeSnapshot.from_query_response(data)

    def query_jail_recovery_capability(
        self,
        *,
        contract_address: str | None = None,
    ) -> JailRecoveryCapability:
        """Consulta `QueryMsg::JailRecoveryCapability {}` no supervisor `x/clock` v2."""
        data = self.smart_query(
            {"jail_recovery_capability": {}},
            contract_address=contract_address,
        )
        return JailRecoveryCapability.from_query_response(data)
