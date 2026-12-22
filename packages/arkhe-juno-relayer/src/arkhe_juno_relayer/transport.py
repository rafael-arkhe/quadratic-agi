"""Protocolos de transporte e construtores de mensagens CosmWasm para `ReceiptAnchor` na Juno.

Alinhado com `contracts/cosmwasm/receipt-anchor/src/msg.rs`:
- `ExecuteMsg::AnchorReceipt` (transporte direto patrocinado via `x/feepay`)
- `ExecuteMsg::ExecuteAxelarGmp` (transporte preparado para ponte Axelar GMP)
- `ExecuteMsg::CommitPrereg` (compromisso imutável pré-registrado de protocolo ACAL)
"""

from __future__ import annotations

import base64
import json
import subprocess
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import RelayerRejectionError, extract_rejection_reason_code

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

VALID_FUNCTIONAL_EVIDENCE_PROVENANCES: frozenset[str] = frozenset(
    {"hardware_attested", "in_memory_simulation"}
)
VALID_TAU_LABELS: frozenset[str] = frozenset(
    {"CONFIRMADO", "REPORTADO", "DERIVADO", "HIPÓTESE", "NÃO ENCONTRADO"}
)
MAX_U32 = 0xFFFFFFFF

XCLOCK_DECISION_HEALTHY = "HEALTHY"
XCLOCK_DECISION_REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"
ZERO_PROOF_HASH = "0x" + ("00" * 32)


def _validate_hex32_non_zero(raw: str, *, field_name: str) -> str:
    """Valida em modo fail-closed um hash/digest hexadecimal de 32 bytes não nulo."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field_name} não pode ser vazio.")
    stripped = raw.strip()
    normalized = stripped[2:] if stripped.startswith(("0x", "0X")) else stripped
    if len(normalized) != 64:
        raise ValueError(
            f"{field_name} deve conter exatamente 32 bytes em hex (64 dígitos); obtido {len(normalized)}."
        )
    try:
        decoded = bytes.fromhex(normalized)
    except ValueError as exc:
        raise ValueError(f"{field_name} hexadecimal inválido: {exc}") from exc
    if len(decoded) != 32 or all(byte == 0 for byte in decoded):
        raise ValueError(f"{field_name} não pode ser nulo (32 bytes zero).")
    return stripped


class CommandResult(Protocol):
    """Protocolo mínimo compatível com `subprocess.CompletedProcess`."""

    returncode: int
    stdout: str | bytes | None
    stderr: str | bytes | None


CommandRunner = Callable[[Sequence[str], float], CommandResult]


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


@dataclass(frozen=True)
class LivenessEnvelopeSnapshot:
    """Snapshot tipado da consulta `QueryMsg::EvaluateLivenessEnvelope` do supervisor `x/clock` v2."""

    decision_code: str
    evaluated_at_secs: int
    tick_count: int
    last_block_height: int
    last_block_time: int
    last_hash: str
    unjail_count: int = 0
    last_unjail_height: int = 0
    last_unjail_time: int = 0
    jailed_since: int | None = None
    unjail_recovery_pending: bool = False
    last_ood_drift_secs: int = 0
    hold_active: bool = False
    status_reason: str | None = None
    max_heartbeat_ttl_secs: int | None = None
    max_ood_drift_secs: int | None = None

    @classmethod
    def from_query_response(cls, data: Mapping[str, Any]) -> LivenessEnvelopeSnapshot:
        """Constrói o snapshot a partir da resposta JSON de `EvaluateLivenessEnvelope`."""
        raise NotImplementedError(
            "Consulta LCD de EvaluateLivenessEnvelope ainda não implementada."
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot para JSON estruturado."""
        return {
            "decision_code": self.decision_code,
            "evaluated_at_secs": self.evaluated_at_secs,
            "tick_count": self.tick_count,
            "last_block_height": self.last_block_height,
            "last_block_time": self.last_block_time,
            "last_hash": self.last_hash,
            "unjail_count": self.unjail_count,
            "last_unjail_height": self.last_unjail_height,
            "last_unjail_time": self.last_unjail_time,
            "jailed_since": self.jailed_since,
            "unjail_recovery_pending": self.unjail_recovery_pending,
            "last_ood_drift_secs": self.last_ood_drift_secs,
            "hold_active": self.hold_active,
            "status_reason": self.status_reason,
            "max_heartbeat_ttl_secs": self.max_heartbeat_ttl_secs,
            "max_ood_drift_secs": self.max_ood_drift_secs,
        }


@dataclass(frozen=True)
class JailRecoveryCapability:
    """Snapshot tipado da consulta `QueryMsg::JailRecoveryCapability` do supervisor `x/clock` v2."""

    sudo_unjail_supported: bool
    contract_name: str
    contract_version: str
    admin: str
    max_endblocker_gas: int
    unjail_count: int = 0
    last_unjail_height: int = 0
    last_unjail_time: int = 0

    @classmethod
    def from_query_response(cls, data: Mapping[str, Any]) -> JailRecoveryCapability:
        """Constrói a capacidade de recuperação a partir da resposta JSON de `JailRecoveryCapability`."""
        raise NotImplementedError("Consulta LCD de JailRecoveryCapability ainda não implementada.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa a capacidade de recuperação para JSON estruturado."""
        return {
            "sudo_unjail_supported": self.sudo_unjail_supported,
            "contract_name": self.contract_name,
            "contract_version": self.contract_version,
            "admin": self.admin,
            "max_endblocker_gas": self.max_endblocker_gas,
            "unjail_count": self.unjail_count,
            "last_unjail_height": self.last_unjail_height,
            "last_unjail_time": self.last_unjail_time,
        }


def build_xclock_heartbeat_payload(
    envelope: LivenessEnvelopeSnapshot,
    capability: JailRecoveryCapability,
) -> dict[str, Any]:
    """Monta em modo fail-closed o payload pronto para `SafetyPlane.recordHeartbeat`."""
    raise NotImplementedError("Construção de payload x/clock ainda não implementada.")


@dataclass(frozen=True)
class FunctionalEvidencePayload:
    """Referência estruturada de evidência funcional ACAL e disciplina epistêmica `τ`.

    Alinhada com `FunctionalEvidenceRef` em `contracts/cosmwasm/receipt-anchor/src/state.rs`.
    """

    evidence_digest: str
    provenance: str
    tau_label: str
    prereg_id: str

    def __post_init__(self) -> None:
        _validate_hex32_non_zero(self.evidence_digest, field_name="evidence_digest")
        if not isinstance(self.provenance, str) or not self.provenance.strip():
            raise ValueError("provenance não pode ser vazio.")
        provenance = self.provenance.strip()
        if provenance not in VALID_FUNCTIONAL_EVIDENCE_PROVENANCES:
            raise ValueError(
                f"provenance inválida {self.provenance!r}; esperado 'hardware_attested' ou 'in_memory_simulation'."
            )
        if not isinstance(self.tau_label, str) or not self.tau_label.strip():
            raise ValueError("tau_label não pode ser vazio.")
        tau_label = self.tau_label.strip()
        if tau_label not in VALID_TAU_LABELS:
            raise ValueError(f"tau_label inválido {self.tau_label!r}.")
        if tau_label == "CONFIRMADO" and provenance != "hardware_attested":
            raise ValueError(
                f"tau_label 'CONFIRMADO' exige provenance 'hardware_attested'; obtido {provenance!r}."
            )
        if provenance == "in_memory_simulation" and tau_label not in ("DERIVADO", "HIPÓTESE"):
            raise ValueError(
                f"provenance 'in_memory_simulation' permite apenas DERIVADO ou HIPÓTESE; obtido {tau_label!r}."
            )
        if not isinstance(self.prereg_id, str) or not self.prereg_id.strip():
            raise ValueError("prereg_id não pode ser vazio.")

    def to_dict(self) -> dict[str, str]:
        """Serializa a referência no formato JSON esperado por `ReceiptAnchor`."""
        return {
            "evidence_digest": self.evidence_digest.strip(),
            "provenance": self.provenance.strip(),
            "tau_label": self.tau_label.strip(),
            "prereg_id": self.prereg_id.strip(),
        }


def _serialize_functional_evidence(
    evidence: FunctionalEvidencePayload | Mapping[str, Any],
) -> dict[str, str]:
    """Valida e serializa `functional_evidence` em modo fail-closed para `FunctionalEvidenceRef`."""
    if isinstance(evidence, FunctionalEvidencePayload):
        return evidence.to_dict()
    if not isinstance(evidence, Mapping):
        raise ValueError(
            "functional_evidence deve ser FunctionalEvidencePayload ou mapeamento JSON."
        )
    allowed_keys = {"evidence_digest", "provenance", "tau_label", "prereg_id"}
    extra_keys = set(evidence.keys()) - allowed_keys
    if extra_keys:
        raise ValueError(
            f"functional_evidence contém campos adicionais não permitidos: {sorted(extra_keys)}"
        )
    missing_keys = [key for key in sorted(allowed_keys) if key not in evidence]
    if missing_keys:
        raise ValueError(
            f"functional_evidence com campos obrigatórios ausentes: {', '.join(missing_keys)}"
        )
    payload = FunctionalEvidencePayload(
        evidence_digest=evidence["evidence_digest"],
        provenance=evidence["provenance"],
        tau_label=evidence["tau_label"],
        prereg_id=evidence["prereg_id"],
    )
    return payload.to_dict()


def build_commit_prereg_msg(
    prereg_id: str,
    protocol_hash: str,
    seed_count: int,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::CommitPrereg` compatível com `receipt-anchor/src/msg.rs`."""
    if not isinstance(prereg_id, str) or not prereg_id.strip():
        raise ValueError("prereg_id não pode ser vazio.")
    validated_hash = _validate_hex32_non_zero(protocol_hash, field_name="protocol_hash")
    if (
        isinstance(seed_count, bool)
        or not isinstance(seed_count, int)
        or seed_count < 1
        or seed_count > MAX_U32
    ):
        raise ValueError(f"seed_count deve ser um inteiro entre 1 e {MAX_U32}.")
    return {
        "commit_prereg": {
            "prereg_id": prereg_id.strip(),
            "protocol_hash": validated_hash,
            "seed_count": seed_count,
        }
    }


def build_anchor_receipt_msg(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str | bytes,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::AnchorReceipt` compatível com `receipt-anchor/src/msg.rs:L58-L70`."""
    if not isinstance(source_chain, str) or not source_chain.strip():
        raise ValueError("source_chain deve ser uma string não vazia.")
    if not isinstance(receipt_hash, str) or not receipt_hash.strip():
        raise ValueError("receipt_hash deve ser uma string não vazia.")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("timestamp deve ser um inteiro não negativo.")
    if not isinstance(emitter_address, str) or not emitter_address.strip():
        raise ValueError("emitter_address deve ser uma string não vazia.")

    if isinstance(signature, (bytes, bytearray)):
        sig_b64 = base64.b64encode(bytes(signature)).decode("ascii")
    elif isinstance(signature, str) and signature.strip():
        sig_b64 = signature
    else:
        raise ValueError("signature deve ser bytes ou string base64 não vazia.")

    body: dict[str, Any] = {
        "source_chain": source_chain,
        "receipt_hash": receipt_hash,
        "timestamp": timestamp,
        "emitter_address": emitter_address,
        "signature": sig_b64,
    }
    if model_id is not None:
        body["model_id"] = model_id
    if chat_seed is not None:
        body["chat_seed"] = chat_seed
    if functional_evidence is not None:
        body["functional_evidence"] = _serialize_functional_evidence(functional_evidence)
    return {"anchor_receipt": body}


def build_axelar_gmp_execute_msg(
    *,
    source_chain: str,
    source_address: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str | bytes,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::ExecuteAxelarGmp` compatível com `receipt-anchor/src/msg.rs:L75-L79`."""
    if not isinstance(source_chain, str) or not source_chain.strip():
        raise ValueError("source_chain deve ser uma string não vazia.")
    if not isinstance(source_address, str) or not source_address.strip():
        raise ValueError("source_address deve ser uma string não vazia.")
    if not isinstance(receipt_hash, str) or not receipt_hash.strip():
        raise ValueError("receipt_hash deve ser uma string não vazia.")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("timestamp deve ser um inteiro não negativo.")
    if not isinstance(emitter_address, str) or not emitter_address.strip():
        raise ValueError("emitter_address deve ser uma string não vazia.")

    if isinstance(signature, (bytes, bytearray)):
        sig_b64 = base64.b64encode(bytes(signature)).decode("ascii")
    elif isinstance(signature, str) and signature.strip():
        sig_b64 = signature
    else:
        raise ValueError("signature deve ser bytes ou string base64 não vazia.")

    inner_payload: dict[str, Any] = {
        "receipt_hash": receipt_hash,
        "timestamp": timestamp,
        "emitter_address": emitter_address,
        "signature": sig_b64,
    }
    if model_id is not None:
        inner_payload["model_id"] = model_id
    if chat_seed is not None:
        inner_payload["chat_seed"] = chat_seed
    if functional_evidence is not None:
        inner_payload["functional_evidence"] = _serialize_functional_evidence(functional_evidence)

    payload_bytes = json.dumps(inner_payload, separators=(",", ":")).encode("utf-8")
    return {
        "execute_axelar_gmp": {
            "source_chain": source_chain,
            "source_address": source_address,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
        }
    }


def build_junod_execute_cmd(
    config: JunoRelayerConfig,
    msg: Mapping[str, Any],
    *,
    node: str | None = None,
) -> list[str]:
    """Monta o comando `junod tx wasm execute` com `--fees 0ujuno` (`x/feepay`)."""
    encoded_msg = json.dumps(msg, separators=(",", ":"), sort_keys=True)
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
    cmd: Sequence[str], timeout_seconds: float
) -> subprocess.CompletedProcess[str]:
    """Executa um comando `junod` via `subprocess.run` sem shell interativo."""
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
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
        self.lcd_url = lcd_url.rstrip("/")
        self.rpc_url = rpc_url.rstrip("/")
        self.contract_address = contract_address
        self.chain_id = chain_id
        self.relayer_key_name = relayer_key_name
        self.timeout_secs = timeout_secs
        self._http_get = http_get or self._default_http_get
        self._tx_submitter = tx_submitter
        self._runner = runner or default_command_runner

    @staticmethod
    def _default_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            return json.loads(resp.read().decode("utf-8"))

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
            json.dumps(msg, separators=(",", ":")),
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
        parsed = json.loads(stdout)
        code = int(parsed.get("code", 0))
        if code != 0:
            raw_log = str(parsed.get("raw_log", combined))
            reason_code = extract_rejection_reason_code(raw_log)
            raise RelayerRejectionError(reason_code, raw_log)
        return str(parsed.get("txhash", ""))

    def smart_query(self, query_msg: dict[str, Any]) -> dict[str, Any]:
        """Executa uma consulta smart CosmWasm via Juno LCD REST API."""
        encoded = base64.b64encode(
            json.dumps(query_msg, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        quoted = urllib.parse.quote(encoded, safe="")
        url = f"{self.lcd_url}/cosmwasm/wasm/v1/contract/{self.contract_address}/smart/{quoted}"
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
        raise NotImplementedError(
            "Consulta LCD de EvaluateLivenessEnvelope ainda não implementada."
        )

    def query_jail_recovery_capability(
        self,
        *,
        contract_address: str | None = None,
    ) -> JailRecoveryCapability:
        """Consulta `QueryMsg::JailRecoveryCapability {}` no supervisor `x/clock` v2."""
        raise NotImplementedError("Consulta LCD de JailRecoveryCapability ainda não implementada.")
