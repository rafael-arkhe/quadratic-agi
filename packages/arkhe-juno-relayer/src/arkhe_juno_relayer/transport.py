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
DEFAULT_TIMEOUT_SECONDS = 30.0

FEEPAY_ZERO_FEE = "0ujuno"
DEFAULT_FEEPAY_ZERO_FEE = FEEPAY_ZERO_FEE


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

    def __post_init__(self) -> None:
        if not isinstance(self.contract_address, str) or not self.contract_address.strip():
            raise ValueError("contract_address deve ser uma string não vazia.")
        if not isinstance(self.from_key, str) or not self.from_key.strip():
            raise ValueError("from_key deve ser uma string não vazia.")
        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 0
        ):
            raise ValueError("max_retries deve ser um inteiro >= 0.")
        if self.retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds deve ser >= 0.")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds deve ser > 0.")


@dataclass(frozen=True)
class FunctionalEvidencePayload:
    """Referência estruturada de evidência funcional ACAL e disciplina epistêmica `τ`.

    Alinhada com `FunctionalEvidenceRef` em `contracts/cosmwasm/receipt-anchor/src/state.rs`.
    """

    evidence_digest: str
    provenance: str
    tau_label: str
    prereg_id: str

    def to_dict(self) -> dict[str, str]:
        """Serializa a referência no formato JSON esperado por `ReceiptAnchor`."""
        return {
            "evidence_digest": self.evidence_digest,
            "provenance": self.provenance,
            "tau_label": self.tau_label,
            "prereg_id": self.prereg_id,
        }


def build_commit_prereg_msg(
    prereg_id: str,
    protocol_hash: str,
    seed_count: int,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::CommitPrereg` compatível com `receipt-anchor/src/msg.rs`."""
    raise NotImplementedError(
        "build_commit_prereg_msg será implementado no commit de implementação."
    )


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
) -> list[str]:
    """Monta o comando `junod tx wasm execute` com `--fees 0ujuno` (`x/feepay`)."""
    encoded_msg = json.dumps(msg, separators=(",", ":"), sort_keys=True)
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
        config.node,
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
