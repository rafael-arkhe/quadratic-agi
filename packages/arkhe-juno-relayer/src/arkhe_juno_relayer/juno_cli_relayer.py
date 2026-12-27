"""Relayer direto CLI `junod` para ancoragem de recibos EVM -> Juno `ReceiptAnchor`.

Módulo extraído de `relayer.py` mantendo 100% de compatibilidade retroativa via re-exports:
- `AnchorReceiptPayload`: payload canônico para `ExecuteMsg::AnchorReceipt`.
- `JunoAnchorRelayer`: cliente fail-closed via `junod tx wasm execute` com normalização/validação
  `low-s`, rotação determinística de `fallback_nodes`, disciplina JSON estrita F0.1
  (`strict_json_loads`), delegação única a `transport.validate_rpc_url` (via `JunoRelayerConfig`),
  retry apenas para falhas transitórias e retorno imediato para todas as rejeições terminais de
  `error.rs`.
- `anchor_receipt`: função utilitária de alto nível para submissão única via `x/feepay`.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from .crypto import normalize_low_s
from .errors import (
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_INPUT,
    REJECTED_INVALID_PREREG_COMMITMENT,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RPC_UNAVAILABLE,
    classify_fail_closed_rejection,
)
from .juno_skill_mcp import strict_json_loads
from .ledger import (
    EffectLedger,
    RelayerLedgerPurgeReceipt,
    SqliteEffectLedger,
)
from .transport import (
    DEFAULT_BROADCAST_MODE,
    DEFAULT_CHAIN_ID,
    DEFAULT_GAS,
    DEFAULT_JUNOD_BIN,
    DEFAULT_MAX_RETRIES,
    DEFAULT_NODE,
    DEFAULT_RETRY_BACKOFF_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    CommandResult,
    CommandRunner,
    FunctionalEvidencePayload,
    JunoRelayerConfig,
    build_anchor_receipt_msg,
    build_commit_prereg_msg,
    build_junod_execute_cmd,
    default_command_runner,
)

LOGGER = logging.getLogger("arkhe.juno_relayer")


@dataclass(frozen=True)
class AnchorReceiptPayload:
    """Payload canônico para execução de `anchor_receipt` no `ReceiptAnchor`."""

    source_chain: str
    receipt_hash: str
    timestamp: int
    emitter_address: str
    signature: str
    model_id: str | None = None
    chat_seed: str | None = None
    functional_evidence: FunctionalEvidencePayload | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source_chain, str) or not self.source_chain.strip():
            raise ValueError("source_chain deve ser uma string não vazia.")
        if not isinstance(self.receipt_hash, str) or not self.receipt_hash.strip():
            raise ValueError("receipt_hash deve ser uma string não vazia.")
        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, int)
            or self.timestamp < 0
        ):
            raise ValueError("timestamp deve ser um inteiro não negativo.")
        if not isinstance(self.emitter_address, str) or not self.emitter_address.strip():
            raise ValueError("emitter_address deve ser uma string não vazia.")
        if not isinstance(self.signature, str) or not self.signature.strip():
            raise ValueError("signature deve ser uma string não vazia.")

    def to_execute_msg(self) -> dict[str, dict[str, Any]]:
        """Serializa o payload no formato `ExecuteMsg::AnchorReceipt` do `ReceiptAnchor`."""
        return build_anchor_receipt_msg(
            source_chain=self.source_chain,
            receipt_hash=self.receipt_hash,
            timestamp=self.timestamp,
            emitter_address=self.emitter_address,
            signature=self.signature,
            model_id=self.model_id,
            chat_seed=self.chat_seed,
            functional_evidence=self.functional_evidence,
        )


def _prepare_signature_b64(signature: str, *, normalize: bool = True) -> tuple[str, bool]:
    stripped = signature.strip()
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Assinatura base64 malformada: {exc}") from exc

    normalized_bytes, was_normalized = normalize_low_s(decoded, normalize=normalize)
    encoded = base64.b64encode(normalized_bytes).decode("ascii")
    return encoded, was_normalized


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _missing_emitter_fields(
    *,
    emitter_address: str | None,
    signature: str | None,
) -> list[str]:
    missing: list[str] = []
    if not isinstance(emitter_address, str) or not emitter_address.strip():
        missing.append("emitter_address")
    if not isinstance(signature, str) or not signature.strip():
        missing.append("signature")
    return missing


def _extract_exception_text(exc: BaseException) -> str:
    parts = [str(exc)]
    stdout = getattr(exc, "stdout", None)
    stderr = getattr(exc, "stderr", None)
    if stdout:
        parts.append(_coerce_text(stdout))
    if stderr:
        parts.append(_coerce_text(stderr))
    return "\n".join(part for part in parts if part)


def _parse_json_object(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = strict_json_loads(stripped)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


class JunoAnchorRelayer:
    """Relayer fail-closed via `junod` para ancoragem de recibos na Juno com `x/feepay`."""

    def __init__(
        self,
        config: JunoRelayerConfig,
        *,
        runner: CommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: logging.Logger | None = None,
        ledger: EffectLedger | None = None,
    ) -> None:
        self.config = config
        self._runner = runner or default_command_runner
        self._sleep = sleep_fn
        self._logger = logger or LOGGER
        self.ledger: EffectLedger | None = ledger
        self.last_purge_receipt: RelayerLedgerPurgeReceipt | None = None
        if self.ledger is not None:
            if isinstance(self.ledger, SqliteEffectLedger):
                self.ledger.mark_incomplete_for_reconciliation(
                    chain_id=self.config.chain_id,
                    contract_addr=self.config.contract_address,
                )
            if self.config.ledger_retention_seconds is not None:
                self.last_purge_receipt = self.ledger.purge_expired_terminal(
                    max_age_seconds=self.config.ledger_retention_seconds
                )
        self._nodes: tuple[str, ...] = config.endpoints
        self._active_node_index: int = 0
        self.last_rejection_code: str | None = None
        self.last_error_detail: str = ""
        self.last_tx_hash: str | None = None
        self.last_node_used: str | None = None

    def submit_receipt(self, payload: AnchorReceiptPayload) -> bool:
        """Submete `AnchorReceiptPayload` ao `ReceiptAnchor` na Juno em modo fail-closed."""
        self.last_rejection_code = None
        self.last_error_detail = ""
        self.last_tx_hash = None

        missing = _missing_emitter_fields(
            emitter_address=getattr(payload, "emitter_address", None),
            signature=getattr(payload, "signature", None),
        )
        if missing:
            self.last_rejection_code = REJECTED_INVALID_INPUT
            self.last_error_detail = f"campos obrigatórios ausentes ou vazios: {', '.join(missing)}"
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos obrigatórios ausentes ou vazios: %s",
                getattr(payload, "receipt_hash", ""),
                getattr(payload, "source_chain", ""),
                ", ".join(missing),
            )
            return False

        try:
            prepared_sig, was_normalized = _prepare_signature_b64(
                payload.signature,
                normalize=self.config.normalize_signature,
            )
        except ValueError as exc:
            detail = str(exc)
            self.last_rejection_code = (
                REJECTED_HIGH_S_SIGNATURE
                if REJECTED_HIGH_S_SIGNATURE in detail
                else REJECTED_INVALID_SIGNATURE
            )
            self.last_error_detail = detail
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): assinatura inválida: %s",
                payload.receipt_hash,
                payload.source_chain,
                exc,
            )
            return False

        if was_normalized:
            self._logger.info(
                "Assinatura high-S normalizada para forma canônica low-S antes do "
                "broadcast para o recibo %s (source_chain=%s).",
                payload.receipt_hash,
                payload.source_chain,
            )

        effective_payload = (
            replace(payload, signature=prepared_sig)
            if prepared_sig != payload.signature
            else payload
        )
        msg = effective_payload.to_execute_msg()
        return self._execute_msg_with_retries(
            msg,
            action_desc=f"ancorar recibo {payload.receipt_hash} (source_chain={payload.source_chain})",
        )

    def _execute_msg_with_retries(
        self,
        msg: Mapping[str, Any],
        *,
        action_desc: str,
    ) -> bool:
        """Executa uma `ExecuteMsg` via `junod` com rotação de `fallback_nodes` e fail-closed em `REJECTED_*`."""
        endpoints = self.config.endpoints
        num_endpoints = len(endpoints)
        total_attempts = 1 + self.config.max_retries
        last_transient_detail = ""

        for attempt in range(1, total_attempts + 1):
            endpoint_idx = (self._active_node_index + (attempt - 1)) % num_endpoints
            target_node = endpoints[endpoint_idx]
            self.last_node_used = target_node
            cmd = build_junod_execute_cmd(self.config, msg, node=target_node)
            try:
                result = self._runner(cmd, self.config.timeout_seconds)
            except Exception as exc:
                detail = _extract_exception_text(exc)
                rejection = classify_fail_closed_rejection(detail)
                if rejection is not None:
                    self.last_rejection_code = rejection
                    self.last_error_detail = detail
                    self._logger.error(
                        "%s: falha fechada ao %s (node=%s): %s",
                        rejection,
                        action_desc,
                        target_node,
                        detail,
                    )
                    return False

                last_transient_detail = detail
                self._logger.warning(
                    "Erro transitório na tentativa %d/%d ao %s (node=%s): %s",
                    attempt,
                    total_attempts,
                    action_desc,
                    target_node,
                    detail,
                )
            else:
                outcome, detail = self._evaluate_result(result)
                if outcome == "ok":
                    self._active_node_index = endpoint_idx
                    parsed = _parse_json_object(detail)
                    if parsed is not None:
                        tx_hash = parsed.get("txhash") or parsed.get("tx_hash")
                        if isinstance(tx_hash, str) and tx_hash.strip():
                            self.last_tx_hash = tx_hash.strip()
                    self._logger.info(
                        "Operação concluída com sucesso na Juno ao %s (tentativa=%d/%d, node=%s).",
                        action_desc,
                        attempt,
                        total_attempts,
                        target_node,
                    )
                    return True

                if outcome != "transient":
                    self.last_rejection_code = outcome
                    self.last_error_detail = detail
                    self._logger.error(
                        "%s: falha fechada ao %s (node=%s): %s",
                        outcome,
                        action_desc,
                        target_node,
                        detail,
                    )
                    return False

                last_transient_detail = detail
                self._logger.warning(
                    "Falha transitória na tentativa %d/%d ao %s (node=%s): %s",
                    attempt,
                    total_attempts,
                    action_desc,
                    target_node,
                    detail,
                )

            if attempt < total_attempts and self.config.retry_backoff_seconds > 0:
                backoff = self.config.retry_backoff_seconds * (2 ** (attempt - 1))
                self._sleep(backoff)

        self.last_rejection_code = REJECTED_RPC_UNAVAILABLE
        self.last_error_detail = (
            last_transient_detail or f"tentativas esgotadas ({total_attempts}/{total_attempts})"
        )
        self._logger.error(
            "Tentativas esgotadas (%d/%d) ao %s.",
            total_attempts,
            total_attempts,
            action_desc,
        )
        return False

    def anchor_receipt(
        self,
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str | None = None,
        signature: str | None = None,
        model_id: str | None = None,
        chat_seed: str | None = None,
        functional_evidence: FunctionalEvidencePayload | None = None,
    ) -> bool:
        """Valida campos obrigatórios e submete `anchor_receipt` ao `ReceiptAnchor`."""
        self.last_rejection_code = None
        self.last_error_detail = ""
        self.last_tx_hash = None

        missing = _missing_emitter_fields(
            emitter_address=emitter_address,
            signature=signature,
        )
        if missing:
            self.last_rejection_code = REJECTED_INVALID_INPUT
            self.last_error_detail = f"campos obrigatórios ausentes ou vazios: {', '.join(missing)}"
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos obrigatórios ausentes ou vazios: %s",
                receipt_hash,
                source_chain,
                ", ".join(missing),
            )
            return False

        assert emitter_address is not None
        assert signature is not None
        payload = AnchorReceiptPayload(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
            model_id=model_id,
            chat_seed=chat_seed,
            functional_evidence=functional_evidence,
        )
        return self.submit_receipt(payload)

    def commit_prereg(
        self,
        prereg_id: str,
        protocol_hash: str,
        seed_count: int,
    ) -> bool:
        """Submete `ExecuteMsg::CommitPrereg` ao `ReceiptAnchor` em modo fail-closed."""
        self.last_rejection_code = None
        self.last_error_detail = ""
        self.last_tx_hash = None

        try:
            msg = build_commit_prereg_msg(
                prereg_id=prereg_id,
                protocol_hash=protocol_hash,
                seed_count=seed_count,
            )
        except ValueError as exc:
            detail = str(exc)
            self.last_rejection_code = (
                REJECTED_INVALID_INPUT
                if "não pode ser vazio" in detail
                else REJECTED_INVALID_PREREG_COMMITMENT
            )
            self.last_error_detail = detail
            self._logger.error(
                "%s: falha fechada antes do broadcast ao comprometer pré-registro %r: %s",
                self.last_rejection_code,
                prereg_id,
                detail,
            )
            return False

        return self._execute_msg_with_retries(
            msg,
            action_desc=f"comprometer pré-registro {prereg_id.strip()}",
        )

    @staticmethod
    def _evaluate_result(result: CommandResult) -> tuple[str, str]:
        stdout = _coerce_text(result.stdout)
        stderr = _coerce_text(result.stderr)
        combined = "\n".join(part for part in (stdout, stderr) if part).strip()

        parsed = _parse_json_object(stdout)
        if parsed is not None:
            raw_log = str(parsed.get("raw_log", "") or "")
            error_msg = str(parsed.get("error", "") or "")
            code = parsed.get("code")
            tx_failed = (code not in (None, 0, "0")) or bool(error_msg)
            diagnostic = "\n".join(part for part in (raw_log, error_msg, combined) if part).strip()

            rejection = classify_fail_closed_rejection(diagnostic)
            if rejection is not None:
                return rejection, diagnostic
            if result.returncode != 0 or tx_failed:
                return (
                    "transient",
                    diagnostic or f"returncode={result.returncode}, code={code}",
                )
            return "ok", stdout

        rejection = classify_fail_closed_rejection(combined)
        if rejection is not None:
            return rejection, combined
        if result.returncode != 0:
            return "transient", combined or f"returncode={result.returncode}"
        return "ok", combined


def anchor_receipt(
    *,
    contract_address: str,
    from_key: str,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str | None = None,
    signature: str | None = None,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | None = None,
    chain_id: str = DEFAULT_CHAIN_ID,
    node: str = DEFAULT_NODE,
    junod_bin: str = DEFAULT_JUNOD_BIN,
    gas: str = DEFAULT_GAS,
    broadcast_mode: str = DEFAULT_BROADCAST_MODE,
    keyring_backend: str | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    normalize_signature: bool = True,
    fallback_nodes: tuple[str, ...] = (),
    runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    """Função utilitária de alto nível para submeter `anchor_receipt` via `x/feepay`."""
    config = JunoRelayerConfig(
        contract_address=contract_address,
        from_key=from_key,
        chain_id=chain_id,
        node=node,
        junod_bin=junod_bin,
        gas=gas,
        broadcast_mode=broadcast_mode,
        keyring_backend=keyring_backend,
        max_retries=max_retries,
        retry_backoff_seconds=retry_backoff_seconds,
        timeout_seconds=timeout_seconds,
        normalize_signature=normalize_signature,
        fallback_nodes=fallback_nodes,
    )
    relayer = JunoAnchorRelayer(config, runner=runner, sleep_fn=sleep_fn)
    return relayer.anchor_receipt(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
        model_id=model_id,
        chat_seed=chat_seed,
        functional_evidence=functional_evidence,
    )


__all__ = [
    "AnchorReceiptPayload",
    "JunoAnchorRelayer",
    "LOGGER",
    "anchor_receipt",
]
