"""Interface pública do relayer direto CLI `junod` para ancoragem na Juno (`ReceiptAnchor`).

Contrato desacoplado de `relayer.py` expondo:
- `AnchorReceiptPayload`: payload canônico para `ExecuteMsg::AnchorReceipt`.
- `JunoAnchorRelayer`: cliente fail-closed via `junod tx wasm execute` com `x/feepay`.
- `anchor_receipt`: função utilitária de alto nível para submissão única.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .ledger import EffectLedger, RelayerLedgerPurgeReceipt
from .transport import (
    DEFAULT_BROADCAST_MODE,
    DEFAULT_CHAIN_ID,
    DEFAULT_GAS,
    DEFAULT_JUNOD_BIN,
    DEFAULT_MAX_RETRIES,
    DEFAULT_NODE,
    DEFAULT_RETRY_BACKOFF_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    CommandRunner,
    FunctionalEvidencePayload,
    JunoRelayerConfig,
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

    def to_execute_msg(self) -> dict[str, dict[str, Any]]:
        """Serializa o payload no formato `ExecuteMsg::AnchorReceipt` do `ReceiptAnchor`."""
        raise NotImplementedError(
            "Implementação do relayer CLI `junod` será adicionada no próximo commit."
        )


class JunoAnchorRelayer:
    """Relayer fail-closed via `junod` para ancoragem de recibos na Juno com `x/feepay`."""

    config: JunoRelayerConfig
    ledger: EffectLedger | None
    last_purge_receipt: RelayerLedgerPurgeReceipt | None
    last_rejection_code: str | None
    last_error_detail: str
    last_tx_hash: str | None
    last_node_used: str | None

    def __init__(
        self,
        config: JunoRelayerConfig,
        *,
        runner: CommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: logging.Logger | None = None,
        ledger: EffectLedger | None = None,
    ) -> None:
        _ = (config, runner, sleep_fn, logger, ledger)
        raise NotImplementedError(
            "Implementação do relayer CLI `junod` será adicionada no próximo commit."
        )

    def submit_receipt(self, payload: AnchorReceiptPayload) -> bool:
        """Submete `AnchorReceiptPayload` ao `ReceiptAnchor` na Juno em modo fail-closed."""
        _ = payload
        raise NotImplementedError(
            "Implementação do relayer CLI `junod` será adicionada no próximo commit."
        )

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
        _ = (
            source_chain,
            receipt_hash,
            timestamp,
            emitter_address,
            signature,
            model_id,
            chat_seed,
            functional_evidence,
        )
        raise NotImplementedError(
            "Implementação do relayer CLI `junod` será adicionada no próximo commit."
        )

    def commit_prereg(
        self,
        prereg_id: str,
        protocol_hash: str,
        seed_count: int,
    ) -> bool:
        """Submete `ExecuteMsg::CommitPrereg` ao `ReceiptAnchor` em modo fail-closed."""
        _ = (prereg_id, protocol_hash, seed_count)
        raise NotImplementedError(
            "Implementação do relayer CLI `junod` será adicionada no próximo commit."
        )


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
    _ = (
        contract_address,
        from_key,
        source_chain,
        receipt_hash,
        timestamp,
        emitter_address,
        signature,
        model_id,
        chat_seed,
        functional_evidence,
        chain_id,
        node,
        junod_bin,
        gas,
        broadcast_mode,
        keyring_backend,
        max_retries,
        retry_backoff_seconds,
        timeout_seconds,
        normalize_signature,
        fallback_nodes,
        runner,
        sleep_fn,
    )
    raise NotImplementedError(
        "Implementação do relayer CLI `junod` será adicionada no próximo commit."
    )


__all__ = [
    "AnchorReceiptPayload",
    "JunoAnchorRelayer",
    "LOGGER",
    "anchor_receipt",
]
