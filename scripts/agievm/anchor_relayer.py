#!/usr/bin/env python3
"""Shim fino de compatibilidade delegando ao pacote canônico `arkhe_juno_relayer`."""

from __future__ import annotations

import logging
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

_RELAYER_SRC = Path(__file__).resolve().parents[2] / "packages" / "arkhe-juno-relayer" / "src"
if _RELAYER_SRC.is_dir() and str(_RELAYER_SRC) not in sys.path:
    sys.path.insert(0, str(_RELAYER_SRC))

from arkhe_juno_relayer import (  # noqa: E402
    CANONICAL_REJECTION_CODES,
    COMPACT_SIGNATURE_LENGTH,
    DEFAULT_BROADCAST_MODE,
    DEFAULT_CHAIN_ID,
    DEFAULT_GAS,
    DEFAULT_JUNOD_BIN,
    DEFAULT_MAX_RETRIES,
    DEFAULT_NODE,
    DEFAULT_RETRY_BACKOFF_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    FAIL_CLOSED_REJECTION_CODES,
    FEEPAY_ZERO_FEE,
    RECEIPT_ANCHORED_TOPIC0,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_SPONSOR_EXHAUSTED,
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_UNKNOWN_EMITTER,
    SECP256K1_N,
    SECP256K1_N_DIV_2,
    SPONSOR_EXHAUSTED_MARKERS,
    AnchorReceiptPayload,
    CommandResult,
    CommandRunner,
    EnvCommandRunner,
    JunoRelayerConfig,
    build_anchor_receipt_msg,
    build_junod_execute_cmd,
    classify_fail_closed_rejection,
    compute_anchor_receipt_digest,
    is_low_s,
    is_sponsor_exhausted,
    run_cli,
    validate_trust_declaration,
)
from arkhe_juno_relayer import (  # noqa: E402
    JunoAnchorRelayer as _ArkheJunoAnchorRelayer,
)
from arkhe_juno_relayer import (  # noqa: E402
    anchor_receipt as _arkhe_anchor_receipt,
)
from arkhe_juno_relayer import (  # noqa: E402
    normalize_low_s as _arkhe_normalize_low_s,
)


def _default_runner(
    cmd: Sequence[str],
    timeout_seconds: float,
    *,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        env=env,
    )


def normalize_low_s(sig_bytes: bytes, *, normalize: bool = True) -> bytes:
    """Delega normalização low-`s` a `arkhe_juno_relayer.normalize_low_s` retornando `bytes`."""
    normalized, _ = _arkhe_normalize_low_s(sig_bytes, normalize=normalize)
    return normalized


class JunoAnchorRelayer(_ArkheJunoAnchorRelayer):
    """Subclasse fina preservando o ponto de injeção `subprocess.run` do módulo legado."""

    def __init__(
        self,
        config: JunoRelayerConfig,
        *,
        runner: CommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: logging.Logger | None = None,
    ) -> None:
        super().__init__(
            config,
            runner=runner or _default_runner,
            sleep_fn=sleep_fn,
            logger=logger,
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
    runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    """Delega submissão `anchor_receipt` ao pacote canônico `arkhe_juno_relayer`."""
    return _arkhe_anchor_receipt(
        contract_address=contract_address,
        from_key=from_key,
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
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
        runner=runner or _default_runner,
        sleep_fn=sleep_fn,
    )


def _resolve_cli_runner(argv: Sequence[str] | None) -> CommandRunner | None:
    """Resolve o `CommandRunner` repassado a `run_cli` conforme o subcomando.

    Contrato:
        - Subcomando `heartbeat`: retorna `None` para que `CastSafetyPlaneHeartbeatSink._run_cast`
          execute `subprocess.run(..., env=child_env)` com injeção/limpeza isolada de
          `ETH_PRIVATE_KEY`.
        - Demais comandos legados (`junod`): retorna `_default_runner`, preservando
          compatibilidade com testes que fazem patch em `agievm.anchor_relayer.subprocess.run`.
    """
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    first_non_json = next((tok for tok in raw_argv if tok != "--json"), None)
    if first_non_json == "heartbeat":
        return None
    return _default_runner


def main(argv: Sequence[str] | None = None) -> int:
    """Delega a CLI legada `scripts/agievm/anchor_relayer.py` a `arkhe_juno_relayer.cli.run_cli`."""
    return run_cli(argv, runner=_resolve_cli_runner(argv))


__all__ = [
    "CANONICAL_REJECTION_CODES",
    "COMPACT_SIGNATURE_LENGTH",
    "DEFAULT_BROADCAST_MODE",
    "DEFAULT_CHAIN_ID",
    "DEFAULT_GAS",
    "DEFAULT_JUNOD_BIN",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_NODE",
    "DEFAULT_RETRY_BACKOFF_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "FAIL_CLOSED_REJECTION_CODES",
    "FEEPAY_ZERO_FEE",
    "RECEIPT_ANCHORED_TOPIC0",
    "REJECTED_AXELAR_NOT_CONFIGURED",
    "REJECTED_DUPLICATE_RECEIPT",
    "REJECTED_HIGH_S_SIGNATURE",
    "REJECTED_INVALID_SIGNATURE",
    "REJECTED_RATE_LIMIT_EXCEEDED",
    "REJECTED_SPONSOR_EXHAUSTED",
    "REJECTED_UNAUTHORIZED_RELAYER",
    "REJECTED_UNKNOWN_EMITTER",
    "SECP256K1_N",
    "SECP256K1_N_DIV_2",
    "SPONSOR_EXHAUSTED_MARKERS",
    "AnchorReceiptPayload",
    "CommandResult",
    "CommandRunner",
    "EnvCommandRunner",
    "JunoAnchorRelayer",
    "JunoRelayerConfig",
    "anchor_receipt",
    "build_anchor_receipt_msg",
    "build_junod_execute_cmd",
    "classify_fail_closed_rejection",
    "compute_anchor_receipt_digest",
    "is_low_s",
    "is_sponsor_exhausted",
    "main",
    "normalize_low_s",
    "validate_trust_declaration",
]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
