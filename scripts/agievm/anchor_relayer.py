#!/usr/bin/env python3
"""Relayer fail-closed de ancoragem de recibos Arkhe–Juno via x/feepay.

Submete mensagens `anchor_receipt` (incluindo os campos de assinatura do emissor
`ActionGate`: `issuer_address`, `issuer_pubkey` e `issuer_signature`) ao contrato
CosmWasm `ReceiptAnchor` na rede Juno utilizando `--fees 0ujuno` (`x/feepay`).
Falha de forma fechada (fail-closed) e retorna `False` imediatamente sem retry
quando:
- `issuer_address`, `issuer_pubkey` ou `issuer_signature` estiver ausente/vazio
  antes do broadcast, ou a Juno retornar `REJECTED_INVALID_ISSUER_SIGNATURE`;
- o patrocinador (`sponsor`) se esgotar (`sponsor exhausted` ou `out of gas`),
  registrando `REJECTED_SPONSOR_EXHAUSTED`.
"""

from __future__ import annotations

import argparse
import json
import logging
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

LOGGER = logging.getLogger(__name__)

FEEPAY_ZERO_FEE = "0ujuno"
REJECTED_SPONSOR_EXHAUSTED = "REJECTED_SPONSOR_EXHAUSTED"
SPONSOR_EXHAUSTED_MARKERS: tuple[str, ...] = (
    "sponsor exhausted",
    "out of gas",
)
REJECTED_INVALID_ISSUER_SIGNATURE = "REJECTED_INVALID_ISSUER_SIGNATURE"
INVALID_ISSUER_SIGNATURE_MARKERS: tuple[str, ...] = (
    "rejected_invalid_issuer_signature",
)

DEFAULT_JUNOD_BIN = "junod"
DEFAULT_CHAIN_ID = "uni-6"
DEFAULT_NODE = "https://rpc.uni.junonetwork.io:443"
DEFAULT_GAS = "auto"
DEFAULT_BROADCAST_MODE = "sync"
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BACKOFF_SECONDS = 1.0
DEFAULT_TIMEOUT_SECONDS = 30.0


class CommandResult(Protocol):
    """Protocolo mínimo compatível com `subprocess.CompletedProcess`."""

    returncode: int
    stdout: str | bytes | None
    stderr: str | bytes | None


CommandRunner = Callable[[Sequence[str], float], CommandResult]


@dataclass(frozen=True)
class AnchorReceiptPayload:
    """Payload canônico para execução de `anchor_receipt` no contrato `ReceiptAnchor`."""

    source_chain: str
    receipt_hash: str
    timestamp: int
    issuer_address: str
    issuer_pubkey: str
    issuer_signature: str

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
        if not isinstance(self.issuer_address, str) or not self.issuer_address.strip():
            raise ValueError("issuer_address deve ser uma string não vazia.")
        if not isinstance(self.issuer_pubkey, str) or not self.issuer_pubkey.strip():
            raise ValueError("issuer_pubkey deve ser uma string não vazia.")
        if (
            not isinstance(self.issuer_signature, str)
            or not self.issuer_signature.strip()
        ):
            raise ValueError("issuer_signature deve ser uma string não vazia.")

    def to_execute_msg(self) -> dict[str, dict[str, Any]]:
        """Serializa o payload no formato esperado pelo contrato CosmWasm `ReceiptAnchor`."""
        return {
            "anchor_receipt": {
                "source_chain": self.source_chain,
                "receipt_hash": self.receipt_hash,
                "timestamp": self.timestamp,
                "issuer_address": self.issuer_address,
                "issuer_pubkey": self.issuer_pubkey,
                "issuer_signature": self.issuer_signature,
            }
        }


@dataclass(frozen=True)
class JunoRelayerConfig:
    """Configuração de submissão do relayer de ancoragem na rede Juno (`x/feepay`)."""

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

    def __post_init__(self) -> None:
        if (
            not isinstance(self.contract_address, str)
            or not self.contract_address.strip()
        ):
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


def build_anchor_receipt_msg(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    issuer_address: str,
    issuer_pubkey: str,
    issuer_signature: str,
) -> dict[str, dict[str, Any]]:
    """Constrói e valida a mensagem JSON `anchor_receipt` para o contrato `ReceiptAnchor`."""
    return AnchorReceiptPayload(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        issuer_address=issuer_address,
        issuer_pubkey=issuer_pubkey,
        issuer_signature=issuer_signature,
    ).to_execute_msg()


def build_junod_execute_cmd(
    config: JunoRelayerConfig,
    msg: dict[str, Any],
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


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def is_sponsor_exhausted(text: str) -> bool:
    """Retorna `True` se o texto indicar esgotamento do patrocinador `x/feepay`."""
    normalized = text.lower()
    return any(marker in normalized for marker in SPONSOR_EXHAUSTED_MARKERS)


def is_invalid_issuer_signature(text: str) -> bool:
    """Retorna `True` se o texto indicar rejeição por assinatura inválida do emissor."""
    normalized = text.lower()
    return any(marker in normalized for marker in INVALID_ISSUER_SIGNATURE_MARKERS)


def _missing_issuer_fields(
    *,
    issuer_address: str | None,
    issuer_pubkey: str | None,
    issuer_signature: str | None,
) -> list[str]:
    missing: list[str] = []
    if not isinstance(issuer_address, str) or not issuer_address.strip():
        missing.append("issuer_address")
    if not isinstance(issuer_pubkey, str) or not issuer_pubkey.strip():
        missing.append("issuer_pubkey")
    if not isinstance(issuer_signature, str) or not issuer_signature.strip():
        missing.append("issuer_signature")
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
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _default_runner(
    cmd: Sequence[str], timeout_seconds: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )


class JunoAnchorRelayer:
    """Relayer fail-closed para ancoragem de recibos na Juno via `x/feepay`."""

    def __init__(
        self,
        config: JunoRelayerConfig,
        *,
        runner: CommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config
        self._runner = runner or _default_runner
        self._sleep = sleep_fn
        self._logger = logger or LOGGER

    def submit_receipt(self, payload: AnchorReceiptPayload) -> bool:
        """Submete `AnchorReceiptPayload` ao contrato `ReceiptAnchor` na Juno.

        Retorna `True` em caso de sucesso, ou `False` em falha fechada quando
        os campos de assinatura do emissor estão ausentes/vazios, quando a Juno
        rejeita a assinatura (`REJECTED_INVALID_ISSUER_SIGNATURE`, sem retry),
        quando há esgotamento de patrocinador (`REJECTED_SPONSOR_EXHAUSTED`,
        sem retry) ou quando todas as tentativas para erros transitórios se
        esgotam.
        """
        missing = _missing_issuer_fields(
            issuer_address=getattr(payload, "issuer_address", None),
            issuer_pubkey=getattr(payload, "issuer_pubkey", None),
            issuer_signature=getattr(payload, "issuer_signature", None),
        )
        if missing:
            self._logger.error(
                "%s: falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos de assinatura do emissor ausentes ou vazios: %s",
                REJECTED_INVALID_ISSUER_SIGNATURE,
                getattr(payload, "receipt_hash", ""),
                getattr(payload, "source_chain", ""),
                ", ".join(missing),
            )
            return False

        msg = payload.to_execute_msg()
        cmd = build_junod_execute_cmd(self.config, msg)
        total_attempts = 1 + self.config.max_retries

        for attempt in range(1, total_attempts + 1):
            try:
                result = self._runner(cmd, self.config.timeout_seconds)
            except Exception as exc:  # noqa: BLE001 — fronteira do relayer classifica qualquer erro RPC/CLI como fail-closed ou transitório
                detail = _extract_exception_text(exc)
                if is_invalid_issuer_signature(detail):
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        REJECTED_INVALID_ISSUER_SIGNATURE,
                        payload.receipt_hash,
                        payload.source_chain,
                        detail,
                    )
                    return False

                if is_sponsor_exhausted(detail):
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        REJECTED_SPONSOR_EXHAUSTED,
                        payload.receipt_hash,
                        payload.source_chain,
                        detail,
                    )
                    return False

                self._logger.warning(
                    "Erro transitório na tentativa %d/%d ao ancorar recibo %s: %s",
                    attempt,
                    total_attempts,
                    payload.receipt_hash,
                    detail,
                )
            else:
                outcome, detail = self._evaluate_result(result)
                if outcome == "ok":
                    self._logger.info(
                        "Recibo %s ancorado com sucesso na Juno (source_chain=%s, tentativa=%d/%d).",
                        payload.receipt_hash,
                        payload.source_chain,
                        attempt,
                        total_attempts,
                    )
                    return True

                if outcome == "invalid_issuer_signature":
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        REJECTED_INVALID_ISSUER_SIGNATURE,
                        payload.receipt_hash,
                        payload.source_chain,
                        detail,
                    )
                    return False

                if outcome == "sponsor_exhausted":
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        REJECTED_SPONSOR_EXHAUSTED,
                        payload.receipt_hash,
                        payload.source_chain,
                        detail,
                    )
                    return False

                self._logger.warning(
                    "Falha transitória na tentativa %d/%d ao ancorar recibo %s: %s",
                    attempt,
                    total_attempts,
                    payload.receipt_hash,
                    detail,
                )

            if attempt < total_attempts and self.config.retry_backoff_seconds > 0:
                backoff = self.config.retry_backoff_seconds * (2 ** (attempt - 1))
                self._sleep(backoff)

        self._logger.error(
            "Tentativas esgotadas (%d/%d) ao ancorar recibo %s (source_chain=%s).",
            total_attempts,
            total_attempts,
            payload.receipt_hash,
            payload.source_chain,
        )
        return False

    def anchor_receipt(
        self,
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        issuer_address: str | None = None,
        issuer_pubkey: str | None = None,
        issuer_signature: str | None = None,
    ) -> bool:
        """Valida os campos e submete `anchor_receipt` ao contrato `ReceiptAnchor`."""
        missing = _missing_issuer_fields(
            issuer_address=issuer_address,
            issuer_pubkey=issuer_pubkey,
            issuer_signature=issuer_signature,
        )
        if missing:
            self._logger.error(
                "%s: falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos de assinatura do emissor ausentes ou vazios: %s",
                REJECTED_INVALID_ISSUER_SIGNATURE,
                receipt_hash,
                source_chain,
                ", ".join(missing),
            )
            return False

        assert issuer_address is not None
        assert issuer_pubkey is not None
        assert issuer_signature is not None
        payload = AnchorReceiptPayload(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            issuer_address=issuer_address,
            issuer_pubkey=issuer_pubkey,
            issuer_signature=issuer_signature,
        )
        return self.submit_receipt(payload)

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
            diagnostic = "\n".join(
                part for part in (raw_log, error_msg, combined) if part
            ).strip()

            if is_invalid_issuer_signature(diagnostic):
                return "invalid_issuer_signature", diagnostic
            if is_sponsor_exhausted(diagnostic):
                return "sponsor_exhausted", diagnostic
            if result.returncode != 0 or tx_failed:
                return (
                    "transient",
                    diagnostic or f"returncode={result.returncode}, code={code}",
                )
            return "ok", stdout

        if is_invalid_issuer_signature(combined):
            return "invalid_issuer_signature", combined
        if is_sponsor_exhausted(combined):
            return "sponsor_exhausted", combined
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
    issuer_address: str | None = None,
    issuer_pubkey: str | None = None,
    issuer_signature: str | None = None,
    chain_id: str = DEFAULT_CHAIN_ID,
    node: str = DEFAULT_NODE,
    junod_bin: str = DEFAULT_JUNOD_BIN,
    gas: str = DEFAULT_GAS,
    broadcast_mode: str = DEFAULT_BROADCAST_MODE,
    keyring_backend: str | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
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
    )
    relayer = JunoAnchorRelayer(config, runner=runner, sleep_fn=sleep_fn)
    return relayer.anchor_receipt(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        issuer_address=issuer_address,
        issuer_pubkey=issuer_pubkey,
        issuer_signature=issuer_signature,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Submete `anchor_receipt` ao contrato CosmWasm `ReceiptAnchor` na Juno "
            "com `--fees 0ujuno` (`x/feepay`) e proteção fail-closed."
        )
    )
    parser.add_argument(
        "--contract", required=True, help="Endereço do contrato ReceiptAnchor na Juno."
    )
    parser.add_argument(
        "--from-key",
        required=True,
        help="Nome ou endereço da chave signatária no keyring.",
    )
    parser.add_argument(
        "--source-chain",
        required=True,
        help="Identificador da cadeia de origem do recibo.",
    )
    parser.add_argument(
        "--receipt-hash", required=True, help="Hash criptográfico do recibo a ancorar."
    )
    parser.add_argument(
        "--timestamp",
        required=True,
        type=int,
        help="Timestamp Unix (inteiro) do recibo.",
    )
    parser.add_argument(
        "--issuer-address",
        required=True,
        help="Endereço identificador do emissor ActionGate.",
    )
    parser.add_argument(
        "--issuer-pubkey",
        required=True,
        help="Chave pública secp256k1 do emissor codificada em base64.",
    )
    parser.add_argument(
        "--issuer-signature",
        required=True,
        help="Assinatura secp256k1 de 64 bytes em base64 sobre o SHA-256 canônico de receipt_hash.",
    )
    parser.add_argument(
        "--chain-id",
        default=DEFAULT_CHAIN_ID,
        help=f"Chain ID da Juno (padrão: {DEFAULT_CHAIN_ID}).",
    )
    parser.add_argument(
        "--node",
        default=DEFAULT_NODE,
        help=f"Endpoint RPC da Juno (padrão: {DEFAULT_NODE}).",
    )
    parser.add_argument(
        "--junod-bin",
        default=DEFAULT_JUNOD_BIN,
        help=f"Binário CLI junod (padrão: {DEFAULT_JUNOD_BIN}).",
    )
    parser.add_argument(
        "--gas",
        default=DEFAULT_GAS,
        help=f"Configuração de gas (padrão: {DEFAULT_GAS}).",
    )
    parser.add_argument(
        "--broadcast-mode",
        default=DEFAULT_BROADCAST_MODE,
        help=f"Modo de broadcast da transação (padrão: {DEFAULT_BROADCAST_MODE}).",
    )
    parser.add_argument(
        "--keyring-backend", default=None, help="Backend de keyring opcional do junod."
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=f"Número máximo de retries para erros transitórios (padrão: {DEFAULT_MAX_RETRIES}).",
    )
    parser.add_argument(
        "--retry-backoff-seconds",
        type=float,
        default=DEFAULT_RETRY_BACKOFF_SECONDS,
        help=f"Atraso base em segundos entre retries (padrão: {DEFAULT_RETRY_BACKOFF_SECONDS}).",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Timeout por tentativa em segundos (padrão: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do relayer de ancoragem Arkhe–Juno."""
    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s %(name)s: %(message)s"
    )
    args = _build_arg_parser().parse_args(list(argv) if argv is not None else None)
    ok = anchor_receipt(
        contract_address=args.contract,
        from_key=args.from_key,
        source_chain=args.source_chain,
        receipt_hash=args.receipt_hash,
        timestamp=args.timestamp,
        issuer_address=args.issuer_address,
        issuer_pubkey=args.issuer_pubkey,
        issuer_signature=args.issuer_signature,
        chain_id=args.chain_id,
        node=args.node,
        junod_bin=args.junod_bin,
        gas=args.gas,
        broadcast_mode=args.broadcast_mode,
        keyring_backend=args.keyring_backend,
        max_retries=args.max_retries,
        retry_backoff_seconds=args.retry_backoff_seconds,
        timeout_seconds=args.timeout_seconds,
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
