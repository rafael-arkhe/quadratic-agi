#!/usr/bin/env python3
"""Relayer fail-closed de ancoragem de recibos Arkhe–Juno via x/feepay (v1.3).

Submete mensagens `anchor_receipt` no esquema v1.2/v1.3 (`source_chain`,
`receipt_hash`, `timestamp`, `emitter_address`, `signature`) ao contrato
CosmWasm `ReceiptAnchor` na rede Juno utilizando `--fees 0ujuno` (`x/feepay`).

Campos do emissor (`ActionGate`):
- `emitter_address`: chave pública secp256k1 em hexadecimal do `ActionGate` emissor.
- `signature`: assinatura compacta `ECDSA_SECP256K1` de 64 bytes (`r || s`,
  low-`s`) codificada em base64 sobre
  `sha256(f"{source_chain}:{receipt_hash}:{timestamp}".encode("utf-8"))`.

Endurecimento de segurança v1.3:
- Valida e normaliza a assinatura de 64 bytes para forma canônica low-`s`
  (`s <= SECP256K1_N_DIV_2`) antes do broadcast (com opção fail-closed sem
  normalização via `normalize_signature=False` e rejeição fail-closed de
  assinaturas malformadas ou com tamanho diferente de 64 bytes antes do RPC).
- Falha de forma fechada (fail-closed) e retorna `False` imediatamente sem retry
  quando:
  - `emitter_address` ou `signature` estiver ausente/vazio ou a assinatura for
    inválida antes do broadcast (sem chamar RPC);
  - a resposta ou erro RPC/tx da Juno indicar esgotamento do patrocinador
    (`sponsor exhausted` ou `out of gas`, case-insensitive) -> registra
    `REJECTED_SPONSOR_EXHAUSTED`;
  - a resposta ou erro contiver `REJECTED_UNKNOWN_EMITTER`,
    `REJECTED_INVALID_SIGNATURE`, `REJECTED_UNAUTHORIZED_RELAYER`,
    `REJECTED_HIGH_S_SIGNATURE`, `REJECTED_RATE_LIMIT_EXCEEDED`,
    `REJECTED_DUPLICATE_RECEIPT` ou `REJECTED_AXELAR_NOT_CONFIGURED`.

Nota de manutenção:
    Manter três cópias de `anchor_relayer.py` neste repositório é uma medida temporária de
    contenção até que uma consolidação futura remova os arquivos duplicados.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import logging
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, Protocol

LOGGER = logging.getLogger(__name__)

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_N_DIV_2 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
COMPACT_SIGNATURE_LENGTH = 64

FEEPAY_ZERO_FEE = "0ujuno"
REJECTED_SPONSOR_EXHAUSTED = "REJECTED_SPONSOR_EXHAUSTED"
SPONSOR_EXHAUSTED_MARKERS: tuple[str, ...] = (
    "sponsor exhausted",
    "out of gas",
)
REJECTED_UNKNOWN_EMITTER = "REJECTED_UNKNOWN_EMITTER"
REJECTED_INVALID_SIGNATURE = "REJECTED_INVALID_SIGNATURE"
REJECTED_UNAUTHORIZED_RELAYER = "REJECTED_UNAUTHORIZED_RELAYER"
REJECTED_HIGH_S_SIGNATURE = "REJECTED_HIGH_S_SIGNATURE"
REJECTED_RATE_LIMIT_EXCEEDED = "REJECTED_RATE_LIMIT_EXCEEDED"
REJECTED_DUPLICATE_RECEIPT = "REJECTED_DUPLICATE_RECEIPT"
REJECTED_AXELAR_NOT_CONFIGURED = "REJECTED_AXELAR_NOT_CONFIGURED"
FAIL_CLOSED_REJECTION_CODES: tuple[str, ...] = (
    REJECTED_UNKNOWN_EMITTER,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_AXELAR_NOT_CONFIGURED,
)

DEFAULT_JUNOD_BIN = "junod"
DEFAULT_CHAIN_ID = "uni-7"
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


def compute_anchor_receipt_digest(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
) -> bytes:
    """Calcula o resumo SHA-256 canônico v1.2 para assinatura `ECDSA_SECP256K1`."""
    canonical = f"{source_chain}:{receipt_hash}:{timestamp}".encode()
    return hashlib.sha256(canonical).digest()


def is_low_s(sig_bytes: bytes) -> bool:
    """Retorna `True` se `sig_bytes` for uma assinatura compacta de 64 bytes com `1 <= r < N` e `1 <= s <= N/2`."""
    if not isinstance(sig_bytes, (bytes, bytearray)):
        return False
    if len(sig_bytes) != COMPACT_SIGNATURE_LENGTH:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    return 1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_N_DIV_2


def normalize_low_s(sig_bytes: bytes, *, normalize: bool = True) -> bytes:
    """Valida assinatura compacta secp256k1 de 64 bytes e normaliza para forma low-`s`.

    Se `s > SECP256K1_N_DIV_2`:
    - com `normalize=True` (padrão), substitui `s` por `SECP256K1_N - s`;
    - com `normalize=False`, falha de forma fechada lançando `ValueError`
      contendo `REJECTED_HIGH_S_SIGNATURE`.

    Assinaturas que não sejam bytes de 64 bytes ou com `r` ou `s` fora de `[1, N-1]`
    lançam `ValueError`.
    """
    if not isinstance(sig_bytes, (bytes, bytearray)):
        raise TypeError("Assinatura secp256k1 deve ser bytes.")
    raw = bytes(sig_bytes)
    if len(raw) != COMPACT_SIGNATURE_LENGTH:
        raise ValueError(
            f"Assinatura compacta secp256k1 deve ter {COMPACT_SIGNATURE_LENGTH} bytes "
            f"(recebido: {len(raw)})."
        )
    r = int.from_bytes(raw[:32], "big")
    if r == 0 or r >= SECP256K1_N:
        raise ValueError("Componente r da assinatura secp256k1 fora do intervalo [1, N-1].")
    s = int.from_bytes(raw[32:], "big")
    if s == 0 or s >= SECP256K1_N:
        raise ValueError("Componente s da assinatura secp256k1 fora do intervalo [1, N-1].")
    if s > SECP256K1_N_DIV_2:
        if not normalize:
            raise ValueError(
                f"{REJECTED_HIGH_S_SIGNATURE}: assinatura secp256k1 com s alto (s > N/2)."
            )
        low_s = SECP256K1_N - s
        return raw[:32] + low_s.to_bytes(32, "big")
    return raw


def _prepare_signature_b64(signature: str, *, normalize: bool = True) -> tuple[str, bool]:
    """Decodifica base64, valida 64 bytes e aplica normalização/validação low-`s`.

    Retorna `(signature_base64_normalizada, foi_normalizada)`.
    """
    stripped = signature.strip()
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Assinatura base64 malformada: {exc}") from exc

    normalized_bytes = normalize_low_s(decoded, normalize=normalize)
    was_normalized = normalized_bytes != decoded
    encoded = base64.b64encode(normalized_bytes).decode("ascii")
    return encoded, was_normalized


@dataclass(frozen=True)
class AnchorReceiptPayload:
    """Payload canônico v1.2 para execução de `anchor_receipt` no `ReceiptAnchor`."""

    source_chain: str
    receipt_hash: str
    timestamp: int
    emitter_address: str
    signature: str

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
        """Serializa o payload no formato v1.2 esperado pelo contrato `ReceiptAnchor`."""
        return {
            "anchor_receipt": {
                "source_chain": self.source_chain,
                "receipt_hash": self.receipt_hash,
                "timestamp": self.timestamp,
                "emitter_address": self.emitter_address,
                "signature": self.signature,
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


def build_anchor_receipt_msg(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str,
) -> dict[str, dict[str, Any]]:
    """Constrói e valida a mensagem JSON v1.2 `anchor_receipt` para o `ReceiptAnchor`."""
    return AnchorReceiptPayload(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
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


def classify_fail_closed_rejection(text: str) -> str | None:
    """Classifica erros fail-closed (sem retry) a partir do texto de resposta/erro."""
    normalized = text.lower()
    for code in FAIL_CLOSED_REJECTION_CODES:
        if code.lower() in normalized:
            return code
    if is_sponsor_exhausted(text):
        return REJECTED_SPONSOR_EXHAUSTED
    return None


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
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _default_runner(cmd: Sequence[str], timeout_seconds: float) -> subprocess.CompletedProcess[str]:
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

        Retorna `True` em caso de sucesso, ou `False` em falha fechada quando:
        - `emitter_address` ou `signature` estiver ausente/vazio antes do broadcast;
        - `signature` em base64 for malformada, não tiver 64 bytes ou possuir `s`
          alto com `normalize_signature=False` (sem chamar RPC);
        - a Juno rejeitar com `REJECTED_UNKNOWN_EMITTER`,
          `REJECTED_INVALID_SIGNATURE`, `REJECTED_UNAUTHORIZED_RELAYER`,
          `REJECTED_HIGH_S_SIGNATURE`, `REJECTED_RATE_LIMIT_EXCEEDED` ou
          esgotamento de patrocinador (`REJECTED_SPONSOR_EXHAUSTED`, sem retry);
        - todas as tentativas para erros transitórios se esgotarem.
        """
        missing = _missing_emitter_fields(
            emitter_address=getattr(payload, "emitter_address", None),
            signature=getattr(payload, "signature", None),
        )
        if missing:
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
        cmd = build_junod_execute_cmd(self.config, msg)
        total_attempts = 1 + self.config.max_retries

        for attempt in range(1, total_attempts + 1):
            try:
                result = self._runner(cmd, self.config.timeout_seconds)
            except Exception as exc:  # noqa: BLE001 — fronteira do relayer classifica qualquer erro RPC/CLI como fail-closed ou transitório
                detail = _extract_exception_text(exc)
                rejection = classify_fail_closed_rejection(detail)
                if rejection is not None:
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        rejection,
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

                if outcome != "transient":
                    self._logger.error(
                        "%s: falha fechada ao ancorar recibo %s (source_chain=%s): %s",
                        outcome,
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
        emitter_address: str | None = None,
        signature: str | None = None,
    ) -> bool:
        """Valida os campos v1.2 e submete `anchor_receipt` ao `ReceiptAnchor`."""
        missing = _missing_emitter_fields(
            emitter_address=emitter_address,
            signature=signature,
        )
        if missing:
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
    """Função utilitária de alto nível para submeter `anchor_receipt` v1.3 via `x/feepay`."""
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
    )
    relayer = JunoAnchorRelayer(config, runner=runner, sleep_fn=sleep_fn)
    return relayer.anchor_receipt(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Submete `anchor_receipt` (v1.2) ao contrato CosmWasm `ReceiptAnchor` na Juno "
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
        "--emitter-address",
        required=True,
        help="Chave pública secp256k1 em hexadecimal do ActionGate emissor.",
    )
    parser.add_argument(
        "--signature",
        required=True,
        help=(
            "Assinatura compacta ECDSA_SECP256K1 de 64 bytes (r || s, low-s) em "
            "base64 sobre sha256(f'{source_chain}:{receipt_hash}:{timestamp}')."
        ),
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
    parser.add_argument(
        "--strict-low-s",
        action="store_true",
        default=False,
        help=(
            "Rejeita assinaturas high-S antes do broadcast em vez de normalizá-las "
            "automaticamente para low-S."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do relayer de ancoragem Arkhe–Juno (v1.3)."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = _build_arg_parser().parse_args(list(argv) if argv is not None else None)
    ok = anchor_receipt(
        contract_address=args.contract,
        from_key=args.from_key,
        source_chain=args.source_chain,
        receipt_hash=args.receipt_hash,
        timestamp=args.timestamp,
        emitter_address=args.emitter_address,
        signature=args.signature,
        chain_id=args.chain_id,
        node=args.node,
        junod_bin=args.junod_bin,
        gas=args.gas,
        broadcast_mode=args.broadcast_mode,
        keyring_backend=args.keyring_backend,
        max_retries=args.max_retries,
        retry_backoff_seconds=args.retry_backoff_seconds,
        timeout_seconds=args.timeout_seconds,
        normalize_signature=not args.strict_low_s,
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
