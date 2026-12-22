"""Códigos canônicos de rejeição alinhados com `contracts/cosmwasm/receipt-anchor/src/error.rs`."""

from __future__ import annotations

import json
import re
import subprocess
import urllib.error

# Todos os 21 códigos `REJECTED_*` do enum `ContractError` em
# `rafael-arkhe/arkhe-chain:contracts/cosmwasm/receipt-anchor/src/error.rs`.
REJECTED_UNAUTHORIZED_RELAYER = "REJECTED_UNAUTHORIZED_RELAYER"
REJECTED_UNAUTHORIZED_ADMIN = "REJECTED_UNAUTHORIZED_ADMIN"
REJECTED_UNKNOWN_EMITTER = "REJECTED_UNKNOWN_EMITTER"
REJECTED_HIGH_S_SIGNATURE = "REJECTED_HIGH_S_SIGNATURE"
REJECTED_INVALID_SIGNATURE = "REJECTED_INVALID_SIGNATURE"
REJECTED_RATE_LIMIT_EXCEEDED = "REJECTED_RATE_LIMIT_EXCEEDED"
REJECTED_INVALID_RATE_LIMIT = "REJECTED_INVALID_RATE_LIMIT"
REJECTED_AXELAR_NOT_CONFIGURED = "REJECTED_AXELAR_NOT_CONFIGURED"
REJECTED_UNAUTHORIZED_AXELAR_SOURCE = "REJECTED_UNAUTHORIZED_AXELAR_SOURCE"
REJECTED_INVALID_TRUST_DECLARATION = "REJECTED_INVALID_TRUST_DECLARATION"
REJECTED_INVALID_AXELAR_PAYLOAD = "REJECTED_INVALID_AXELAR_PAYLOAD"
REJECTED_EMPTY_ALLOWLIST = "REJECTED_EMPTY_ALLOWLIST"
REJECTED_EMPTY_EMITTER_ALLOWLIST = "REJECTED_EMPTY_EMITTER_ALLOWLIST"
REJECTED_INVALID_EMITTER_PUBKEY = "REJECTED_INVALID_EMITTER_PUBKEY"
REJECTED_INVALID_INPUT = "REJECTED_INVALID_INPUT"
REJECTED_DUPLICATE_RECEIPT = "REJECTED_DUPLICATE_RECEIPT"
REJECTED_UNEXPECTED_FUNDS = "REJECTED_UNEXPECTED_FUNDS"
REJECTED_UNVERIFIED_EVIDENCE = "REJECTED_UNVERIFIED_EVIDENCE"
REJECTED_MISSING_PREREG_COMMITMENT = "REJECTED_MISSING_PREREG_COMMITMENT"
REJECTED_DUPLICATE_PREREG_COMMITMENT = "REJECTED_DUPLICATE_PREREG_COMMITMENT"
REJECTED_INVALID_PREREG_COMMITMENT = "REJECTED_INVALID_PREREG_COMMITMENT"

# Código operacional de rejeição para esgotamento de patrocínio `x/feepay`.
REJECTED_SPONSOR_EXHAUSTED = "REJECTED_SPONSOR_EXHAUSTED"
# Código operacional de rejeição para indisponibilidade ou erro de transporte RPC da Juno.
REJECTED_RPC_UNAVAILABLE = "REJECTED_RPC_UNAVAILABLE"
# Código operacional fail-closed de vivacidade indeterminada (`x/clock` v2 / `SafetyPlane`).
REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"

CONTRACT_REJECTION_CODES: tuple[str, ...] = (
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_UNAUTHORIZED_ADMIN,
    REJECTED_UNKNOWN_EMITTER,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_INVALID_RATE_LIMIT,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_UNAUTHORIZED_AXELAR_SOURCE,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_INVALID_AXELAR_PAYLOAD,
    REJECTED_EMPTY_ALLOWLIST,
    REJECTED_EMPTY_EMITTER_ALLOWLIST,
    REJECTED_INVALID_EMITTER_PUBKEY,
    REJECTED_INVALID_INPUT,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_UNEXPECTED_FUNDS,
    REJECTED_UNVERIFIED_EVIDENCE,
    REJECTED_MISSING_PREREG_COMMITMENT,
    REJECTED_DUPLICATE_PREREG_COMMITMENT,
    REJECTED_INVALID_PREREG_COMMITMENT,
)

# Todos os códigos terminais fail-closed (nunca devem acionar retry automático).
FAIL_CLOSED_REJECTION_CODES: tuple[str, ...] = CONTRACT_REJECTION_CODES

CANONICAL_REJECTION_CODES: frozenset[str] = frozenset(
    (*CONTRACT_REJECTION_CODES, REJECTED_SPONSOR_EXHAUSTED, REJECTED_RPC_UNAVAILABLE)
)

KNOWN_REJECTION_CODES: tuple[str, ...] = (
    *CONTRACT_REJECTION_CODES,
    REJECTED_SPONSOR_EXHAUSTED,
    REJECTED_RPC_UNAVAILABLE,
)

SPONSOR_EXHAUSTED_MARKERS: tuple[str, ...] = (
    "sponsor exhausted",
    "out of gas",
    "wallet limit",
    "insufficient sponsor",
    "insufficient funds",
    "contract balance",
)

# Marcadores estritos usados pelo relayer `junod` para evitar falso positivo em mensagens genéricas.
JUNOD_SPONSOR_EXHAUSTED_MARKERS: tuple[str, ...] = (
    "sponsor exhausted",
    "out of gas",
    "wallet limit",
    "insufficient sponsor",
)


class RelayerRejectionError(RuntimeError):
    """Erro determinístico contendo o código canônico de rejeição do relayer ou contrato."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail


def is_sponsor_exhausted(text: str) -> bool:
    """Retorna `True` se o texto indicar esgotamento do patrocinador `x/feepay`."""
    normalized = text.lower()
    return any(marker in normalized for marker in JUNOD_SPONSOR_EXHAUSTED_MARKERS)


_GENERIC_REJECTED_PATTERN = re.compile(r"\b(REJECTED_[A-Z0-9_]+)\b")


def classify_fail_closed_rejection(text: str) -> str | None:
    """Classifica erros fail-closed (sem retry) a partir do texto de resposta/erro."""
    normalized = text.lower()
    for code in FAIL_CLOSED_REJECTION_CODES:
        if code.lower() in normalized:
            return code
    if is_sponsor_exhausted(text):
        return REJECTED_SPONSOR_EXHAUSTED
    match = _GENERIC_REJECTED_PATTERN.search(text.upper())
    if match is not None:
        matched_code = match.group(1)
        if matched_code != REJECTED_RPC_UNAVAILABLE:
            return matched_code
    return None


def extract_rejection_reason_code(
    raw_error: str, *, default: str = "REJECTED_UNKNOWN_ERROR"
) -> str:
    """Extrai o código canônico de rejeição a partir de uma resposta de erro da Juno."""
    classified = classify_fail_closed_rejection(raw_error)
    if classified is not None:
        return classified
    lowered = raw_error.lower()
    if any(marker in lowered for marker in (*SPONSOR_EXHAUSTED_MARKERS, "feepay", "sponsor")):
        return REJECTED_SPONSOR_EXHAUSTED
    return default


# Códigos de saída semânticos e determinísticos para automação da CLI.
EXIT_CODE_OK = 0
EXIT_CODE_ERROR = 1
EXIT_CODE_USAGE = 2
EXIT_CODE_TRANSPORT = 3
EXIT_CODE_VALIDATION = 4
EXIT_CODE_ANCHOR = 5

EXIT_CODES: dict[str, int] = {
    "ok": EXIT_CODE_OK,
    "error": EXIT_CODE_ERROR,
    "usage": EXIT_CODE_USAGE,
    "transport": EXIT_CODE_TRANSPORT,
    "validation": EXIT_CODE_VALIDATION,
    "anchor": EXIT_CODE_ANCHOR,
    # Erros de transporte / rede / RPC.
    REJECTED_RPC_UNAVAILABLE: EXIT_CODE_TRANSPORT,
    # Erros de validação / entrada / manifesto.
    REJECTED_INVALID_INPUT: EXIT_CODE_VALIDATION,
    REJECTED_INVALID_TRUST_DECLARATION: EXIT_CODE_VALIDATION,
    REJECTED_INVALID_AXELAR_PAYLOAD: EXIT_CODE_VALIDATION,
    REJECTED_INVALID_EMITTER_PUBKEY: EXIT_CODE_VALIDATION,
    REJECTED_INVALID_RATE_LIMIT: EXIT_CODE_VALIDATION,
    REJECTED_EMPTY_ALLOWLIST: EXIT_CODE_VALIDATION,
    REJECTED_EMPTY_EMITTER_ALLOWLIST: EXIT_CODE_VALIDATION,
    REJECTED_INVALID_PREREG_COMMITMENT: EXIT_CODE_VALIDATION,
    # Erros de assinatura / âncora / rejeição contratual.
    REJECTED_INVALID_SIGNATURE: EXIT_CODE_ANCHOR,
    REJECTED_HIGH_S_SIGNATURE: EXIT_CODE_ANCHOR,
    REJECTED_UNAUTHORIZED_RELAYER: EXIT_CODE_ANCHOR,
    REJECTED_UNAUTHORIZED_ADMIN: EXIT_CODE_ANCHOR,
    REJECTED_UNKNOWN_EMITTER: EXIT_CODE_ANCHOR,
    REJECTED_RATE_LIMIT_EXCEEDED: EXIT_CODE_ANCHOR,
    REJECTED_AXELAR_NOT_CONFIGURED: EXIT_CODE_ANCHOR,
    REJECTED_UNAUTHORIZED_AXELAR_SOURCE: EXIT_CODE_ANCHOR,
    REJECTED_DUPLICATE_RECEIPT: EXIT_CODE_ANCHOR,
    REJECTED_UNEXPECTED_FUNDS: EXIT_CODE_ANCHOR,
    REJECTED_MISSING_PREREG_COMMITMENT: EXIT_CODE_ANCHOR,
    REJECTED_DUPLICATE_PREREG_COMMITMENT: EXIT_CODE_ANCHOR,
    REJECTED_SPONSOR_EXHAUSTED: EXIT_CODE_ANCHOR,
    REJECTED_INDETERMINATE: EXIT_CODE_ANCHOR,
}


def resolve_exit_code(error: BaseException | str | None) -> int:
    """Mapeia determinísticamente um código de rejeição ou exceção para o exit code da CLI."""
    if error is None:
        return EXIT_CODE_OK
    if isinstance(error, str):
        if error in EXIT_CODES:
            return EXIT_CODES[error]
        extracted = extract_rejection_reason_code(error, default="")
        if extracted and extracted in EXIT_CODES:
            return EXIT_CODES[extracted]
        return EXIT_CODE_ERROR
    if isinstance(error, RelayerRejectionError):
        return EXIT_CODES.get(error.reason_code, EXIT_CODE_ERROR)
    if isinstance(
        error,
        (
            ConnectionError,
            TimeoutError,
            subprocess.TimeoutExpired,
            urllib.error.URLError,
        ),
    ):
        return EXIT_CODE_TRANSPORT
    if isinstance(error, (ValueError, TypeError, json.JSONDecodeError, FileNotFoundError)):
        extracted = extract_rejection_reason_code(str(error), default="")
        if extracted and extracted in EXIT_CODES:
            return EXIT_CODES[extracted]
        return EXIT_CODE_VALIDATION
    if isinstance(error, OSError):
        return EXIT_CODE_TRANSPORT
    extracted = extract_rejection_reason_code(str(error), default="")
    if extracted and extracted in EXIT_CODES:
        return EXIT_CODES[extracted]
    return EXIT_CODE_ERROR
