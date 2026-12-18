"""Códigos canônicos de rejeição alinhados com `contracts/cosmwasm/receipt-anchor/src/error.rs`."""

from __future__ import annotations

# Todos os 17 códigos `REJECTED_*` do enum `ContractError` em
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

# Código operacional de rejeição para esgotamento de patrocínio `x/feepay`.
REJECTED_SPONSOR_EXHAUSTED = "REJECTED_SPONSOR_EXHAUSTED"
# Código operacional de rejeição para indisponibilidade ou erro de transporte RPC da Juno.
REJECTED_RPC_UNAVAILABLE = "REJECTED_RPC_UNAVAILABLE"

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


def classify_fail_closed_rejection(text: str) -> str | None:
    """Classifica erros fail-closed (sem retry) a partir do texto de resposta/erro."""
    normalized = text.lower()
    for code in FAIL_CLOSED_REJECTION_CODES:
        if code.lower() in normalized:
            return code
    if is_sponsor_exhausted(text):
        return REJECTED_SPONSOR_EXHAUSTED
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
