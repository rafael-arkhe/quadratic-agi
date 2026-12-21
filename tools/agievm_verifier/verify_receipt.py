#!/usr/bin/env python3
"""Wrapper fino de compatibilidade para `agievm-verify` / `agievm_verifier.cli` (zero-`arkhe`, zero-`web3`)."""

from __future__ import annotations

import sys
from pathlib import Path

# Permite executar `python3 tools/agievm_verifier/verify_receipt.py` sem instalação prévia.
_SRC_DIR = Path(__file__).resolve().parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from agievm_verifier.cli import (  # noqa: E402
    ERROR_CLI_USAGE,
    ERROR_INVALID_RECEIPT_JSON,
    ERROR_RECONCILIATION_REQUIRED,
    ERROR_RPC_PROTOCOL,
    ERROR_RPC_TRANSPORT,
    ERROR_TRUSTED_BASE_MISMATCH,
    ERROR_VERIFICATION_MISMATCH,
    EXIT_CLI_USAGE,
    EXIT_OK,
    EXIT_RPC_ERROR,
    EXIT_USAGE_ERROR,
    EXIT_VERIFICATION_ERROR,
    EXIT_VERIFICATION_FAILED,
    ErrorCodes,
    ExitCodes,
    ReceiptReconciliationRecord,
    ReconciliationState,
    VerificationError,
    VerifierErrorCode,
    build_agievm_verifier_trusted_base_manifest,
    main,
    verify_receipt,
)

__all__ = [
    "ERROR_CLI_USAGE",
    "ERROR_INVALID_RECEIPT_JSON",
    "ERROR_RECONCILIATION_REQUIRED",
    "ERROR_RPC_PROTOCOL",
    "ERROR_RPC_TRANSPORT",
    "ERROR_TRUSTED_BASE_MISMATCH",
    "ERROR_VERIFICATION_MISMATCH",
    "EXIT_CLI_USAGE",
    "EXIT_OK",
    "EXIT_RPC_ERROR",
    "EXIT_USAGE_ERROR",
    "EXIT_VERIFICATION_ERROR",
    "EXIT_VERIFICATION_FAILED",
    "ErrorCodes",
    "ExitCodes",
    "ReceiptReconciliationRecord",
    "ReconciliationState",
    "VerificationError",
    "VerifierErrorCode",
    "build_agievm_verifier_trusted_base_manifest",
    "main",
    "verify_receipt",
]

if __name__ == "__main__":
    raise SystemExit(main())
