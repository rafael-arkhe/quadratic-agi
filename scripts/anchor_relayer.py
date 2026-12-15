#!/usr/bin/env python3
"""Thin CLI and re-export shim delegating to `quadratic_agi.anchor_relayer`."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType


def _load_canonical() -> ModuleType:
    try:
        from quadratic_agi import anchor_relayer as mod

        return mod
    except (ImportError, SyntaxError):
        path = (
            Path(__file__).resolve().parents[1]
            / "packages"
            / "quadratic-agi"
            / "src"
            / "quadratic_agi"
            / "anchor_relayer.py"
        )
        spec = importlib.util.spec_from_file_location("quadratic_agi_anchor_relayer", path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("quadratic_agi_anchor_relayer", mod)
        spec.loader.exec_module(mod)
        return mod


_canonical = _load_canonical()

CANONICAL_REJECTION_CODES = _canonical.CANONICAL_REJECTION_CODES
DEFAULT_CHAIN_ID = _canonical.DEFAULT_CHAIN_ID
DEFAULT_FEEPAY_WALLET_LIMIT = _canonical.DEFAULT_FEEPAY_WALLET_LIMIT
DEFAULT_FEEPAY_ZERO_FEE = _canonical.DEFAULT_FEEPAY_ZERO_FEE
FAIL_CLOSED_REJECTION_CODES = _canonical.FAIL_CLOSED_REJECTION_CODES
RECEIPT_ANCHORED_SIGNATURE = _canonical.RECEIPT_ANCHORED_SIGNATURE
RECEIPT_ANCHORED_TOPIC0 = _canonical.RECEIPT_ANCHORED_TOPIC0
REJECTED_AXELAR_NOT_CONFIGURED = _canonical.REJECTED_AXELAR_NOT_CONFIGURED
REJECTED_DUPLICATE_RECEIPT = _canonical.REJECTED_DUPLICATE_RECEIPT
REJECTED_HIGH_S_SIGNATURE = _canonical.REJECTED_HIGH_S_SIGNATURE
REJECTED_INVALID_SIGNATURE = _canonical.REJECTED_INVALID_SIGNATURE
REJECTED_INVALID_TRUST_DECLARATION = _canonical.REJECTED_INVALID_TRUST_DECLARATION
REJECTED_RATE_LIMIT_EXCEEDED = _canonical.REJECTED_RATE_LIMIT_EXCEEDED
REJECTED_SPONSOR_EXHAUSTED = _canonical.REJECTED_SPONSOR_EXHAUSTED
REJECTED_UNAUTHORIZED_AXELAR_SOURCE = _canonical.REJECTED_UNAUTHORIZED_AXELAR_SOURCE
REJECTED_UNAUTHORIZED_RELAYER = _canonical.REJECTED_UNAUTHORIZED_RELAYER
REJECTED_UNKNOWN_EMITTER = _canonical.REJECTED_UNKNOWN_EMITTER
SECP256K1_HALF_N = _canonical.SECP256K1_HALF_N
SECP256K1_N = _canonical.SECP256K1_N
ActionGateEventWatcher = _canonical.ActionGateEventWatcher
AnchorRelayer = _canonical.AnchorRelayer
AnchorRelayerConfig = _canonical.AnchorRelayerConfig
EvmReceiptEvent = _canonical.EvmReceiptEvent
JunoReceiptAnchorClient = _canonical.JunoReceiptAnchorClient
RelayerTelemetry = _canonical.RelayerTelemetry
canonical_receipt_digest = _canonical.canonical_receipt_digest
decode_receipt_anchored_log = _canonical.decode_receipt_anchored_log
is_low_s = _canonical.is_low_s
keccak256_hex = _canonical.keccak256_hex
normalize_low_s = _canonical.normalize_low_s
sign_receipt_low_s = _canonical.sign_receipt_low_s
validate_trust_declaration = _canonical.validate_trust_declaration
main = _canonical.validate_manifest_cli

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
