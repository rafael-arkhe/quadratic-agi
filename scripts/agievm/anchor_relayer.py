#!/usr/bin/env python3
"""Thin shim delegating `scripts.agievm.anchor_relayer` to `quadratic_agi.anchor_relayer`."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType


def _load_canonical() -> ModuleType:
    try:
        from quadratic_agi import anchor_relayer as mod

        return mod
    except (ImportError, SyntaxError):
        path = (
            Path(__file__).resolve().parents[2]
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
COMPACT_SIGNATURE_LENGTH = _canonical.COMPACT_SIGNATURE_LENGTH
DEFAULT_CHAIN_ID = _canonical.DEFAULT_CHAIN_ID
FAIL_CLOSED_REJECTION_CODES = _canonical.FAIL_CLOSED_REJECTION_CODES
FEEPAY_ZERO_FEE = _canonical.FEEPAY_ZERO_FEE
RECEIPT_ANCHORED_TOPIC0 = _canonical.RECEIPT_ANCHORED_TOPIC0
REJECTED_AXELAR_NOT_CONFIGURED = _canonical.REJECTED_AXELAR_NOT_CONFIGURED
REJECTED_DUPLICATE_RECEIPT = _canonical.REJECTED_DUPLICATE_RECEIPT
REJECTED_HIGH_S_SIGNATURE = _canonical.REJECTED_HIGH_S_SIGNATURE
REJECTED_INVALID_SIGNATURE = _canonical.REJECTED_INVALID_SIGNATURE
REJECTED_RATE_LIMIT_EXCEEDED = _canonical.REJECTED_RATE_LIMIT_EXCEEDED
REJECTED_SPONSOR_EXHAUSTED = _canonical.REJECTED_SPONSOR_EXHAUSTED
REJECTED_UNAUTHORIZED_RELAYER = _canonical.REJECTED_UNAUTHORIZED_RELAYER
REJECTED_UNKNOWN_EMITTER = _canonical.REJECTED_UNKNOWN_EMITTER
SECP256K1_N = _canonical.SECP256K1_N
SECP256K1_N_DIV_2 = _canonical.SECP256K1_N_DIV_2
SPONSOR_EXHAUSTED_MARKERS = _canonical.SPONSOR_EXHAUSTED_MARKERS
AnchorReceiptPayload = _canonical.AnchorReceiptPayload
JunoAnchorRelayer = _canonical.JunoAnchorRelayer
JunoRelayerConfig = _canonical.JunoRelayerConfig
anchor_receipt = _canonical.anchor_receipt
build_anchor_receipt_msg = _canonical.build_anchor_receipt_msg
build_junod_execute_cmd = _canonical.build_junod_execute_cmd
classify_fail_closed_rejection = _canonical.classify_fail_closed_rejection
compute_anchor_receipt_digest = _canonical.compute_anchor_receipt_digest
is_low_s = _canonical.is_low_s
is_sponsor_exhausted = _canonical.is_sponsor_exhausted
normalize_low_s = _canonical.normalize_compact_low_s
validate_trust_declaration = _canonical.validate_trust_declaration
main = _canonical.main

__all__ = ["subprocess"]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
