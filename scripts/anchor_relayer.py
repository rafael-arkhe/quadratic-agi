#!/usr/bin/env python3
"""Shim fino de compatibilidade delegando ao pacote canônico `arkhe_juno_relayer`."""

from __future__ import annotations

import sys

from arkhe_juno_relayer import (
    DEFAULT_AXELAR_VALIDATOR_SET_SIZE,
    DEFAULT_FEEPAY_WALLET_LIMIT,
    KNOWN_REJECTION_CODES,
    RECEIPT_ANCHORED_TOPIC0,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_SPONSOR_EXHAUSTED,
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_UNKNOWN_EMITTER,
    SECP256K1_GX,
    SECP256K1_GY,
    SECP256K1_HALF_N,
    SECP256K1_N,
    SECP256K1_P,
    EvmActionGateWatcher,
    EvmAnchoredReceiptEvent,
    JunoReceiptAnchorClient,
    RelayerRejectionError,
    RelayVerificationResult,
    compute_canonical_receipt_digest,
    decode_secp256k1_pubkey,
    derive_compressed_pubkey_hex,
    extract_rejection_reason_code,
    is_low_s,
    main,
    sign_receipt_secp256k1_low_s,
    to_high_s_signature,
    validate_axelar_trust_declaration,
    verify_secp256k1_low_s,
)
from arkhe_juno_relayer import (
    DirectAnchorRelayer as AnchorRelayer,
)
from arkhe_juno_relayer import (
    DirectRelayerConfig as AnchorRelayerConfig,
)
from arkhe_juno_relayer import (
    decode_evm_anchored_receipt_log as decode_receipt_anchored_log,
)

__all__ = [
    "DEFAULT_AXELAR_VALIDATOR_SET_SIZE",
    "DEFAULT_FEEPAY_WALLET_LIMIT",
    "KNOWN_REJECTION_CODES",
    "RECEIPT_ANCHORED_TOPIC0",
    "REJECTED_AXELAR_NOT_CONFIGURED",
    "REJECTED_DUPLICATE_RECEIPT",
    "REJECTED_HIGH_S_SIGNATURE",
    "REJECTED_INVALID_SIGNATURE",
    "REJECTED_RATE_LIMIT_EXCEEDED",
    "REJECTED_SPONSOR_EXHAUSTED",
    "REJECTED_UNAUTHORIZED_RELAYER",
    "REJECTED_UNKNOWN_EMITTER",
    "SECP256K1_GX",
    "SECP256K1_GY",
    "SECP256K1_HALF_N",
    "SECP256K1_N",
    "SECP256K1_P",
    "AnchorRelayer",
    "AnchorRelayerConfig",
    "EvmActionGateWatcher",
    "EvmAnchoredReceiptEvent",
    "JunoReceiptAnchorClient",
    "RelayVerificationResult",
    "RelayerRejectionError",
    "compute_canonical_receipt_digest",
    "decode_receipt_anchored_log",
    "decode_secp256k1_pubkey",
    "derive_compressed_pubkey_hex",
    "extract_rejection_reason_code",
    "is_low_s",
    "main",
    "sign_receipt_secp256k1_low_s",
    "to_high_s_signature",
    "validate_axelar_trust_declaration",
    "verify_secp256k1_low_s",
]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
