"""Núcleo canônico stdlib-only de derivação e verificação de recibos AGI-N1 (19 campos).

O verificador autônomo S3 de recibos AGIEVM foi unificado em `scripts/verify_receipt.py`
e o cliente Python AGIEVM foi consolidado em `packages/agievm-client`.
"""

from .agi_n1_receipt_canon import (
    AGI_N1_RECEIPT_SEALED_EVENT_SIGNATURE,
    AGI_N1_RECEIPT_SEALED_TOPIC0,
    ReceiptV19Fields,
    decode_agi_n1_receipt_sealed_log,
    derive_stage0_decision_fail_closed,
    rederive_agi_n1_receipt_hash,
)

__all__ = [
    "AGI_N1_RECEIPT_SEALED_EVENT_SIGNATURE",
    "AGI_N1_RECEIPT_SEALED_TOPIC0",
    "ReceiptV19Fields",
    "decode_agi_n1_receipt_sealed_log",
    "derive_stage0_decision_fail_closed",
    "rederive_agi_n1_receipt_hash",
]
