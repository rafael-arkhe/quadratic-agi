"""Testes unitários do verificador externo `scripts/verify_receipt.py` (Seam S3)."""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_receipt


def _make_log(
    receipt_hash: str,
    parent_hash: str,
    model_id: str,
    chat_seed: str,
    sequence: int,
    mmr_root: str,
) -> dict:
    data = (
        bytes.fromhex(chat_seed[2:])
        + sequence.to_bytes(32, "big")
        + bytes.fromhex(mmr_root[2:])
    )
    return {
        "address": "0x000000000000000000000000000000000000a11c",
        "blockNumber": hex(sequence),
        "transactionHash": verify_receipt.keccak256_hex(f"tx-{sequence}".encode()),
        "topics": [
            verify_receipt.RECEIPT_ANCHORED_TOPIC0,
            receipt_hash,
            parent_hash,
            model_id,
        ],
        "data": "0x" + data.hex(),
    }


def _encode_answer(read: bytes, reply: bytes, seed_hex: str) -> str:
    def _pad(b: bytes) -> bytes:
        rem = len(b) % 32
        return b if rem == 0 else b + (b"\x00" * (32 - rem))

    read_enc = len(read).to_bytes(32, "big") + _pad(read)
    reply_enc = len(reply).to_bytes(32, "big") + _pad(reply)
    read_offset = 96
    reply_offset = read_offset + len(read_enc)
    body = (
        read_offset.to_bytes(32, "big")
        + reply_offset.to_bytes(32, "big")
        + bytes.fromhex(seed_hex[2:])
        + read_enc
        + reply_enc
    )
    return "0x" + ((32).to_bytes(32, "big") + body).hex()


class VerifyReceiptTests(unittest.TestCase):
    def test_no_arkhe_imports_seam_s3(self):
        source = (SCRIPTS_DIR / "verify_receipt.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        for mod in imported:
            self.assertFalse(
                mod == "arkhe" or mod.startswith(("arkhe.", "arkhe_")),
                f"Seam S3 violado: verify_receipt.py não pode importar {mod!r}",
            )

    def test_valid_two_receipt_chain_and_replay(self):
        model_id = verify_receipt.keccak256_hex(b"chatevm-mock-v0")
        r1 = verify_receipt.keccak256_hex(b"receipt-1")
        r2 = verify_receipt.keccak256_hex(b"receipt-2")
        s1 = verify_receipt.keccak256_hex(b"seed-1")
        s2 = verify_receipt.keccak256_hex(b"seed-2")
        mmr1 = verify_receipt.compute_mmr_root([r1])
        mmr2 = verify_receipt.compute_mmr_root([r1, r2])

        logs = [
            _make_log(r1, verify_receipt.ZERO_BYTES32_HEX, model_id, s1, 1, mmr1),
            _make_log(r2, r1, model_id, s2, 2, mmr2),
        ]
        prompt2 = b"cycle-2:OPTIMIZE_CONGESTION"
        reply2 = b"agievm-stage1-reply"

        def transport(method: str, params: list):
            if method == "eth_getLogs":
                return logs
            if method == "eth_call":
                return _encode_answer(prompt2, reply2, s2)
            raise AssertionError(f"método inesperado: {method}")

        ok, receipts, errors = verify_receipt.fetch_and_verify_receipts(
            anchor_address="0x000000000000000000000000000000000000a11c",
            transport=transport,
        )
        self.assertTrue(ok, errors)
        self.assertEqual(len(receipts), 2)
        self.assertEqual(receipts[1].parent_hash, r1)

        replay_res = verify_receipt.verify_receipt_replay(
            receipt=receipts[1],
            model_address="0x000000000000000000000000000000000000b0b0",
            prompt=prompt2,
            expected_reply_hash=verify_receipt.keccak256_hex(reply2),
            transport=transport,
        )
        self.assertTrue(replay_res.ok, replay_res.error)
        self.assertEqual(replay_res.seed, s2)

    def test_tampered_parent_or_mmr_fails_closed(self):
        model_id = verify_receipt.keccak256_hex(b"chatevm-mock-v0")
        r1 = verify_receipt.keccak256_hex(b"receipt-1")
        r2 = verify_receipt.keccak256_hex(b"receipt-2")
        s1 = verify_receipt.keccak256_hex(b"seed-1")
        s2 = verify_receipt.keccak256_hex(b"seed-2")
        mmr1 = verify_receipt.compute_mmr_root([r1])
        bad_mmr = verify_receipt.keccak256_hex(b"tampered-mmr")

        bad_logs = [
            _make_log(r1, verify_receipt.ZERO_BYTES32_HEX, model_id, s1, 1, mmr1),
            _make_log(r2, verify_receipt.ZERO_BYTES32_HEX, model_id, s2, 2, bad_mmr),
        ]
        ok, _, errors = verify_receipt.fetch_and_verify_receipts(
            anchor_address="0x000000000000000000000000000000000000a11c",
            transport=lambda m, p: bad_logs,
        )
        self.assertFalse(ok)
        self.assertTrue(any("parentHash" in err for err in errors))
        self.assertTrue(any("mmrRoot" in err for err in errors))


if __name__ == "__main__":
    unittest.main()
