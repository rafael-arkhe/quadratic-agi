"""Testes unitários do verificador externo independente `tools/verify_receipt.py` (Seam S3)."""

from __future__ import annotations

import ast
from pathlib import Path
import sys

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verify_receipt  # noqa: E402


def test_seam_s3_no_arkhe_imports() -> None:
    """Garante que verify_receipt.py não importa nenhum módulo Python ou Rust do arkhe."""
    source = (TOOLS_DIR / "verify_receipt.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if "arkhe" in alias.name.lower():
                    forbidden.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if "arkhe" in mod.lower():
                forbidden.append(mod)
    assert forbidden == [], f"Seam S3 violated by imports: {forbidden}"


def test_keccak256_known_vector() -> None:
    assert (
        verify_receipt.keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        verify_receipt.keccak256(b"chat(bytes)").hex()[:8]
        == "5277e753"
    )


def test_blake3_known_vector() -> None:
    assert (
        verify_receipt.blake3_hash(b"").hex()
        == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    )
    assert (
        verify_receipt.blake3_hash(b"hello world").hex()
        == "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24"
    )


def test_verify_anchored_receipt_bundle_valid_and_tampered() -> None:
    proposal_hash = "0x" + verify_receipt.keccak256(b"proposal-001").hex()
    model_id = "0x" + verify_receipt.keccak256(b"chatevm-mock-v0").hex()
    chat_seed = "0x" + verify_receipt.keccak256(b"seed-001").hex()
    reply_hash = "0x" + verify_receipt.keccak256(b"reply-001").hex()
    gate_version = "0x" + verify_receipt.keccak256(b"agievm-stage1-v0.1.0").hex()
    policy_id = "0x" + verify_receipt.keccak256(b"policy-stage1").hex()
    sig_scheme = "0x" + verify_receipt.keccak256(b"ECDSA_SECP256K1").hex()

    receipt_hash = verify_receipt.compute_action_gate_receipt_hash(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=1,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=gate_version,
        policy_id=policy_id,
        signature_scheme=sig_scheme,
    )

    leaf0 = bytes.fromhex(receipt_hash[2:])
    leaf1 = verify_receipt.blake3_hash(b"second-leaf")
    peak0 = verify_receipt.hash_mmr_node(
        verify_receipt.hash_mmr_leaf(leaf0),
        verify_receipt.hash_mmr_leaf(leaf1),
    )
    onchain_root = "0x" + verify_receipt.bag_mmr_peaks([peak0]).hex()

    bundle = {
        "onchain_root": onchain_root,
        "receipt": {
            "receipt_hash": receipt_hash,
            "proposal_hash": proposal_hash,
            "model_id": model_id,
            "nonce": 1,
            "chat_seed": chat_seed,
            "reply_hash": reply_hash,
            "gate_version": gate_version,
            "policy_id": policy_id,
            "signature_scheme": sig_scheme,
        },
        "mmr_proof": {
            "leaf_digest": receipt_hash,
            "siblings": [
                {"side": "right", "hash": "0x" + verify_receipt.hash_mmr_leaf(leaf1).hex()}
            ],
            "peaks": ["0x" + peak0.hex()],
            "peak_index": 0,
        },
    }

    ok, errors = verify_receipt.verify_anchored_receipt_bundle(bundle)
    assert ok, f"expected valid bundle, got errors: {errors}"

    # Adulterar a raiz on-chain deve falhar a verificação.
    tampered = dict(bundle, onchain_root="0x" + ("ff" * 32))
    ok_bad, bad_errors = verify_receipt.verify_anchored_receipt_bundle(tampered)
    assert not ok_bad
    assert any("mmr_root_mismatch" in err for err in bad_errors)
