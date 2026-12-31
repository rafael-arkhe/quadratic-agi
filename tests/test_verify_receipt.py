"""Testes unitários do verificador externo unificado `scripts/verify_receipt.py` (Seam S3)."""

from __future__ import annotations

import ast
import http.server
import json
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from typing import Any, Self

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
VERIFY_SCRIPT = SCRIPTS_DIR / "verify_receipt.py"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_receipt  # noqa: E402


def _make_stage1_log(
    receipt_hash: str,
    parent_hash: str,
    model_id: str,
    chat_seed: str,
    sequence: int,
    mmr_root: str,
) -> dict[str, Any]:
    data = bytes.fromhex(chat_seed[2:]) + sequence.to_bytes(32, "big") + bytes.fromhex(mmr_root[2:])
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


def _make_stage0_log(
    *,
    gate_address: str,
    receipt_hash: str,
    proposal_hash: str,
    model_id: str,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
    gas_used: int = 0,
) -> dict[str, Any]:
    data = (
        bytes.fromhex(chat_seed[2:])
        + gas_used.to_bytes(32, "big")
        + bytes.fromhex(reply_hash[2:])
        + bytes.fromhex(gate_version[2:])
        + bytes.fromhex(policy_id[2:])
        + bytes.fromhex(signature_scheme[2:])
    )
    return {
        "address": gate_address,
        "topics": [
            verify_receipt.STAGE0_RECEIPT_ANCHORED_TOPIC0,
            receipt_hash,
            proposal_hash,
            model_id,
        ],
        "data": "0x" + data.hex(),
    }


def _make_stage3_v2_log(
    *,
    gate_address: str,
    receipt_hash: str,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
    capability_flags: int,
    action_type: int,
    dapp_name: str,
    skill_id: str,
    skill_hash: str,
    proof_scheme_id: str,
    proof_digest: str,
    constitutional_root: str = verify_receipt.ZERO_BYTES32_HEX,
    quorum_digest: str = verify_receipt.ZERO_BYTES32_HEX,
) -> dict[str, Any]:
    dapp_bytes = dapp_name.encode("utf-8")
    pad_len = (32 - (len(dapp_bytes) % 32)) % 32
    dapp_tail = len(dapp_bytes).to_bytes(32, "big") + dapp_bytes + (b"\x00" * pad_len)
    data = (
        nonce.to_bytes(32, "big")
        + bytes.fromhex(chat_seed[2:])
        + bytes.fromhex(reply_hash[2:])
        + bytes.fromhex(gate_version[2:])
        + bytes.fromhex(policy_id[2:])
        + bytes.fromhex(signature_scheme[2:])
        + capability_flags.to_bytes(32, "big")
        + action_type.to_bytes(32, "big")
        + (480).to_bytes(32, "big")
        + bytes.fromhex(skill_id[2:])
        + bytes.fromhex(skill_hash[2:])
        + bytes.fromhex(proof_scheme_id[2:])
        + bytes.fromhex(proof_digest[2:])
        + bytes.fromhex(constitutional_root[2:])
        + bytes.fromhex(quorum_digest[2:])
        + dapp_tail
    )
    return {
        "address": gate_address,
        "topics": [
            verify_receipt.ACTION_RECEIPT_V2_ANCHORED_TOPIC0,
            receipt_hash,
            proposal_hash,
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


def _encode_address(addr: str) -> str:
    raw = bytes.fromhex(addr.removeprefix("0x"))
    return "0x" + ((b"\x00" * 12) + raw).hex()


class _LocalRpcServer:
    def __init__(self, handler_fn: Any) -> None:
        self._handler_fn = handler_fn
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> Self:
        fn = self._handler_fn

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                result = fn(req["method"], req.get("params", []))
                body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result})
                encoded = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


class VerifyReceiptTests(unittest.TestCase):
    def test_stdlib_only_no_arkhe_or_web3_imports_ast(self) -> None:
        def _imported_modules(path: Path) -> list[str]:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            mods: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods.append(node.module)
            return mods

        source = VERIFY_SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(source)
        defined_names = {
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        }
        for removed in (
            "ActionReceiptAnchoredLog",
            "decode_action_receipt_log",
            "decode_stage0_receipt_log",
        ):
            self.assertNotIn(
                removed,
                defined_names,
                f"Codec ABI duplicado {removed!r} deve permanecer removido de verify_receipt.py",
            )

        for mod in _imported_modules(VERIFY_SCRIPT):
            root = mod.split(".")[0]
            self.assertFalse(
                root == "arkhe" or root.startswith("arkhe_") or root == "web3",
                f"Seam S3 violado: verify_receipt.py não pode importar {mod!r}",
            )
            self.assertIn(
                root,
                sys.stdlib_module_names | {"agievm_verifier"},
                f"verify_receipt.py deve importar apenas stdlib ou agievm_verifier (encontrado {mod!r})",
            )

        verifier_src = REPO_ROOT / "tools" / "agievm_verifier" / "src"
        for py_file in sorted(verifier_src.rglob("*.py")):
            for mod in _imported_modules(py_file):
                root = mod.split(".")[0]
                self.assertFalse(
                    root == "arkhe" or root.startswith("arkhe_") or root == "web3",
                    f"Seam S3 violado: {py_file.name} não pode importar {mod!r}",
                )

    def test_stage0_tx_receipt_resolution_and_replay(self) -> None:
        gate_addr = "0x000000000000000000000000000000000000aa01"
        registry_addr = "0x000000000000000000000000000000000000aa02"
        model_addr = "0x000000000000000000000000000000000000aa03"
        tx_hash = verify_receipt.keccak256_hex(b"stage0-tx-1")
        proposal_hash = verify_receipt.keccak256_hex(b"proposal-stage0")
        model_id = verify_receipt.keccak256_hex(b"chatevm-mock-v0")
        chat_seed = verify_receipt.keccak256_hex(b"seed-stage0")
        prompt = b"verificar stage0"
        reply = b"resposta-stage0"
        reply_hash = verify_receipt.keccak256_hex(reply)
        gate_version = verify_receipt.keccak256_hex(b"agievm-stage0-v0.1.0")
        policy_id = verify_receipt.keccak256_hex(b"policy-stage0")
        sig_scheme = verify_receipt.keccak256_hex(b"ECDSA_SECP256K1")
        nonce = 7
        receipt_hash = verify_receipt.compute_action_gate_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
        )
        log = _make_stage0_log(
            gate_address=gate_addr,
            receipt_hash=receipt_hash,
            proposal_hash=proposal_hash,
            model_id=model_id,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
        )

        def transport(method: str, params: list[Any]) -> Any:
            if method == "eth_getTransactionReceipt":
                return {"status": "0x1", "blockNumber": "0x10", "logs": [log]}
            if method == "eth_call":
                to = params[0]["to"].lower()
                if to == gate_addr:
                    return _encode_address(registry_addr)
                if to == registry_addr:
                    return _encode_address(model_addr)
                if to == model_addr:
                    return _encode_answer(prompt, reply, chat_seed)
            raise AssertionError(f"chamada inesperada: {method} {params}")

        res = verify_receipt.verify_stage0_tx_receipt(
            tx_hash=tx_hash,
            prompt=prompt,
            nonce=nonce,
            transport=transport,
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["receipt_hash"], receipt_hash)
        self.assertEqual(res["model_address"], model_addr)

        with self.assertRaises(verify_receipt.VerificationError):
            verify_receipt.verify_stage0_tx_receipt(
                tx_hash=tx_hash,
                prompt=prompt,
                nonce=nonce + 1,
                transport=transport,
            )

    def test_stage1_valid_two_receipt_chain_and_replay(self) -> None:
        model_id = verify_receipt.keccak256_hex(b"chatevm-mock-v0")
        r1 = verify_receipt.keccak256_hex(b"receipt-1")
        r2 = verify_receipt.keccak256_hex(b"receipt-2")
        s1 = verify_receipt.keccak256_hex(b"seed-1")
        s2 = verify_receipt.keccak256_hex(b"seed-2")
        mmr1 = verify_receipt.compute_mmr_root([r1])
        mmr2 = verify_receipt.compute_mmr_root([r1, r2])

        logs = [
            _make_stage1_log(r1, verify_receipt.ZERO_BYTES32_HEX, model_id, s1, 1, mmr1),
            _make_stage1_log(r2, r1, model_id, s2, 2, mmr2),
        ]
        prompt2 = b"cycle-2:OPTIMIZE_CONGESTION"
        reply2 = b"agievm-stage1-reply"

        def transport(method: str, params: list[Any]) -> Any:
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

    def test_stage1_tampered_parent_or_mmr_fails_closed(self) -> None:
        model_id = verify_receipt.keccak256_hex(b"chatevm-mock-v0")
        r1 = verify_receipt.keccak256_hex(b"receipt-1")
        r2 = verify_receipt.keccak256_hex(b"receipt-2")
        s1 = verify_receipt.keccak256_hex(b"seed-1")
        s2 = verify_receipt.keccak256_hex(b"seed-2")
        mmr1 = verify_receipt.compute_mmr_root([r1])
        bad_mmr = verify_receipt.keccak256_hex(b"tampered-mmr")

        bad_logs = [
            _make_stage1_log(r1, verify_receipt.ZERO_BYTES32_HEX, model_id, s1, 1, mmr1),
            _make_stage1_log(r2, verify_receipt.ZERO_BYTES32_HEX, model_id, s2, 2, bad_mmr),
        ]
        ok, _, errors = verify_receipt.fetch_and_verify_receipts(
            anchor_address="0x000000000000000000000000000000000000a11c",
            transport=lambda m, p: bad_logs,
        )
        self.assertFalse(ok)
        self.assertTrue(any("parentHash" in err for err in errors))
        self.assertTrue(any("mmrRoot" in err for err in errors))

    def test_stage3_skill_bound_10_field_receipt(self) -> None:
        gate_addr = "0x000000000000000000000000000000000000bb01"
        model_addr = "0x000000000000000000000000000000000000bb02"
        proposal_hash = verify_receipt.keccak256_hex(b"proposal-stage3")
        model_id = verify_receipt.keccak256_hex(b"chatevm-stage3-v1")
        chat_seed = verify_receipt.keccak256_hex(b"seed-stage3")
        prompt = b"stage3 prompt"
        reply = b"stage3 reply"
        reply_hash = verify_receipt.keccak256_hex(reply)
        gate_version = verify_receipt.keccak256_hex(b"agievm-stage3-v1.5.0")
        policy_id = verify_receipt.keccak256_hex(b"policy-stage3")
        sig_scheme = verify_receipt.keccak256_hex(b"ECDSA_SECP256K1")
        skill_id = verify_receipt.keccak256_hex(b"skill.swap.v1")
        skill_hash = verify_receipt.keccak256_hex(b"skill-sha256-v1")
        nonce = 42

        skill_receipt_hash = verify_receipt.compute_stage3_skill_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
            skill_id=skill_id,
            skill_hash=skill_hash,
        )
        skill_log = _make_stage0_log(
            gate_address=gate_addr,
            receipt_hash=skill_receipt_hash,
            proposal_hash=proposal_hash,
            model_id=model_id,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
        )

        def skill_transport(method: str, params: list[Any]) -> Any:
            if method == "eth_getTransactionReceipt":
                return {"status": "0x1", "blockNumber": "0x20", "logs": [skill_log]}
            if method == "eth_call":
                return _encode_answer(prompt, reply, chat_seed)
            raise AssertionError(method)

        skill_res = verify_receipt.verify_stage3_tx_receipt(
            tx_hash=verify_receipt.keccak256_hex(b"tx-skill"),
            prompt=prompt,
            nonce=nonce,
            model_address=model_addr,
            skill_id=skill_id,
            skill_hash=skill_hash,
            transport=skill_transport,
        )
        self.assertTrue(skill_res["valid"])
        self.assertEqual(skill_res["variant"], "skill-bound-10-field")
        self.assertEqual(skill_res["receipt_hash"], skill_receipt_hash)

    def test_verify_stage3_v2_anchored_event_matches_canonical_action_gate(self) -> None:
        # 1. Remoção do evento legado inexistente em ActionGate.sol (delete first, then add)
        self.assertFalse(hasattr(verify_receipt, "ACTION_RECEIPT_ANCHORED_SIGNATURE"))
        self.assertFalse(hasattr(verify_receipt, "ActionReceiptAnchoredLog"))
        self.assertFalse(hasattr(verify_receipt, "decode_action_receipt_log"))

        # 2. Alinhamento 1:1 com ABI canônico ActionGate.json
        abi_path = (
            REPO_ROOT
            / "tools"
            / "agievm_verifier"
            / "src"
            / "agievm_verifier"
            / "abi"
            / "ActionGate.json"
        )
        abi_doc = json.loads(abi_path.read_text(encoding="utf-8"))
        abi_items = abi_doc["abi"] if isinstance(abi_doc, dict) else abi_doc
        v2_event_abi = next(
            item
            for item in abi_items
            if item.get("type") == "event" and item.get("name") == "ActionReceiptV2Anchored"
        )
        canonical_sig = (
            "ActionReceiptV2Anchored("
            + ",".join(inp["type"] for inp in v2_event_abi["inputs"])
            + ")"
        )
        self.assertEqual(len(v2_event_abi["inputs"]), 22)
        self.assertEqual(sum(1 for inp in v2_event_abi["inputs"] if inp.get("indexed")), 3)
        self.assertEqual(verify_receipt.ACTION_RECEIPT_V2_ANCHORED_SIGNATURE, canonical_sig)
        self.assertEqual(
            verify_receipt.ACTION_RECEIPT_V2_ANCHORED_TOPIC0,
            verify_receipt.keccak256_hex(canonical_sig.encode("utf-8")),
        )

        # 3. Paridade direta com tools/agievm_verifier (sem acoplar verify_receipt.py)
        verifier_src = str(REPO_ROOT / "tools" / "agievm_verifier" / "src")
        if verifier_src not in sys.path:
            sys.path.insert(0, verifier_src)
        import importlib.util  # noqa: PLC0415
        import types  # noqa: PLC0415
        from unittest import mock  # noqa: PLC0415

        if importlib.util.find_spec("eth_hash") is None:
            eth_hash_pkg = types.ModuleType("eth_hash")
            eth_hash_auto = types.ModuleType("eth_hash.auto")
            eth_hash_auto.keccak = verify_receipt.keccak256  # type: ignore[attr-defined]
            eth_hash_pkg.auto = eth_hash_auto  # type: ignore[attr-defined]
            with mock.patch.dict(
                sys.modules,
                {"eth_hash": eth_hash_pkg, "eth_hash.auto": eth_hash_auto},
            ):
                from agievm_verifier import abi as verifier_abi  # noqa: PLC0415
        else:
            from agievm_verifier import abi as verifier_abi  # noqa: PLC0415

        self.assertEqual(
            verify_receipt.ACTION_RECEIPT_V2_ANCHORED_SIGNATURE,
            verifier_abi.ACTION_RECEIPT_V2_ANCHORED_SIGNATURE,
        )
        self.assertEqual(
            verify_receipt.ACTION_RECEIPT_V2_ANCHORED_TOPIC0,
            "0x" + verifier_abi.ACTION_RECEIPT_V2_ANCHORED_TOPIC.hex(),
        )

        gate_addr = "0x000000000000000000000000000000000000bb01"
        model_addr = "0x000000000000000000000000000000000000bb02"
        proposal_hash = verify_receipt.keccak256_hex(b"proposal-stage3-v2")
        model_id = verify_receipt.keccak256_hex(b"chatevm-stage3-v2")
        chat_seed = verify_receipt.keccak256_hex(b"seed-stage3-v2")
        prompt = b"stage3 v2 prompt"
        reply = b"stage3 v2 reply"
        reply_hash = verify_receipt.keccak256_hex(reply)
        gate_version = verify_receipt.keccak256_hex(b"agievm-stage3-v2.0.0")
        policy_id = verify_receipt.keccak256_hex(b"policy-stage3-v2")
        sig_scheme = verify_receipt.keccak256_hex(b"ECDSA_SECP256K1")
        capability_flags = 0b111
        action_type = 2
        dapp_name = "arkhe-dex-v2"
        skill_id = verify_receipt.keccak256_hex(b"skill.swap.v2")
        skill_hash = verify_receipt.keccak256_hex(b"skill-sha256-v2")
        proof_scheme_id = verify_receipt.keccak256_hex(b"BN254_GROTH16")
        proof_digest = verify_receipt.keccak256_hex(b"proof-digest-v2")
        constitutional_root = verify_receipt.keccak256_hex(b"s6-constitutional-root")
        quorum_digest = verify_receipt.keccak256_hex(b"s6-quorum-digest")
        nonce = 99

        # Paridade de receiptHash V2 (15 campos sem S6 e 17 campos com S6)
        hash_15_script = verify_receipt.compute_stage3_v2_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
            capability_flags=capability_flags,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_id=skill_id,
            skill_hash=skill_hash,
            proof_scheme_id=proof_scheme_id,
            proof_digest=proof_digest,
        )
        hash_15_pkg = (
            "0x"
            + verifier_abi.compute_receipt_hash_v2(
                proposal_hash=proposal_hash,
                model_id=model_id,
                nonce=nonce,
                chat_seed=chat_seed,
                reply_hash=reply_hash,
                gate_version=gate_version,
                policy_id=policy_id,
                signature_scheme=sig_scheme,
                capability_flags=capability_flags,
                action_type=action_type,
                dapp_name=dapp_name,
                skill_id=skill_id,
                skill_hash=skill_hash,
                proof_scheme_id=proof_scheme_id,
                proof_digest=proof_digest,
            ).hex()
        )
        self.assertEqual(hash_15_script, hash_15_pkg)

        hash_17_script = verify_receipt.compute_stage3_v2_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
            capability_flags=capability_flags,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_id=skill_id,
            skill_hash=skill_hash,
            proof_scheme_id=proof_scheme_id,
            proof_digest=proof_digest,
            constitutional_root=constitutional_root,
            quorum_digest=quorum_digest,
        )
        hash_17_pkg = (
            "0x"
            + verifier_abi.compute_receipt_hash_v2(
                proposal_hash=proposal_hash,
                model_id=model_id,
                nonce=nonce,
                chat_seed=chat_seed,
                reply_hash=reply_hash,
                gate_version=gate_version,
                policy_id=policy_id,
                signature_scheme=sig_scheme,
                capability_flags=capability_flags,
                action_type=action_type,
                dapp_name=dapp_name,
                skill_id=skill_id,
                skill_hash=skill_hash,
                proof_scheme_id=proof_scheme_id,
                proof_digest=proof_digest,
                constitutional_root=constitutional_root,
                quorum_digest=quorum_digest,
            ).hex()
        )
        self.assertEqual(hash_17_script, hash_17_pkg)
        self.assertNotEqual(hash_15_script, hash_17_script)

        # Log codificado pelo agievm_verifier decodificado identicamente por scripts/verify_receipt.py
        pkg_event = verifier_abi.ActionReceiptV2AnchoredEvent(
            receipt_hash=bytes.fromhex(hash_17_script[2:]),
            proposal_hash=bytes.fromhex(proposal_hash[2:]),
            model_id=bytes.fromhex(model_id[2:]),
            nonce=nonce,
            chat_seed=bytes.fromhex(chat_seed[2:]),
            reply_hash=bytes.fromhex(reply_hash[2:]),
            gate_version=bytes.fromhex(gate_version[2:]),
            policy_id=bytes.fromhex(policy_id[2:]),
            signature_scheme=bytes.fromhex(sig_scheme[2:]),
            capability_flags=capability_flags,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_id=bytes.fromhex(skill_id[2:]),
            skill_hash=bytes.fromhex(skill_hash[2:]),
            proof_scheme_id=bytes.fromhex(proof_scheme_id[2:]),
            proof_digest=bytes.fromhex(proof_digest[2:]),
            constitutional_root=bytes.fromhex(constitutional_root[2:]),
            quorum_digest=bytes.fromhex(quorum_digest[2:]),
            emitter=gate_addr,
        )
        canonical_rpc_log = verifier_abi.encode_action_receipt_v2_anchored_log(pkg_event, gate_addr)
        decoded_script = verify_receipt.decode_action_receipt_v2_log(canonical_rpc_log)
        decoded_pkg = verifier_abi.decode_action_receipt_v2_anchored_log(canonical_rpc_log)

        self.assertEqual(decoded_script.receipt_hash, "0x" + decoded_pkg.receipt_hash.hex())
        self.assertEqual(decoded_script.proposal_hash, "0x" + decoded_pkg.proposal_hash.hex())
        self.assertEqual(decoded_script.model_id, "0x" + decoded_pkg.model_id.hex())
        self.assertEqual(decoded_script.nonce, decoded_pkg.nonce)
        self.assertEqual(decoded_script.chat_seed, "0x" + decoded_pkg.chat_seed.hex())
        self.assertEqual(decoded_script.reply_hash, "0x" + decoded_pkg.reply_hash.hex())
        self.assertEqual(decoded_script.gate_version, "0x" + decoded_pkg.gate_version.hex())
        self.assertEqual(decoded_script.policy_id, "0x" + decoded_pkg.policy_id.hex())
        self.assertEqual(decoded_script.signature_scheme, "0x" + decoded_pkg.signature_scheme.hex())
        self.assertEqual(decoded_script.capability_flags, decoded_pkg.capability_flags)
        self.assertEqual(decoded_script.action_type, decoded_pkg.action_type)
        self.assertEqual(decoded_script.dapp_name, decoded_pkg.dapp_name)
        self.assertEqual(decoded_script.skill_id, "0x" + decoded_pkg.skill_id.hex())
        self.assertEqual(decoded_script.skill_hash, "0x" + decoded_pkg.skill_hash.hex())
        self.assertEqual(decoded_script.proof_scheme_id, "0x" + decoded_pkg.proof_scheme_id.hex())
        self.assertEqual(decoded_script.proof_digest, "0x" + decoded_pkg.proof_digest.hex())
        self.assertEqual(
            decoded_script.constitutional_root, "0x" + decoded_pkg.constitutional_root.hex()
        )
        self.assertEqual(decoded_script.quorum_digest, "0x" + decoded_pkg.quorum_digest.hex())
        self.assertEqual(decoded_script.gate_address, decoded_pkg.emitter)

        # 4. Fluxo ponta a ponta com ActionReceiptV2Anchored + ReceiptAnchored co-emitidos via CLI + HTTP RPC
        coemitted_base_log = _make_stage0_log(
            gate_address=gate_addr,
            receipt_hash=hash_17_script,
            proposal_hash=proposal_hash,
            model_id=model_id,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
        )

        def v2_handler(method: str, params: list[Any]) -> Any:
            if method == "eth_getTransactionReceipt":
                return {
                    "status": "0x1",
                    "blockNumber": "0x21",
                    "logs": [canonical_rpc_log, coemitted_base_log],
                }
            if method == "eth_call":
                return _encode_answer(prompt, reply, chat_seed)
            raise AssertionError(method)

        with _LocalRpcServer(v2_handler) as rpc:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--mode",
                    "stage3",
                    "--rpc-url",
                    rpc.url,
                    "--tx-hash",
                    verify_receipt.keccak256_hex(b"tx-v2"),
                    "--nonce",
                    str(nonce),
                    "--prompt",
                    prompt.decode("utf-8"),
                    "--model-address",
                    model_addr,
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertTrue(parsed["valid"])
            self.assertEqual(parsed["variant"], "v2-anchored")
            self.assertEqual(parsed["nonce"], nonce)
            self.assertEqual(parsed["dapp_name"], dapp_name)
            self.assertEqual(parsed["capability_flags"], capability_flags)
            self.assertEqual(parsed["constitutional_root"], constitutional_root)
            self.assertEqual(parsed["quorum_digest"], quorum_digest)
            self.assertEqual(parsed["receipt_hash"], hash_17_script)

        # 5. Rejeições fail-closed: nonce divergente, S6 incompleto, data truncada, offset inválido, evento legado
        with self.assertRaises(verify_receipt.VerificationError):
            verify_receipt.verify_stage3_tx_receipt(
                tx_hash=verify_receipt.keccak256_hex(b"tx-v2-bad-nonce"),
                prompt=prompt,
                nonce=nonce + 1,
                model_address=model_addr,
                transport=v2_handler,
            )

        bad_s6_log = _make_stage3_v2_log(
            gate_address=gate_addr,
            receipt_hash=hash_17_script,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
            capability_flags=capability_flags,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_id=skill_id,
            skill_hash=skill_hash,
            proof_scheme_id=proof_scheme_id,
            proof_digest=proof_digest,
            constitutional_root=constitutional_root,
            quorum_digest=verify_receipt.ZERO_BYTES32_HEX,
        )
        with self.assertRaises(verify_receipt.VerificationError):
            verify_receipt.verify_stage3_tx_receipt(
                tx_hash=verify_receipt.keccak256_hex(b"tx-v2-bad-s6"),
                prompt=prompt,
                nonce=nonce,
                model_address=model_addr,
                transport=lambda m, p: {
                    "status": "0x1",
                    "blockNumber": "0x22",
                    "logs": [bad_s6_log],
                },
            )

        truncated_log = dict(canonical_rpc_log, data="0x" + ("00" * 479))
        with self.assertRaises(verify_receipt.VerificationError):
            verify_receipt.decode_action_receipt_v2_log(truncated_log)

        legacy_topic0 = verify_receipt.keccak256_hex(
            b"ActionReceiptAnchored(bytes32,bytes32,bytes32,uint8,string,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
        )
        legacy_log = dict(
            canonical_rpc_log,
            topics=[legacy_topic0, hash_17_script, proposal_hash, model_id],
        )
        with self.assertRaises(verify_receipt.VerificationError):
            verify_receipt.verify_stage3_tx_receipt(
                tx_hash=verify_receipt.keccak256_hex(b"tx-legacy-rejected"),
                prompt=prompt,
                nonce=nonce,
                model_address=model_addr,
                transport=lambda m, p: {
                    "status": "0x1",
                    "blockNumber": "0x23",
                    "logs": [legacy_log],
                },
            )

    def test_verify_stage3_decodes_canonical_action_receipt_v2_anchored(self) -> None:
        """Valida decodificação canônica `ActionReceiptV2Anchored` (18 parâmetros) + `replay()`."""
        from agievm_verifier.abi import (
            ActionReceiptV2AnchoredEvent,
            encode_action_receipt_v2_anchored_log,
            hex_to_bytes,
        )
        from agievm_verifier.client import ReceiptVerificationError, verify_tx_receipt_auto

        gate_addr = "0x000000000000000000000000000000000000cc01"
        registry_addr = "0x000000000000000000000000000000000000cc02"
        model_addr = "0x000000000000000000000000000000000000cc03"
        tx_hash = verify_receipt.keccak256_hex(b"tx-v2-canonical")
        proposal_hash = verify_receipt.keccak256_hex(b"proposal-v2")
        model_id = verify_receipt.keccak256_hex(b"chatevm-v2-canonical")
        chat_seed = verify_receipt.keccak256_hex(b"seed-v2")
        prompt = b"executar swap canonico v2"
        reply = b"resposta-v2-deterministica"
        reply_hash = verify_receipt.keccak256_hex(reply)
        gate_version = verify_receipt.keccak256_hex(b"agievm-stage3-v2.0.0")
        policy_id = verify_receipt.keccak256_hex(b"policy-v2")
        sig_scheme = verify_receipt.keccak256_hex(b"ECDSA_SECP256K1")
        capability_flags = 0x07
        action_type = 2
        dapp_name = "arkhe-dex-v2"
        skill_id = verify_receipt.keccak256_hex(b"skill.swap.v2")
        skill_hash = verify_receipt.keccak256_hex(b"skill-sha256-v2")
        proof_scheme_id = verify_receipt.keccak256_hex(b"PROOF_BN254_GROTH16")
        proof_digest = verify_receipt.keccak256_hex(b"proof-digest-v2")
        constitutional_root = verify_receipt.keccak256_hex(b"constitutional-root-s6")
        quorum_digest = verify_receipt.keccak256_hex(b"quorum-digest-s6")
        nonce = 108

        receipt_hash = verify_receipt.compute_stage3_v2_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=sig_scheme,
            capability_flags=capability_flags,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_id=skill_id,
            skill_hash=skill_hash,
            proof_scheme_id=proof_scheme_id,
            proof_digest=proof_digest,
            constitutional_root=constitutional_root,
            quorum_digest=quorum_digest,
        )

        v2_event = ActionReceiptV2AnchoredEvent(
            receipt_hash=hex_to_bytes(receipt_hash, expected_len=32),
            proposal_hash=hex_to_bytes(proposal_hash, expected_len=32),
            model_id=hex_to_bytes(model_id, expected_len=32),
            nonce=nonce,
            chat_seed=hex_to_bytes(chat_seed, expected_len=32),
            reply_hash=hex_to_bytes(reply_hash, expected_len=32),
            gate_version=hex_to_bytes(gate_version, expected_len=32),
            policy_id=hex_to_bytes(policy_id, expected_len=32),
            signature_scheme=hex_to_bytes(sig_scheme, expected_len=32),
            capability_flags=capability_flags,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_id=hex_to_bytes(skill_id, expected_len=32),
            skill_hash=hex_to_bytes(skill_hash, expected_len=32),
            proof_scheme_id=hex_to_bytes(proof_scheme_id, expected_len=32),
            proof_digest=hex_to_bytes(proof_digest, expected_len=32),
            constitutional_root=hex_to_bytes(constitutional_root, expected_len=32),
            quorum_digest=hex_to_bytes(quorum_digest, expected_len=32),
            emitter=gate_addr,
        )
        v2_log = encode_action_receipt_v2_anchored_log(v2_event, gate_addr)

        def v2_transport(method: str, params: list[Any]) -> Any:
            if method == "eth_getTransactionReceipt":
                return {"status": "0x1", "blockNumber": "0x30", "logs": [v2_log]}
            if method == "eth_call":
                to = params[0]["to"].lower()
                if to == gate_addr:
                    return _encode_address(registry_addr)
                if to == registry_addr:
                    return _encode_address(model_addr)
                if to == model_addr:
                    return _encode_answer(prompt, reply, chat_seed)
            raise AssertionError(f"chamada inesperada: {method} {params}")

        # 1. API Python delegada com allow_legacy=False (sem precisar passar nonce)
        res = verify_receipt.verify_stage3_tx_receipt(
            tx_hash=tx_hash,
            prompt=prompt,
            expected_constitutional_root=constitutional_root,
            require_seam_s6=True,
            allow_legacy=False,
            transport=v2_transport,
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["variant"], "v2-anchored")
        self.assertEqual(res["nonce"], nonce)
        self.assertEqual(res["dapp_name"], dapp_name)
        self.assertEqual(res["receipt_hash"], receipt_hash)
        self.assertEqual(res["constitutional_root"], constitutional_root)
        self.assertEqual(res["quorum_digest"], quorum_digest)
        self.assertEqual(res["model_address"], model_addr)

        # 2. Divergência de constitutionalRoot falha fechado
        with self.assertRaises(verify_receipt.VerificationError):
            verify_receipt.verify_stage3_tx_receipt(
                tx_hash=tx_hash,
                prompt=prompt,
                expected_constitutional_root=verify_receipt.keccak256_hex(b"wrong-root"),
                require_seam_s6=True,
                allow_legacy=False,
                transport=v2_transport,
            )

        # 3. verify_tx_receipt_auto rejeita evento legado quando allow_legacy_stage3=False (padrão)
        from agievm_verifier.abi import (
            ActionReceiptAnchoredEvent,
            encode_action_receipt_anchored_log,
        )

        legacy_log = encode_action_receipt_anchored_log(
            ActionReceiptAnchoredEvent(
                receipt_hash=hex_to_bytes(receipt_hash, expected_len=32),
                proposal_hash=hex_to_bytes(proposal_hash, expected_len=32),
                model_id=hex_to_bytes(model_id, expected_len=32),
                action_type=action_type,
                dapp_name=dapp_name,
                skill_hash=hex_to_bytes(skill_hash, expected_len=32),
                chat_seed=hex_to_bytes(chat_seed, expected_len=32),
                reply_hash=hex_to_bytes(reply_hash, expected_len=32),
                gate_version=hex_to_bytes(gate_version, expected_len=32),
                policy_id=hex_to_bytes(policy_id, expected_len=32),
                signature_scheme=hex_to_bytes(sig_scheme, expected_len=32),
                emitter=gate_addr,
            ),
            gate_addr,
        )
        legacy_client = verify_receipt._build_rpc_client(
            transport=lambda m, p: (
                {"status": "0x1", "blockNumber": "0x31", "logs": [legacy_log]}
                if m == "eth_getTransactionReceipt"
                else _encode_answer(prompt, reply, chat_seed)
            )
        )
        with self.assertRaises(ReceiptVerificationError):
            verify_tx_receipt_auto(
                legacy_client,
                mode="stage3",
                tx_hash=tx_hash,
                prompt=prompt,
                model_address=model_addr,
            )

        # 4. CLI scripts/verify_receipt.py --mode stage3 --no-legacy --require-seam-s6 --json
        with _LocalRpcServer(v2_transport) as rpc:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    "--mode",
                    "stage3",
                    "--rpc-url",
                    rpc.url,
                    "--tx-hash",
                    tx_hash,
                    "--prompt",
                    prompt.decode("utf-8"),
                    "--expected-constitutional-root",
                    constitutional_root,
                    "--require-seam-s6",
                    "--no-legacy",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertTrue(parsed["valid"])
            self.assertEqual(parsed["variant"], "v2-anchored")
            self.assertEqual(parsed["nonce"], nonce)
            self.assertEqual(parsed["dapp_name"], dapp_name)
            self.assertEqual(parsed["receipt_hash"], receipt_hash)
            self.assertEqual(parsed["constitutional_root"], constitutional_root)

    def test_offline_mmr_vectors_and_bundle_verification(self) -> None:
        self.assertEqual(
            verify_receipt.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            verify_receipt.blake3_hash(b"").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertEqual(
            verify_receipt.blake3_hash(b"hello world").hex(),
            "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24",
        )

        proposal_hash = verify_receipt.keccak256_hex(b"proposal-001")
        model_id = verify_receipt.keccak256_hex(b"chatevm-mock-v0")
        chat_seed = verify_receipt.keccak256_hex(b"seed-001")
        reply_hash = verify_receipt.keccak256_hex(b"reply-001")
        gate_version = verify_receipt.keccak256_hex(b"agievm-stage1-v0.1.0")
        policy_id = verify_receipt.keccak256_hex(b"policy-stage1")
        sig_scheme = verify_receipt.keccak256_hex(b"ECDSA_SECP256K1")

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
        self.assertTrue(ok, errors)

        tampered = dict(bundle, onchain_root="0x" + ("ff" * 32))
        ok_bad, bad_errors = verify_receipt.verify_anchored_receipt_bundle(tampered)
        self.assertFalse(ok_bad)
        self.assertTrue(any("mmr_root_mismatch" in err for err in bad_errors))

    def test_non_loopback_http_rpc_url_fails_closed(self) -> None:
        """Fixa contrato: transport injetado usa placeholder RFC 2606 e HTTP externo falha fechado."""
        called: list[tuple[str, list[Any]]] = []

        def fake_transport(method: str, params: list[Any]) -> Any:
            called.append((method, params))
            return "0x1"

        client = verify_receipt._build_rpc_client(transport=fake_transport)
        self.assertEqual(client.rpc_url, "https://transport.invalid")
        self.assertFalse(client.rpc_url.startswith("http://"))
        self.assertFalse(client.rpc_url.endswith(".local"))
        self.assertEqual(client.call("eth_chainId", []), "0x1")
        self.assertEqual(called, [("eth_chainId", [])])

        loopback_client = verify_receipt._build_rpc_client(rpc_url="http://127.0.0.1:8545")
        self.assertEqual(loopback_client.rpc_url, "http://127.0.0.1:8545")

        external_http_url = "http://rpc.example.com"
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            verify_receipt._build_rpc_client(rpc_url=external_http_url)

        tx_hash = verify_receipt.keccak256_hex(b"tx-external-http")
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            verify_receipt.verify_stage0_tx_receipt(
                tx_hash=tx_hash,
                prompt=b"prompt",
                rpc_url=external_http_url,
            )
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            verify_receipt.fetch_and_verify_receipts(
                rpc_url=external_http_url,
                anchor_address="0x000000000000000000000000000000000000a11c",
            )
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            verify_receipt.verify_stage3_tx_receipt(
                tx_hash=tx_hash,
                prompt=b"prompt",
                rpc_url=external_http_url,
            )

    def test_stage3_v2_state_transition_decoding_and_unknown_action_type_fails_closed(self) -> None:
        """Verifica paridade de ActionType.STATE_TRANSITION (2) e bloqueio fail-closed para valores desconhecidos."""
        from agievm_verifier.abi import (
            ACTION_TYPE_NAMES,
            ACTION_TYPE_STATE_TRANSITION,
            AbiDecodingError,
            ActionReceiptV2AnchoredEvent,
            decode_action_receipt_v2_anchored_log,
            encode_action_receipt_v2_anchored_log,
            hex_to_bytes,
        )

        gate_addr = "0x000000000000000000000000000000000000bb01"
        zero32 = b"\x00" * 32

        def _make_event(action_type: int, nonce: int) -> ActionReceiptV2AnchoredEvent:
            return ActionReceiptV2AnchoredEvent(
                receipt_hash=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"asm-state-transition-receipt"), expected_len=32
                ),
                proposal_hash=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"asm-state-transition-proposal"), expected_len=32
                ),
                model_id=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"chatevm-asm-v1"), expected_len=32
                ),
                nonce=nonce,
                chat_seed=hex_to_bytes(verify_receipt.keccak256_hex(b"asm-seed"), expected_len=32),
                gas_used=42_000,
                reply_hash=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"asm-reply"), expected_len=32
                ),
                gate_version=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"agievm-v2"), expected_len=32
                ),
                policy_id=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"policy-asm"), expected_len=32
                ),
                signature_scheme=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"ecdsa-secp256k1"), expected_len=32
                ),
                capability_flags=3,
                action_type=action_type,
                dapp_name="arkhe-asm-runtime",
                skill_id=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"skill:asm:working-memory"), expected_len=32
                ),
                skill_hash=hex_to_bytes(
                    verify_receipt.keccak256_hex(b"skill-hash:v1"), expected_len=32
                ),
                proof_scheme_id=zero32,
                proof_digest=zero32,
                plan_id=zero32,
                step_index=0,
                parent_receipt_hash=zero32,
                constitutional_root=zero32,
                quorum_digest=zero32,
                emitter=gate_addr,
            )

        valid_log = encode_action_receipt_v2_anchored_log(
            _make_event(ACTION_TYPE_STATE_TRANSITION, 7),
            gate_addr,
        )
        decoded = decode_action_receipt_v2_anchored_log(valid_log)
        self.assertEqual(decoded.action_type, ACTION_TYPE_STATE_TRANSITION)
        self.assertEqual(decoded.action_type, 2)
        self.assertEqual(ACTION_TYPE_NAMES[decoded.action_type], "STATE_TRANSITION")
        self.assertEqual(decoded.dapp_name, "arkhe-asm-runtime")

        invalid_log = encode_action_receipt_v2_anchored_log(
            _make_event(3, 8),
            gate_addr,
        )
        with self.assertRaisesRegex(AbiDecodingError, "actionType fora do enum"):
            decode_action_receipt_v2_anchored_log(invalid_log)

    def test_cli_rejects_duplicate_keys_nfc_collision_and_non_finite_json(self) -> None:
        """`verify_receipt.py` falha fechado para chaves duplicadas, colisão NFC e NaN/Infinity em CLI."""
        import contextlib
        import io
        import tempfile

        bad_payloads = {
            "duplicate_key": '{"receipt": {}, "receipt": {}}',
            "nfc_collision": '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            "nan_constant": '{"extra_metric": NaN}',
            "infinity_constant": '{"extra_metric": Infinity}',
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            for label, raw_json in bad_payloads.items():
                bad_file = tmp_root / f"bad_{label}.json"
                bad_file.write_text(raw_json, encoding="utf-8")

                for mode, extra_args in (
                    ("offline-mmr", ["--bundle", str(bad_file)]),
                    ("stage0", ["--rpc-url", "http://127.0.0.1:8545", "--receipt", str(bad_file)]),
                    ("stage3", ["--rpc-url", "http://127.0.0.1:8545", "--receipt", str(bad_file)]),
                ):
                    with self.subTest(case=label, mode=mode):
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf):
                            rc = verify_receipt.main(["--mode", mode, "--json", *extra_args])
                        self.assertEqual(rc, 1)
                        payload = json.loads(buf.getvalue())
                        self.assertFalse(payload["ok"])
                        self.assertIn("FAIL_CLOSED", payload["error"])

    def test_verify_agi_n1_receipts_and_generate_vector_index_reject_non_strict_json(self) -> None:
        """`verify_agi_n1_receipts.py` e `generate_vector_index.py` rejeitam chaves duplicadas e NaN."""
        import tempfile

        # 1. verify_agi_n1_receipts.py --bundle
        verify_n1_script = SCRIPTS_DIR / "verify_agi_n1_receipts.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            for label, raw_json in (
                ("duplicate_key", '{"stage0_receipts": [], "stage0_receipts": []}'),
                ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
                ("nan_constant", '{"stage0_receipts": [NaN]}'),
            ):
                bad_bundle = Path(tmpdir) / f"n1_{label}.json"
                bad_bundle.write_text(raw_json, encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(verify_n1_script), "--bundle", str(bad_bundle)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                with self.subTest(script="verify_agi_n1_receipts.py", case=label):
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("FAIL_CLOSED", proc.stderr)

        # 2. generate_vector_index.py com manifesto contendo chave duplicada / NaN
        import generate_vector_index

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            bad_manifest_rel = "tests/vectors/bad_manifest.json"
            bad_manifest_path = tmp_root / bad_manifest_rel
            bad_manifest_path.parent.mkdir(parents=True, exist_ok=True)
            orig_root = generate_vector_index.REPO_ROOT
            orig_manifests = generate_vector_index.DOMAIN_MANIFESTS
            orig_federated = generate_vector_index.FEDERATED_CONFORMANCE_CATALOGS
            try:
                generate_vector_index.REPO_ROOT = tmp_root
                generate_vector_index.DOMAIN_MANIFESTS = [("bad", bad_manifest_rel)]
                generate_vector_index.FEDERATED_CONFORMANCE_CATALOGS = []
                for label, raw_json in (
                    ("duplicate_key", '{"domain": "bad", "domain": "bad"}'),
                    ("nfc_collision", '{"domain": "bad", "caf\\u00e9": 1, "cafe\\u0301": 2}'),
                    ("nan_constant", '{"domain": "bad", "score": NaN}'),
                ):
                    bad_manifest_path.write_text(raw_json, encoding="utf-8")
                    with (
                        self.subTest(script="generate_vector_index.py", case=label),
                        self.assertRaisesRegex(ValueError, "FAIL_CLOSED"),
                    ):
                        generate_vector_index.build_index()
            finally:
                generate_vector_index.REPO_ROOT = orig_root
                generate_vector_index.DOMAIN_MANIFESTS = orig_manifests
                generate_vector_index.FEDERATED_CONFORMANCE_CATALOGS = orig_federated


def _find_bare_json_loads_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e retorna violações de `json.loads` sem `object_pairs_hook` e `parse_constant`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    json_loads_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name == "loads":
                    json_loads_aliases.add(alias.asname or alias.name)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_json_loads = False
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "loads"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            is_json_loads = True
        elif isinstance(node.func, ast.Name) and node.func.id in json_loads_aliases:
            is_json_loads = True
        if not is_json_loads:
            continue

        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
        has_pairs_hook = "object_pairs_hook" in kw_map and not (
            isinstance(kw_map["object_pairs_hook"], ast.Constant)
            and kw_map["object_pairs_hook"].value is None
        )
        has_parse_constant = "parse_constant" in kw_map and not (
            isinstance(kw_map["parse_constant"], ast.Constant)
            and kw_map["parse_constant"].value is None
        )
        if not (has_pairs_hook and has_parse_constant):
            violations.append(f"{filename}:{node.lineno}")
    return violations


def test_no_bare_json_loads_in_independent_verifiers() -> None:
    """Guarda estrutural (AST): proíbe `json.loads` nu em qualquer `scripts/verify_*.py`."""
    # Anti-vacuidade: o próprio detector deve sinalizar `json.loads` nu ou incompleto.
    synthetic_bare = _find_bare_json_loads_calls(
        "import json\nx = json.loads(raw)\n", "<synthetic>"
    )
    assert synthetic_bare == ["<synthetic>:2"]
    synthetic_partial = _find_bare_json_loads_calls(
        "import json\nx = json.loads(raw, parse_constant=fn)\n", "<synthetic>"
    )
    assert synthetic_partial == ["<synthetic>:2"]
    synthetic_safe = _find_bare_json_loads_calls(
        "import json\nx = json.loads(raw, parse_constant=fn, object_pairs_hook=hook)\n",
        "<synthetic>",
    )
    assert synthetic_safe == []

    verifier_files = sorted(SCRIPTS_DIR.glob("verify_*.py"))
    assert verifier_files, "Nenhum script `scripts/verify_*.py` encontrado para auditoria AST"

    violations: list[str] = []
    for path in verifier_files:
        rel = str(path.relative_to(REPO_ROOT))
        violations.extend(_find_bare_json_loads_calls(path.read_text(encoding="utf-8"), rel))

    assert not violations, (
        "Chamadas diretas a `json.loads` sem `object_pairs_hook` e `parse_constant` "
        "detectadas em verificadores independentes (use `loads_strict_json_object` / "
        f"`loads_strict_json` de `agievm_verifier.agi_n1_receipt_canon`): {violations}"
    )


def test_verify_receipt_rejects_duplicate_json_keys() -> None:
    """Rejeita fail-closed chaves JSON duplicadas em verify_receipt.py e _loads_strict_json_object."""
    import contextlib
    import io
    import tempfile

    from agievm_verifier.agi_n1_receipt_canon import (
        _loads_strict_json_object,
        loads_strict_json_object,
    )

    dup_payload = '{"receipt_hash": "0x' + "11" * 32 + '", "receipt_hash": "0x' + "22" * 32 + '"}'
    for loader in (_loads_strict_json_object, loads_strict_json_object):
        try:
            loader(dup_payload, context="teste-duplicata")
        except ValueError as exc:
            assert "duplicada" in str(exc)
        else:
            raise AssertionError(f"{loader.__name__} deveria rejeitar chave JSON duplicada")

    with tempfile.TemporaryDirectory() as tmpdir:
        bundle_file = Path(tmpdir) / "dup_receipt.json"
        bundle_file.write_text(dup_payload, encoding="utf-8")

        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = verify_receipt.main(
                ["--mode", "offline-mmr", "--bundle", str(bundle_file), "--json"]
            )
        assert rc == 1
        parsed = json.loads(out_buf.getvalue())
        assert parsed["ok"] is False
        assert "duplicada" in parsed.get("error", "")

        out_stage0 = io.StringIO()
        with contextlib.redirect_stdout(out_stage0):
            rc_s0 = verify_receipt.main(
                [
                    "--mode",
                    "stage0",
                    "--rpc-url",
                    "http://127.0.0.1:8545",
                    "--receipt",
                    str(bundle_file),
                    "--json",
                ]
            )
        assert rc_s0 == 1
        parsed_s0 = json.loads(out_stage0.getvalue())
        assert parsed_s0["ok"] is False
        assert "duplicada" in parsed_s0.get("error", "")


def test_verify_receipt_and_proposal_verifier_block_ipv6_imds_cgnat_dns_rebinding_and_env_proxy() -> (
    None
):
    """Guardrail #1: rejeita `fd00:ec2::254`, `100.64.0.1`, DNS rebinding e proxies de ambiente."""
    import os
    import socket
    import urllib.request
    from unittest import mock

    from agievm_verifier import rpc as verifier_rpc

    # 1. Fábrica de opener desabilita proxies de ambiente (`ProxyHandler({})`).
    fresh_opener = verifier_rpc.build_no_proxy_no_redirect_opener()
    for opener in (verifier_rpc._NO_REDIRECT_OPENER, fresh_opener):
        proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
        assert all(h.proxies == {} for h in proxy_handlers)

    # 2. Rejeição fail-closed de AWS IPv6 IMDS, CGNAT, RFC1918, ULA e loopback sem opt-in.
    for blocked_url in (
        "https://[fd00:ec2::254]/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://100.64.0.1/rpc",
        "http://100.64.0.1/rpc",
        "https://10.0.0.1/rpc",
        "https://[fc00::1]/rpc",
    ):
        for fn in (
            lambda u=blocked_url: verifier_rpc.validate_outbound_url(u),
            lambda u=blocked_url: verifier_rpc._validate_rpc_url(u),
            lambda u=blocked_url: verify_receipt._build_rpc_client(rpc_url=u),
        ):
            try:
                fn()
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)
            else:
                raise AssertionError(f"URL proibida não foi bloqueada: {blocked_url}")

    try:
        verifier_rpc.validate_outbound_url("http://127.0.0.1:8545")
    except ValueError as exc:
        assert "FAIL_CLOSED" in str(exc)
    else:
        raise AssertionError("Loopback deveria falhar fechado sem allow_loopback=True")
    assert (
        verifier_rpc.validate_outbound_url("http://127.0.0.1:8545", allow_loopback=True)
        == "http://127.0.0.1:8545"
    )

    # 3. DNS rebinding via `socket.getaddrinfo` bloqueado em `validate_outbound_url` e `JsonRpcClient.call`.
    dns_responses = {
        "rebind-imds6.example": [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", 443, 0, 0))
        ],
        "rebind-cgnat.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.1", 443))],
        "rebind-loopback.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ],
    }

    def _fake_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        del port, args, kwargs
        if host not in dns_responses:
            raise socket.gaierror(f"host desconhecido: {host}")
        return dns_responses[host]

    with mock.patch.object(socket, "getaddrinfo", side_effect=_fake_getaddrinfo):
        for host in ("rebind-imds6.example", "rebind-cgnat.example", "rebind-loopback.example"):
            try:
                verifier_rpc.validate_outbound_url(
                    f"https://{host}/rpc",
                    allow_loopback=True,
                    resolve_dns=True,
                )
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)
            else:
                raise AssertionError(f"DNS rebinding não bloqueado para {host}")

            client = verify_receipt._build_rpc_client(rpc_url=f"https://{host}/rpc")
            try:
                client.call("eth_chainId", [])
            except ValueError as exc:
                assert "FAIL_CLOSED" in str(exc)
            else:
                raise AssertionError(f"JsonRpcClient.call permitiu DNS rebinding para {host}")

    # 4. `scripts/verify_proposal_receipt.py` em subprocesso isolado (TCB intacto):
    #    rejeita `fd00:ec2::254` e `100.64.0.1` e ignora `HTTP_PROXY`/`HTTPS_PROXY`.
    proxy_hits: list[str] = []

    class _TrapProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _trap(self) -> None:
            proxy_hits.append(f"{self.command} {self.path}")
            self.send_response(599)
            self.end_headers()

        do_GET = do_POST = do_CONNECT = _trap

    trap_proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrapProxyHandler)
    trap_thread = threading.Thread(target=trap_proxy.serve_forever, daemon=True)
    trap_thread.start()
    try:
        with _LocalRpcServer(lambda method, params: "0x7a69") as local_rpc:
            proxy_url = f"http://127.0.0.1:{trap_proxy.server_address[1]}"
            probe_env = dict(os.environ)
            probe_env["HTTP_PROXY"] = proxy_url
            probe_env["HTTPS_PROXY"] = proxy_url
            probe_env["http_proxy"] = proxy_url
            probe_env["https_proxy"] = proxy_url
            probe_env["NO_PROXY"] = ""
            probe_script = (
                "import sys, urllib.request\n"
                f"sys.path.insert(0, {str(SCRIPTS_DIR)!r})\n"
                "import verify_proposal_receipt as v\n"
                "assert 'agi_core.runtime_client' not in sys.modules\n"
                "assert 'agi_core.copilot' not in sys.modules\n"
                "hs = [h for h in v._NO_REDIRECT_OPENER.handlers if isinstance(h, urllib.request.ProxyHandler)]\n"
                "assert all(h.proxies == {} for h in hs), hs\n"
                "for bad in ('https://[fd00:ec2::254]/', 'https://100.64.0.1/rpc', 'https://10.0.0.1/rpc'):\n"
                "    try:\n"
                "        v._json_rpc(bad, 'eth_chainId', [])\n"
                "    except ValueError as exc:\n"
                "        assert 'FAIL_CLOSED' in str(exc)\n"
                "    else:\n"
                "        raise AssertionError(f'URL proibida liberada: {bad}')\n"
                f"assert v._json_rpc({local_rpc.url!r}, 'eth_chainId', [], timeout_secs=5.0) == '0x7a69'\n"
            )
            proc = subprocess.run(
                [sys.executable, "-c", probe_script],
                env=probe_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, (
                f"verify_proposal_receipt falhou no teste de SSRF/proxy:\n"
                f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
            )
            assert proxy_hits == [], (
                f"Proxy armadilha interceptou verify_proposal_receipt: {proxy_hits}"
            )
    finally:
        trap_proxy.shutdown()
        trap_proxy.server_close()


def test_verify_proposal_receipt_and_runtime_client_ignore_env_proxy_and_block_private_ips() -> (
    None
):
    """Teste consumidor fail-closed: exige ProxyHandler({}) e bloqueio de IPs privados/CGNAT/ULA/IMDSv6."""
    import os

    proxy_hits = 0
    target_hits = 0

    class _ProxyTrapHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _handle(self) -> None:
            nonlocal proxy_hits
            proxy_hits += 1
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0xbad"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _handle  # noqa: N815
        do_POST = _handle  # noqa: N815

    class _TargetHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            nonlocal target_hits
            target_hits += 1
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            nonlocal target_hits
            target_hits += 1
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": "0x7a69"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    proxy_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyTrapHandler)
    target_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
    target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
    proxy_thread.start()
    target_thread.start()

    try:
        proxy_url = f"http://127.0.0.1:{proxy_server.server_port}"
        target_url = f"http://127.0.0.1:{target_server.server_port}"

        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
        }
        sub_env["HTTP_PROXY"] = proxy_url
        sub_env["http_proxy"] = proxy_url
        sub_env["HTTPS_PROXY"] = proxy_url
        sub_env["https_proxy"] = proxy_url

        # 1) Subprocesso isolado para `scripts/verify_proposal_receipt.py`
        verify_script = (
            "import sys\n"
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r})\n"
            "import verify_proposal_receipt as v\n"
            "blocked = [\n"
            "    'https://[fd00:ec2::254]/latest/meta-data/',\n"
            "    'http://[fd00:ec2::254]/latest/meta-data/',\n"
            "    'https://[fc00::1]:8545',\n"
            "    'http://10.0.0.1:8545',\n"
            "    'https://10.0.0.1:8545',\n"
            "    'https://100.64.0.1:8545',\n"
            "    'https://172.16.0.1:8545',\n"
            "    'https://192.168.1.1:8545',\n"
            "    'https://[::ffff:10.0.0.1]:8545',\n"
            "    'https://[::ffff:100.64.0.1]:8545',\n"
            "]\n"
            "for bad in blocked:\n"
            "    try:\n"
            "        v._validate_rpc_url(bad)\n"
            "    except ValueError:\n"
            "        pass\n"
            "    else:\n"
            "        raise AssertionError(f'IP privado/IMDSv6 não bloqueado em verify_proposal_receipt: {bad}')\n"
            f"res = v._json_rpc({target_url!r}, 'eth_chainId', [], timeout_secs=5.0)\n"
            "assert res == '0x7a69', f'Resposta inesperada (possível desvio via proxy): {res!r}'\n"
        )
        proc_verify = subprocess.run(
            [sys.executable, "-c", verify_script],
            capture_output=True,
            text=True,
            env=sub_env,
            check=False,
        )
        assert proc_verify.returncode == 0, (
            f"verify_proposal_receipt falhou sob HTTP_PROXY/IPs privados:\n"
            f"stdout={proc_verify.stdout}\nstderr={proc_verify.stderr}"
        )

        # 2) Subprocesso para `agi_core.runtime_client` (`HttpRuntimeClient` + `fetch_bounded_http_bytes`)
        runtime_env = dict(sub_env)
        agi_core_src = str(REPO_ROOT / "packages" / "agi-core" / "src")
        existing_pythonpath = runtime_env.get("PYTHONPATH", "")
        runtime_env["PYTHONPATH"] = (
            f"{agi_core_src}{os.pathsep}{existing_pythonpath}"
            if existing_pythonpath
            else agi_core_src
        )
        runtime_script = (
            "from agi_core.runtime_client import (\n"
            "    HttpRuntimeClient,\n"
            "    RuntimeClientError,\n"
            "    fetch_bounded_http_bytes,\n"
            ")\n"
            "blocked = [\n"
            "    'https://[fd00:ec2::254]',\n"
            "    'http://[fd00:ec2::254]',\n"
            "    'https://[fc00::1]',\n"
            "    'http://10.0.0.1',\n"
            "    'https://10.0.0.1',\n"
            "    'https://100.64.0.1',\n"
            "    'https://172.16.0.1',\n"
            "    'https://192.168.1.1',\n"
            "    'https://[::ffff:10.0.0.1]',\n"
            "    'https://[::ffff:100.64.0.1]',\n"
            "]\n"
            "key = b'test-delegation-key-ssrf-32bytes'\n"
            "for bad in blocked:\n"
            "    for allow_http in (False, True):\n"
            "        try:\n"
            "            HttpRuntimeClient(base_url=bad, delegation_key=key, allow_insecure_http=allow_http)\n"
            "        except RuntimeClientError:\n"
            "            pass\n"
            "        else:\n"
            "            raise AssertionError(f'HttpRuntimeClient aceitou IP proibido: {bad} (allow_http={allow_http})')\n"
            "        try:\n"
            "            fetch_bounded_http_bytes(bad, allow_insecure_http=allow_http)\n"
            "        except RuntimeClientError:\n"
            "            pass\n"
            "        else:\n"
            "            raise AssertionError(f'fetch_bounded_http_bytes aceitou IP proibido: {bad} (allow_http={allow_http})')\n"
            f"resp = fetch_bounded_http_bytes({target_url + '/health'!r}, timeout_secs=5.0)\n"
            "assert resp.body == b'{\"ok\":true}', f'Resposta inesperada (possível desvio via proxy): {resp.body!r}'\n"
        )
        proc_runtime = subprocess.run(
            [sys.executable, "-c", runtime_script],
            capture_output=True,
            text=True,
            env=runtime_env,
            check=False,
        )
        assert proc_runtime.returncode == 0, (
            f"agi_core.runtime_client falhou sob HTTP_PROXY/IPs privados:\n"
            f"stdout={proc_runtime.stdout}\nstderr={proc_runtime.stderr}"
        )

        assert proxy_hits == 0, (
            f"Tráfego foi roteado pelo proxy de ambiente HTTP_PROXY (proxy_hits={proxy_hits})"
        )
        assert target_hits == 2, f"Esperadas 2 chamadas diretas ao alvo local, obtido {target_hits}"
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()
        target_server.shutdown()
        target_server.server_close()
        proxy_thread.join(timeout=5)
        target_thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
