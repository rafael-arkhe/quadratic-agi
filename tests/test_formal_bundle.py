"""Testes unitários para verificação fail-closed do `arkhe-formal-bundle` em `quadratic-agi`."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tools" / "agievm_verifier" / "src"))
import verify_formal_bundle  # noqa: E402
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    ERR_TRUSTED_BASE_MISSING_FIELD,
    ERR_TRUSTED_BASE_PROOF_HASH_MISMATCH,
    TRUSTED_BASE_MANIFEST_SCHEMA_VERSION,
    TrustedBaseManifest,
)


class FormalBundleVerificationTests(unittest.TestCase):
    def test_locked_bundle_verifies_and_pins_max_weight_norm(self) -> None:
        lock_path = ROOT / "formal" / "bundle.lock.json"
        extracted = verify_formal_bundle.load_and_verify_bundle(lock_path)
        summary = verify_formal_bundle.verify_bundle_contents(extracted)
        self.assertEqual(summary["max_weight_norm_fp"], 25_000_000)
        self.assertEqual(summary["neural_cert_codes"], [0, 1, 18, 19, 20, 21, 22])
        self.assertEqual(len(summary["acal_tau_sha256"]), 64)

    def test_fails_closed_when_acal_tau_missing_or_unsound(self) -> None:
        lock_path = ROOT / "formal" / "bundle.lock.json"
        extracted = verify_formal_bundle.load_and_verify_bundle(lock_path)

        without_acal = {k: v for k, v in extracted.items() if k != "AcalTau.lean"}
        with self.assertRaisesRegex(
            ValueError, "FAIL_CLOSED: módulo formal 'AcalTau.lean' ausente"
        ):
            verify_formal_bundle.verify_bundle_contents(without_acal)

        with_sorry = dict(extracted)
        with_sorry["AcalTau.lean"] = (
            extracted["AcalTau.lean"] + b"\ntheorem bad : True := by sorry\n"
        )
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: palavra-chave proibida"):
            verify_formal_bundle.verify_bundle_contents(with_sorry)

    def test_fails_closed_on_bundle_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_data = json.loads(
                (ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8")
            )

            vendor_dst = tmp_root / lock_data["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / lock_data["cache_path"], vendor_dst)

            lock_data["bundle_sha256"] = "0" * 64
            tampered_lock = tmp_root / "formal" / "bundle.lock.json"
            tampered_lock.parent.mkdir(parents=True, exist_ok=True)
            tampered_lock.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                verify_formal_bundle.load_and_verify_bundle(tampered_lock)

    def test_fails_closed_on_corrupted_tarball(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "formal" / "bundle.lock.json", lock_dst)

            lock_data = json.loads(lock_dst.read_text(encoding="utf-8"))
            vendor_dst = tmp_root / lock_data["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            vendor_dst.write_bytes(b"tampered-bundle-bytes")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

    def test_fails_closed_on_missing_trusted_base_identity_or_stale_proof_cache(self) -> None:
        """Falha fechado se trusted_base_manifest estiver ausente, incompleto ou com proof_hash obsoleto."""
        # 1. Emissão canônica via --emit-trusted-base-manifest deve produzir JSON canônico válido.
        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            rc = verify_formal_bundle.main(["--check", "--emit-trusted-base-manifest"])
        self.assertEqual(rc, 0)
        emitted_raw = stdout_buf.getvalue().strip()
        emitted_dict = json.loads(emitted_raw)
        manifest = TrustedBaseManifest.from_dict(emitted_dict)
        self.assertEqual(manifest.schema_version, TRUSTED_BASE_MANIFEST_SCHEMA_VERSION)
        self.assertEqual(emitted_raw, manifest.to_canonical_json())

        base_lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            vendor_dst = tmp_root / base_lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / base_lock["cache_path"], vendor_dst)

            # 2. Ausência completa do bloco trusted_base_manifest no lockfile deve falhar fechado.
            missing_block_lock = dict(base_lock)
            missing_block_lock.pop("trusted_base_manifest", None)
            missing_block_path = tmp_root / "formal" / "bundle.lock.json"
            missing_block_path.parent.mkdir(parents=True, exist_ok=True)
            missing_block_path.write_text(
                json.dumps(missing_block_lock, indent=2) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:"):
                verify_formal_bundle.load_and_verify_bundle(missing_block_path)

            # 3. Campo obrigatório ausente na identidade da base confiável deve falhar fechado.
            incomplete_lock = json.loads(json.dumps(base_lock))
            incomplete_lock["trusted_base_manifest"].pop("compiler_version", None)
            missing_block_path.write_text(
                json.dumps(incomplete_lock, indent=2) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, ERR_TRUSTED_BASE_MISSING_FIELD):
                verify_formal_bundle.load_and_verify_bundle(missing_block_path)

            # 4. proof_hash obsoleto (cache de prova stale) deve falhar fechado.
            stale_proof_lock = json.loads(json.dumps(base_lock))
            stale_proof_lock["trusted_base_manifest"]["proof_hash"] = "f" * 64
            missing_block_path.write_text(
                json.dumps(stale_proof_lock, indent=2) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, ERR_TRUSTED_BASE_PROOF_HASH_MISMATCH):
                verify_formal_bundle.load_and_verify_bundle(missing_block_path)


if __name__ == "__main__":
    unittest.main()
