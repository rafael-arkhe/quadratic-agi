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
        """Falha fechado se trusted_base ou trusted_base_manifest estiver ausente, inválido ou obsoleto."""
        # 1. Emissão canônica via --emit-trusted-base-manifest deve produzir JSON canônico válido.
        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            rc = verify_formal_bundle.main(["--check", "--emit-trusted-base-manifest"])
        self.assertEqual(rc, 0)
        emitted_raw = stdout_buf.getvalue().strip()
        emitted_dict = json.loads(emitted_raw)
        canonical_manifest = TrustedBaseManifest.from_dict(emitted_dict)
        self.assertEqual(canonical_manifest.schema_version, TRUSTED_BASE_MANIFEST_SCHEMA_VERSION)
        self.assertEqual(emitted_raw, canonical_manifest.to_canonical_json())

        base_lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(
            base_lock.get("schema_version"),
            verify_formal_bundle.LOCKFILE_SCHEMA_VERSION,
        )
        manifest = verify_formal_bundle.TrustedBaseManifest.from_mapping(
            base_lock.get("trusted_base")
        )
        self.assertTrue(manifest.compiler_version)
        self.assertEqual(manifest.binary_hash, base_lock["bundle_sha256"])

        def _write_lock(tmp_root: Path, payload: dict) -> Path:
            vendor_dst = tmp_root / payload["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / base_lock["cache_path"], vendor_dst)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            lock_dst.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            return lock_dst

        # 2. Bloco trusted_base ausente deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_tb = json.loads(json.dumps(base_lock))
            missing_tb.pop("trusted_base", None)
            lock_dst = _write_lock(Path(tmpdir), missing_tb)
            with self.assertRaisesRegex(
                ValueError, verify_formal_bundle.FailClosedCode.MISSING_TRUSTED_BASE
            ):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 3. Schema v1 legado deve ser rejeitado fail-closed.
        with tempfile.TemporaryDirectory() as tmpdir:
            legacy_v1 = json.loads(json.dumps(base_lock))
            legacy_v1["schema_version"] = "arkhe-formal-bundle-lock-v1"
            lock_dst = _write_lock(Path(tmpdir), legacy_v1)
            with self.assertRaisesRegex(
                ValueError, verify_formal_bundle.FailClosedCode.INVALID_SCHEMA_VERSION
            ):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 4. Campos obrigatórios inválidos em trusted_base (compiler_version / declared_scope / residual_risks).
        for field, bad_value in (
            ("compiler_version", "unknown"),
            ("declared_scope", []),
            ("residual_risks", [""]),
            ("binary_hash", "not-a-sha256"),
        ):
            with tempfile.TemporaryDirectory() as tmpdir:
                bad_tb = json.loads(json.dumps(base_lock))
                bad_tb["trusted_base"][field] = bad_value
                lock_dst = _write_lock(Path(tmpdir), bad_tb)
                with self.assertRaisesRegex(
                    ValueError, verify_formal_bundle.FailClosedCode.INVALID_TRUSTED_BASE_FIELD
                ):
                    verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 5. Divergência de identidade em binary_hash ou source_rev.
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_binary = json.loads(json.dumps(base_lock))
            bad_binary["trusted_base"]["binary_hash"] = "f" * 64
            lock_dst = _write_lock(Path(tmpdir), bad_binary)
            with self.assertRaisesRegex(
                ValueError, verify_formal_bundle.FailClosedCode.BINARY_HASH_MISMATCH
            ):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        with tempfile.TemporaryDirectory() as tmpdir:
            diverged_rev = json.loads(json.dumps(base_lock))
            diverged_rev["source_rev"] = "0" * 40
            lock_dst = _write_lock(Path(tmpdir), diverged_rev)
            with self.assertRaisesRegex(
                ValueError, verify_formal_bundle.FailClosedCode.IDENTITY_DIVERGENCE
            ):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 6. Cache de prova obsoleto em trusted_base (proof_hash ou axioms_manifest_hash divergentes).
        with tempfile.TemporaryDirectory() as tmpdir:
            stale_proof = json.loads(json.dumps(base_lock))
            stale_proof["trusted_base"]["proof_hash"] = "a" * 64
            lock_dst = _write_lock(Path(tmpdir), stale_proof)
            with self.assertRaisesRegex(
                ValueError, verify_formal_bundle.FailClosedCode.STALE_PROOF_CACHE
            ):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        with tempfile.TemporaryDirectory() as tmpdir:
            stale_axioms = json.loads(json.dumps(base_lock))
            stale_axioms["trusted_base"]["axioms_manifest_hash"] = "b" * 64
            lock_dst = _write_lock(Path(tmpdir), stale_axioms)
            with self.assertRaisesRegex(
                ValueError, verify_formal_bundle.FailClosedCode.AXIOMS_MANIFEST_HASH_MISMATCH
            ):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 7. Validação fail-closed do bloco unificado trusted_base_manifest.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            missing_block_lock = json.loads(json.dumps(base_lock))
            missing_block_lock.pop("trusted_base_manifest", None)
            missing_block_path = _write_lock(tmp_root, missing_block_lock)
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:"):
                verify_formal_bundle.load_and_verify_bundle(missing_block_path)

            incomplete_lock = json.loads(json.dumps(base_lock))
            incomplete_lock["trusted_base_manifest"].pop("compiler_version", None)
            missing_block_path.write_text(
                json.dumps(incomplete_lock, indent=2) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, ERR_TRUSTED_BASE_MISSING_FIELD):
                verify_formal_bundle.load_and_verify_bundle(missing_block_path)

            stale_proof_lock = json.loads(json.dumps(base_lock))
            stale_proof_lock["trusted_base_manifest"]["proof_hash"] = "f" * 64
            missing_block_path.write_text(
                json.dumps(stale_proof_lock, indent=2) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, ERR_TRUSTED_BASE_PROOF_HASH_MISMATCH):
                verify_formal_bundle.load_and_verify_bundle(missing_block_path)


if __name__ == "__main__":
    unittest.main()
