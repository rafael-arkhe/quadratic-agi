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
    ERR_TRUSTED_BASE_AXIOMS_HASH_MISMATCH,
    ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH,
    ERR_TRUSTED_BASE_INVALID,
    ERR_TRUSTED_BASE_MISSING_FIELD,
    ERR_TRUSTED_BASE_PROOF_HASH_MISMATCH,
    ERR_TRUSTED_BASE_SOURCE_HASH_MISMATCH,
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

    def test_fails_closed_on_sha256_digest_with_trailing_newline(self) -> None:
        """Rejeita fail-closed digest SHA-256 com '\\n' final em _SHA256_HEX_RE e bundle_sha256."""
        lock_data = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
        digest_with_newline = f"{lock_data['bundle_sha256']}\n"

        self.assertIsNone(verify_formal_bundle._SHA256_HEX_RE.match(digest_with_newline))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            vendor_dst = tmp_root / lock_data["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / lock_data["cache_path"], vendor_dst)

            lock_data["bundle_sha256"] = digest_with_newline
            tampered_lock = tmp_root / "formal" / "bundle.lock.json"
            tampered_lock.parent.mkdir(parents=True, exist_ok=True)
            tampered_lock.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: bundle_sha256 inválido"):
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
        """Falha fechado em presença de trusted_base legado ou trusted_base_manifest inválido/obsoleto."""
        # 1. Emissão canônica via --emit-trusted-base-manifest e paridade estrita com stdout padrão.
        emitted_buf = io.StringIO()
        with contextlib.redirect_stdout(emitted_buf):
            rc = verify_formal_bundle.main(["--check", "--emit-trusted-base-manifest"])
        self.assertEqual(rc, 0)
        emitted_raw = emitted_buf.getvalue().strip()
        emitted_dict = json.loads(emitted_raw)
        canonical_manifest = TrustedBaseManifest.from_dict(emitted_dict)
        self.assertEqual(canonical_manifest.schema_version, TRUSTED_BASE_MANIFEST_SCHEMA_VERSION)
        self.assertEqual(emitted_raw, canonical_manifest.to_canonical_json())

        standard_buf = io.StringIO()
        with contextlib.redirect_stdout(standard_buf):
            rc_std = verify_formal_bundle.main(["--check"])
        self.assertEqual(rc_std, 0)
        standard_out = standard_buf.getvalue().strip()
        self.assertIn(f"compiler={canonical_manifest.compiler_version}", standard_out)
        self.assertIn(f"proof_hash={canonical_manifest.proof_hash[:12]}", standard_out)
        self.assertIn(
            f"trusted_base_sha256={canonical_manifest.canonical_sha256()[:12]}",
            standard_out,
        )

        base_lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(
            base_lock.get("schema_version"),
            verify_formal_bundle.LOCKFILE_SCHEMA_VERSION,
        )
        self.assertNotIn("trusted_base", base_lock)
        manifest = TrustedBaseManifest.from_dict(base_lock["trusted_base_manifest"])
        self.assertEqual(manifest.binary_hash, base_lock["bundle_sha256"])
        self.assertEqual(manifest, canonical_manifest)

        def _write_lock(tmp_root: Path, payload: dict) -> Path:
            vendor_dst = tmp_root / payload["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / base_lock["cache_path"], vendor_dst)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            lock_dst.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            return lock_dst

        # 2. Chave legada trusted_base em lockfile v2 deve ser rejeitada fail-closed.
        for legacy_value in ({"compiler_version": "leanprover/lean4:v4.14.0"}, None):
            with tempfile.TemporaryDirectory() as tmpdir:
                with_legacy = json.loads(json.dumps(base_lock))
                with_legacy["trusted_base"] = legacy_value
                lock_dst = _write_lock(Path(tmpdir), with_legacy)
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED_LEGACY_TRUSTED_BASE_BLOCK"):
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

        # 4. Divergência de identidade entre lockfile e manifest.json (source_rev).
        with tempfile.TemporaryDirectory() as tmpdir:
            diverged_rev = json.loads(json.dumps(base_lock))
            diverged_rev["source_rev"] = "0" * 40
            lock_dst = _write_lock(Path(tmpdir), diverged_rev)
            with self.assertRaisesRegex(
                ValueError, verify_formal_bundle.FailClosedCode.IDENTITY_DIVERGENCE
            ):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 5. Bloco trusted_base_manifest ausente ou com campo obrigatório ausente.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            missing_block_lock = json.loads(json.dumps(base_lock))
            missing_block_lock.pop("trusted_base_manifest", None)
            lock_dst = _write_lock(tmp_root, missing_block_lock)
            with self.assertRaisesRegex(ValueError, ERR_TRUSTED_BASE_MISSING_FIELD):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

            incomplete_lock = json.loads(json.dumps(base_lock))
            incomplete_lock["trusted_base_manifest"].pop("compiler_version", None)
            lock_dst.write_text(json.dumps(incomplete_lock, indent=2) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, ERR_TRUSTED_BASE_MISSING_FIELD):
                verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 6. Campos obrigatórios inválidos em trusted_base_manifest.
        for field, bad_value in (
            ("compiler_version", "unknown"),
            ("declared_scope", ""),
            ("residual_risks", []),
            ("residual_risks", [""]),
            ("binary_hash", "not-a-sha256"),
        ):
            with tempfile.TemporaryDirectory() as tmpdir:
                bad_manifest = json.loads(json.dumps(base_lock))
                bad_manifest["trusted_base_manifest"][field] = bad_value
                lock_dst = _write_lock(Path(tmpdir), bad_manifest)
                with self.assertRaisesRegex(ValueError, ERR_TRUSTED_BASE_INVALID):
                    verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # 7. Divergências de identidade ou cache de prova obsoleto em trusted_base_manifest.
        for field, tampered_value, expected_err in (
            ("binary_hash", "f" * 64, ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH),
            ("proof_hash", "a" * 64, ERR_TRUSTED_BASE_PROOF_HASH_MISMATCH),
            ("axioms_manifest_hash", "b" * 64, ERR_TRUSTED_BASE_AXIOMS_HASH_MISMATCH),
            ("source_hash", "c" * 64, ERR_TRUSTED_BASE_SOURCE_HASH_MISMATCH),
        ):
            with tempfile.TemporaryDirectory() as tmpdir:
                tampered_lock = json.loads(json.dumps(base_lock))
                tampered_lock["trusted_base_manifest"][field] = tampered_value
                lock_dst = _write_lock(Path(tmpdir), tampered_lock)
                with self.assertRaisesRegex(ValueError, expected_err):
                    verify_formal_bundle.load_and_verify_bundle(lock_dst)

    def test_fails_closed_on_duplicate_keys_nfc_collision_and_non_finite_json(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão pós-NFC e NaN/Infinity em lockfile e conteúdo."""
        base_lock_raw = (ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8").strip()
        assert base_lock_raw.endswith("}")

        for label, suffix in (
            ("duplicate_key", ', "schema_version": "arkhe-formal-bundle-lock-v2"}'),
            ("nfc_collision", ', "caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", ', "bad_metric": NaN}'),
            ("infinity_constant", ', "bad_metric": Infinity}'),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmpdir:
                tmp_root = Path(tmpdir)
                lock_dst = tmp_root / "formal" / "bundle.lock.json"
                lock_dst.parent.mkdir(parents=True, exist_ok=True)
                lock_dst.write_text(base_lock_raw[:-1] + suffix + "\n", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    verify_formal_bundle.load_and_verify_bundle(lock_dst)

        # Conteúdo interno (agi_params.json e agi_kernel_vectors.json) também deve rejeitar JSON não-estrito.
        extracted = verify_formal_bundle.load_and_verify_bundle(
            ROOT / "formal" / "bundle.lock.json"
        )
        for member_name, bad_payload in (
            ("agi_params.json", b'{"max_weight_norm": 25.0, "max_weight_norm": 25.0}'),
            ("agi_params.json", b'{"max_weight_norm": NaN}'),
            (
                "agi_kernel_vectors.json",
                b'{"validate_neural_cert": [], "validate_neural_cert": []}',
            ),
            ("agi_kernel_vectors.json", b'{"validate_neural_cert": [Infinity]}'),
        ):
            with self.subTest(member=member_name, payload=bad_payload):
                tampered = dict(extracted)
                tampered[member_name] = bad_payload
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    verify_formal_bundle.verify_bundle_contents(tampered)


def test_verify_formal_bundle_rejects_duplicate_keys_nan_and_normalizes_nfc_digest() -> None:
    """Falha fechado para chaves JSON duplicadas, NaN/Infinity e garante paridade NFC vs NFD."""
    base_lock_path = ROOT / "formal" / "bundle.lock.json"
    base_lock = json.loads(base_lock_path.read_text(encoding="utf-8"))
    extracted = verify_formal_bundle.load_and_verify_bundle(base_lock_path)

    # 1. Chave duplicada no lockfile deve ser rejeitada fail-closed.
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        vendor_dst = tmp_root / base_lock["cache_path"]
        vendor_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / base_lock["cache_path"], vendor_dst)

        dup_lock = tmp_root / "formal" / "bundle.lock.json"
        dup_lock.parent.mkdir(parents=True, exist_ok=True)
        dup_raw = (
            '{"schema_version":"arkhe-formal-bundle-lock-v2",'
            '"schema_version":"arkhe-formal-bundle-lock-v2"}'
        )
        dup_lock.write_text(dup_raw, encoding="utf-8")
        try:
            verify_formal_bundle.load_and_verify_bundle(dup_lock)
        except ValueError as exc:
            assert "duplicada" in str(exc)
        else:
            raise AssertionError("bundle.lock.json com chave duplicada deveria falhar fechado")

        # 2. Constante não-finita (NaN) no lockfile deve ser rejeitada fail-closed.
        nan_lock = tmp_root / "formal" / "bundle_nan.lock.json"
        nan_lock.write_text(
            '{"schema_version":"arkhe-formal-bundle-lock-v2","bad_num":NaN}',
            encoding="utf-8",
        )
        try:
            verify_formal_bundle.load_and_verify_bundle(nan_lock)
        except ValueError as exc:
            assert "não finita" in str(exc) or "NaN" in str(exc)
        else:
            raise AssertionError("bundle.lock.json com NaN deveria falhar fechado")

    # 3. Chaves duplicadas e NaN em agi_params.json devem ser rejeitados em verify_bundle_contents.
    dup_params = dict(extracted)
    dup_params["agi_params.json"] = b'{"max_weight_norm": 25.0, "max_weight_norm": 25.0}'
    try:
        verify_formal_bundle.verify_bundle_contents(dup_params)
    except ValueError as exc:
        assert "duplicada" in str(exc)
    else:
        raise AssertionError("agi_params.json com chave duplicada deveria falhar fechado")

    nan_params = dict(extracted)
    nan_params["agi_params.json"] = b'{"max_weight_norm": 25.0, "drift": NaN}'
    try:
        verify_formal_bundle.verify_bundle_contents(nan_params)
    except ValueError as exc:
        assert "não finita" in str(exc) or "NaN" in str(exc)
    else:
        raise AssertionError("agi_params.json com NaN deveria falhar fechado")

    # 4. Normalização NFC/JCS: strings equivalentes NFC vs NFD produzem o mesmo source_hash.
    nfc_extracted = dict(extracted)
    nfd_extracted = dict(extracted)
    manifest_nfc = json.loads(extracted["manifest.json"].decode("utf-8"))
    manifest_nfd = json.loads(extracted["manifest.json"].decode("utf-8"))
    manifest_nfc["source_repo"] = "rafael-arkhe/caf\u00e9-repo"
    manifest_nfd["source_repo"] = "rafael-arkhe/cafe\u0301-repo"
    nfc_extracted["manifest.json"] = json.dumps(manifest_nfc, ensure_ascii=False).encode("utf-8")
    nfd_extracted["manifest.json"] = json.dumps(manifest_nfd, ensure_ascii=False).encode("utf-8")

    m_nfc = verify_formal_bundle.build_formal_trusted_base_manifest(
        base_lock, nfc_extracted, bundle_sha256=base_lock["bundle_sha256"]
    )
    m_nfd = verify_formal_bundle.build_formal_trusted_base_manifest(
        base_lock, nfd_extracted, bundle_sha256=base_lock["bundle_sha256"]
    )
    assert m_nfc.source_hash == m_nfd.source_hash


if __name__ == "__main__":
    unittest.main()
