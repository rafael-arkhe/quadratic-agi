"""Testes unitários para verificação fail-closed do `arkhe-formal-bundle` em `quadratic-agi`."""

from __future__ import annotations

import contextlib
import hashlib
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


_CBOR_CORPUS_DIR = ROOT / "docs" / "contracts" / "vectors" / "arkhe-polyglot-cbor-corpus-v0.1"
_CBOR_CORPUS_PACKAGE_ID = "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1"
_CBOR_CORPUS_SSOT_REPO = "rafael-arkhe/arkhe-os"
_CBOR_CORPUS_SSOT_REF = "rafael-arkhe/arkhe-os#654@075fb299bf93a41eaa43e971ebcebeb29b73f0a0"
_CBOR_CORPUS_AOS_VECTORS_PATH = (
    "rafael-arkhe/arkhe-os:docs/contracts/vectors/aos-cp-vectors-v0.1.json"
)
_CBOR_CORPUS_AOS_VECTORS_SHA256 = "187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5"
_CBOR_CORPUS_AOS_CDDL_PATH = "rafael-arkhe/arkhe-os:docs/contracts/aos-core-v0.1.cddl"
_CBOR_CORPUS_AOS_CDDL_SHA256 = "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a"
_CBOR_CORPUS_REQUIRED_LOCKS = (
    "PARSERS_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
)

# Tabela canônica SSOT (15 positivas + 19 negativas = 34 fixtures .cbor).
_CBOR_CORPUS_EXPECTED_POSITIVES: tuple[tuple[str, str, int, str], ...] = (
    (
        "CBOR-V001",
        "a4010002170318180418ff",
        11,
        "baf952194ce5a1f53e2a2fa769196290a3ca23aeaa3f0f89ffe18da430b9e79d",
    ),
    (
        "CBOR-V002",
        "a4011901000219ffff031a00010000041affffffff",
        21,
        "adeb8f03d3ba37dbb871e172fc37c046e6187cd04d9d101aa072caf8b973be99",
    ),
    (
        "CBOR-V003",
        "a2011b0000000100000000021bffffffffffffffff",
        21,
        "3de3db1ac8c5092116db3bf33844ff34a710e8d0aa5651d197679945d2e367f7",
    ),
    (
        "CBOR-V004",
        "a601200227033704381805387f06397fff",
        17,
        "8428fa79bf0a259e9be762d1ed945961067b0ee4656ff74c758c3e44b4689e1a",
    ),
    (
        "CBOR-V005",
        "a2013a7fffffff023b7fffffffffffffff",
        17,
        "8910e18fb89b959fd9d63e065eb4e67b228a8f860ee5eb61c63232891d9f7e16",
    ),
    (
        "CBOR-V006",
        "a301f402f503f6",
        7,
        "1b6c122009daf15ec73d7f4d92ae0674041dd35611e6b1aa2c20c2beb007a8d4",
    ),
    (
        "CBOR-V007",
        "a2016002781f6170706c69636174696f6e2f616f732d6361706162696c6974792b63626f72",
        37,
        "e54a97c947454a29b8993486bec9006200bf566ae354a3767c030b91b3e7b2a5",
    ),
    (
        "CBOR-V008",
        "a1017361c3a7c3a36f2d63616ec3b46e6963612dc3a9",
        22,
        "8a696deff259668e3403af124fb4991e14efe9675497a6462b3b79de01e2f7e7",
    ),
    (
        "CBOR-V009",
        "a101500194b1a0000170008000000000000001",
        19,
        "ca48ef829d16a9266ef5931e161d11da52a95d2783c34328cce760fe3324816a",
    ),
    (
        "CBOR-V010",
        "a1015820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        36,
        "f718881bf15d2d89053939ece9a10607a7412098d10ccbb01685fe9da24cc67a",
    ),
    (
        "CBOR-V011",
        "a50001010218180320042705",
        12,
        "00f07f42e6f9156b7b48291f800dafeff018c001e95f1966553a002d4573fbcb",
    ),
    (
        "CBOR-V012",
        "a301800284000118181901000382647265616466766572696679",
        26,
        "6be3a792d5eea7f1ab9457439a062c6b7db8c4113b4bc3c68791b245567957d4",
    ),
    (
        "CBOR-V013",
        "a3011b0000019b69684600021b0000019b69684600031b0000019b699f3480",
        31,
        "4488f8e5a89a356a068ecc1fa16d4eef5ef656c6b5725ed3287a17d2e6806dfc",
    ),
    (
        "CBOR-V014",
        "a3012703781f6170706c69636174696f6e2f616f732d6361706162696c6974792b63626f720446616f732d6b31",
        45,
        "e971540cf7e8b96642d772a89ea09a18b63be36e59f1a2bc0cef347bc3a0503a",
    ),
    (
        "CBOR-V015",
        (
            "a6016943424f522d56303131027141524b48452d43424f522d4331344e2d31"
            "037763616e6f6e6963616c2d696e742d6b65792d6f726465720466414343455054"
            "054ca5000101021818032004270506582000f07f42e6f9156b7b48291f800dafeff0"
            "18c001e95f1966553a002d4573fbcb"
        ),
        113,
        "c006f38c81068d3777d91c2ff28bd8c0b92f2d9ac1c0a8dd7d0d59293d6c2bf6",
    ),
)

_CBOR_CORPUS_EXPECTED_NEGATIVES: tuple[tuple[str, str, int, str, str, str], ...] = (
    (
        "CBOR-N001",
        "9f0102ff",
        4,
        "10042c3edefb97db7a72f24c6b7ea96c062e35a8b7c03b0185ff991ef98772b2",
        "ERR_CBOR_INDEFINITE_LENGTH",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N002",
        "a1616101",
        4,
        "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926",
        "ERR_CBOR_NON_INTEGER_MAP_KEY",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N003",
        "1800",
        2,
        "78a23af8da46b1b37e8767921a2d3f528fdc8eca37cea8aea775fd2b283d3776",
        "ERR_CBOR_NON_MINIMAL_INT",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N004",
        "7800",
        2,
        "14f825b2bbc32dd8d196367fa8776873069c12a8954d8da7513aa7704ddd09eb",
        "ERR_CBOR_NON_MINIMAL_LENGTH",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N005",
        "fb3ff0000000000000",
        9,
        "f3bffba2b0bbc80a1c4ba39c789bb8e1eef08dc2792e4beb0fbaff1369b7a035",
        "ERR_CBOR_FLOAT_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N006",
        "82f97e00f97c00",
        7,
        "2831ef6b77a7561f1aa753d4346e377ac8b2db6aedf3b07426720eecc8382867",
        "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N007",
        "f7",
        1,
        "50868f20258bbc9cce0da2719e8654c108733dd2f663b8737c574ec0ead93eb3",
        "ERR_CBOR_SIMPLE_VALUE_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N008",
        "62fffe",
        3,
        "a1e572db6f261cf955f50e5f238ff2b1d1499b9be33ef6afa9dfcbe2042f9383",
        "ERR_CBOR_INVALID_UTF8",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N009",
        "6365cc81",
        4,
        "daf8719f463a8018c94c6e70fdef01d6358ca282c10e781a52be5923beaa8a8a",
        "ERR_CBOR_NON_NFC_UTF8",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N010",
        "a201010102",
        5,
        "c54bc636361c1c2b3c5ae000daaff6ed420ec5d31fc4e54af4426b0ba8da0191",
        "ERR_CBOR_DUPLICATE_MAP_KEY",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N011",
        "a202010102",
        5,
        "47a131922938021285077511c54a9a4c5627d7d7d101df42b53528a23cdedff7",
        "ERR_CBOR_UNSORTED_MAP_KEYS",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N012",
        "d28440a04040",
        6,
        "4b4254586399c38b45cb8558093253433fd1136be2447c75fa914fa99383a549",
        "ERR_CBOR_TAG_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N013",
        "0102",
        2,
        "a12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222",
        "ERR_CBOR_TRAILING_BYTES",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N014",
        "440102",
        3,
        "f2db57d50599cc76a078bc76e707dad0e4c271d77143a0e26dba041368c1f993",
        "ERR_CBOR_TRUNCATED_INPUT",
        "cbor_parser_syntax",
    ),
    (
        "CBOR-N015",
        "a101f5",
        3,
        "93aa01564560af8f8342363476740734e97c7d523d17e1b4f8cf616b38ebe466",
        "ERR_SCHEMA_TYPE_MISMATCH_BOOL_AS_INT",
        "schema_profile_validation",
    ),
    (
        "CBOR-N016",
        "a2010118636a756e6578706563746564",
        16,
        "76ce6608def1ecf5280ba1e27c031b3b72aada0488f82cd1ce8da8e274ef6cfe",
        "ERR_SCHEMA_UNKNOWN_FIELD",
        "schema_profile_validation",
    ),
    (
        "CBOR-N017",
        "81818181818181818181818181818181818181818181818181818181818181818100",
        34,
        "fd042da871e00a808667891ad5249c631acd89c5490d06c9ca8065a1bd3314f4",
        "ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED",
        "schema_profile_validation",
    ),
    (
        "CBOR-N018",
        "a101190100",
        5,
        "e5d91d2e8865d6dc22f3b3905831d5611146e2c4d53721c7f87599296a5d37cc",
        "ERR_SCHEMA_INT_OUT_OF_RANGE",
        "schema_profile_validation",
    ),
    (
        "CBOR-N019",
        "a1011bffffffffffffffff",
        11,
        "b738efd5f6364dcdf4b684643932d98281c08c07750396aebd5bab5516cc7566",
        "ERR_SCHEMA_TIMESTAMP_OUT_OF_RANGE",
        "schema_profile_validation",
    ),
)


def _load_strict_json(path: Path) -> dict:
    """Carrega JSON estrito rejeitando chaves duplicadas e constantes não-finitas."""

    def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise AssertionError(f"FAIL_CLOSED: chave JSON duplicada '{key}' em {path}")
            obj[key] = value
        return obj

    def _reject_non_finite(token: str) -> object:
        raise AssertionError(f"FAIL_CLOSED: constante JSON não-finita '{token}' em {path}")

    raw = path.read_text(encoding="utf-8")
    parsed = json.loads(
        raw,
        object_pairs_hook=_reject_duplicates,
        parse_constant=_reject_non_finite,
    )
    if not isinstance(parsed, dict):
        raise AssertionError(f"FAIL_CLOSED: raiz JSON deve ser objeto em {path}")
    return parsed


class ArkhePolyglotCborCorpusV01Tests(unittest.TestCase):
    """Guarda de integridade e governança do espelho ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1."""

    def test_arkhe_polyglot_cbor_corpus_v0_1_mirror_integrity_and_governance(self) -> None:
        """Valida contagem 15+19=34, bytes/sha256, regra CBOR-N018, SSOT e travas sem parser CBOR."""
        self.assertTrue(
            _CBOR_CORPUS_DIR.is_dir(),
            f"Diretório do corpus ausente: {_CBOR_CORPUS_DIR}",
        )

        manifest = _load_strict_json(_CBOR_CORPUS_DIR / "manifest.json")
        error_registry = _load_strict_json(_CBOR_CORPUS_DIR / "error-registry.json")
        traceability = _load_strict_json(_CBOR_CORPUS_DIR / "traceability.json")
        generation_report = _load_strict_json(_CBOR_CORPUS_DIR / "generation-report.json")

        # 1. Identidade, status draft e referência SSOT em todos os 4 metadados JSON.
        for name, doc in (
            ("manifest.json", manifest),
            ("error-registry.json", error_registry),
            ("traceability.json", traceability),
            ("generation-report.json", generation_report),
        ):
            self.assertEqual(doc.get("package_id"), _CBOR_CORPUS_PACKAGE_ID, name)
            self.assertEqual(doc.get("status"), "FIXTURE_PACKAGE_DRAFT", name)
            self.assertEqual(doc.get("ssot_repository"), _CBOR_CORPUS_SSOT_REPO, name)
            self.assertEqual(doc.get("ssot_reference"), _CBOR_CORPUS_SSOT_REF, name)

        # 2. Travas de não-autorização ativas em manifest.json (CORPUS-I04 / CORPUS-I07).
        locks = manifest.get("governance_locks")
        self.assertIsInstance(locks, dict)
        for lock in _CBOR_CORPUS_REQUIRED_LOCKS:
            self.assertIs(
                locks.get(lock),
                True,
                f"Trava obrigatória '{lock}' deve permanecer True em manifest.json",
            )

        # 3. Reconciliação criptográfica com o SSOT sem padrão concorrente.
        reconciliation = manifest.get("reconciliation")
        self.assertIsInstance(reconciliation, dict)
        self.assertEqual(reconciliation.get("canonical_aos_cbor_profile"), "AOS-CBOR-C14N-1")
        self.assertEqual(
            reconciliation.get("aos_cp_vectors_path"),
            _CBOR_CORPUS_AOS_VECTORS_PATH,
        )
        self.assertEqual(
            reconciliation.get("aos_cp_vectors_sha256"),
            _CBOR_CORPUS_AOS_VECTORS_SHA256,
        )
        self.assertEqual(
            reconciliation.get("aos_core_cddl_path"),
            _CBOR_CORPUS_AOS_CDDL_PATH,
        )
        self.assertEqual(
            reconciliation.get("aos_core_cddl_sha256"),
            _CBOR_CORPUS_AOS_CDDL_SHA256,
        )
        self.assertIs(reconciliation.get("competing_standard_created"), False)
        self.assertIs(reconciliation.get("existing_vectors_modified"), False)

        trace_recon = traceability.get("aos_cbor_c14n_1_reconciliation")
        self.assertIsInstance(trace_recon, dict)
        self.assertEqual(trace_recon.get("aos_cp_vectors_path"), _CBOR_CORPUS_AOS_VECTORS_PATH)
        self.assertEqual(trace_recon.get("aos_cp_vectors_sha256"), _CBOR_CORPUS_AOS_VECTORS_SHA256)
        self.assertEqual(trace_recon.get("aos_core_cddl_path"), _CBOR_CORPUS_AOS_CDDL_PATH)
        self.assertEqual(trace_recon.get("aos_core_cddl_sha256"), _CBOR_CORPUS_AOS_CDDL_SHA256)

        # 4. Contagem exata 15 + 19 = 34 em disco e no manifesto.
        self.assertEqual(manifest.get("counts"), {"positive": 15, "negative": 19, "total": 34})
        pos_files = sorted(p.name for p in (_CBOR_CORPUS_DIR / "fixtures" / "positive").glob("*"))
        neg_files = sorted(p.name for p in (_CBOR_CORPUS_DIR / "fixtures" / "negative").glob("*"))
        self.assertEqual(pos_files, [f"CBOR-V{i:03d}.cbor" for i in range(1, 16)])
        self.assertEqual(neg_files, [f"CBOR-N{i:03d}.cbor" for i in range(1, 20)])

        fixtures = manifest.get("fixtures")
        self.assertIsInstance(fixtures, list)
        self.assertEqual(len(fixtures), 34)
        by_id = {entry["id"]: entry for entry in fixtures}
        self.assertEqual(len(by_id), 34)

        # 5. Integridade byte a byte (hex, byte_length, sha256) das 15 positivas.
        for fid, expected_hex, expected_len, expected_sha256 in _CBOR_CORPUS_EXPECTED_POSITIVES:
            entry = by_id[fid]
            expected_rel = f"fixtures/positive/{fid}.cbor"
            self.assertEqual(entry["path"], expected_rel)
            self.assertEqual(entry["classification"], "positive")
            self.assertEqual(entry["expected_result"], "ACCEPT")
            self.assertIsNone(entry["expected_error_code"])
            self.assertIsNone(entry["error_layer"])
            self.assertEqual(entry["hex"], expected_hex)
            self.assertEqual(entry["byte_length"], expected_len)
            self.assertEqual(entry["sha256"], expected_sha256)

            raw_bytes = (_CBOR_CORPUS_DIR / expected_rel).read_bytes()
            self.assertEqual(raw_bytes.hex(), expected_hex, fid)
            self.assertEqual(len(raw_bytes), expected_len, fid)
            self.assertEqual(hashlib.sha256(raw_bytes).hexdigest(), expected_sha256, fid)

        # 6. Integridade byte a byte (hex, byte_length, sha256) e classificação das 19 negativas.
        for (
            fid,
            expected_hex,
            expected_len,
            expected_sha256,
            expected_code,
            expected_layer,
        ) in _CBOR_CORPUS_EXPECTED_NEGATIVES:
            entry = by_id[fid]
            expected_rel = f"fixtures/negative/{fid}.cbor"
            self.assertEqual(entry["path"], expected_rel)
            self.assertEqual(entry["classification"], "negative")
            self.assertEqual(entry["expected_result"], "REJECT")
            self.assertEqual(entry["expected_error_code"], expected_code)
            self.assertEqual(entry["error_layer"], expected_layer)
            self.assertEqual(entry["hex"], expected_hex)
            self.assertEqual(entry["byte_length"], expected_len)
            self.assertEqual(entry["sha256"], expected_sha256)

            raw_bytes = (_CBOR_CORPUS_DIR / expected_rel).read_bytes()
            self.assertEqual(raw_bytes.hex(), expected_hex, fid)
            self.assertEqual(len(raw_bytes), expected_len, fid)
            self.assertEqual(hashlib.sha256(raw_bytes).hexdigest(), expected_sha256, fid)

        # 7. Emendas normativas obrigatórias CBOR-N002 (subperfil AOS-CBOR-C14N-1) e CBOR-N018 (schema_profile_validation).
        n002_manifest = by_id["CBOR-N002"]
        self.assertEqual(n002_manifest.get("subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_manifest.get("map_key_policy"), "int_only")

        n002_amendment = manifest.get("normative_amendments", {}).get("CBOR-N002")
        self.assertIsInstance(n002_amendment, dict)
        self.assertEqual(n002_amendment.get("subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_amendment.get("map_key_policy"), "int_only")
        self.assertEqual(n002_amendment.get("superset_profile"), "ARKHE-CBOR-C14N-1")
        self.assertEqual(n002_amendment.get("superset_map_key_policy"), "int_or_tstr")
        self.assertEqual(n002_amendment.get("expected_error_code"), "ERR_CBOR_NON_INTEGER_MAP_KEY")
        self.assertEqual(n002_amendment.get("error_layer"), "cbor_parser_syntax")

        n002_rules = [
            rule
            for rule in error_registry.get("normative_rules", [])
            if rule.get("rule_id") == "CBOR-N002-AOS-SUBPROFILE-BOUNDARY"
        ]
        self.assertEqual(len(n002_rules), 1)
        self.assertEqual(n002_rules[0].get("required_subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_rules[0].get("map_key_policy"), "int_only")

        n018_manifest = by_id["CBOR-N018"]
        self.assertEqual(n018_manifest["expected_error_code"], "ERR_SCHEMA_INT_OUT_OF_RANGE")
        self.assertEqual(n018_manifest["error_layer"], "schema_profile_validation")
        self.assertNotEqual(n018_manifest["error_layer"], "cbor_parser_syntax")

        n018_amendment = manifest.get("normative_amendments", {}).get("CBOR-N018")
        self.assertIsInstance(n018_amendment, dict)
        self.assertEqual(n018_amendment.get("expected_error_code"), "ERR_SCHEMA_INT_OUT_OF_RANGE")
        self.assertEqual(n018_amendment.get("error_layer"), "schema_profile_validation")
        self.assertEqual(n018_amendment.get("forbidden_error_layer"), "cbor_parser_syntax")

        layers = error_registry.get("layers", {})
        syntax_ids = layers.get("cbor_parser_syntax", {}).get("fixture_ids", [])
        schema_ids = layers.get("schema_profile_validation", {}).get("fixture_ids", [])
        self.assertEqual(len(syntax_ids), 14)
        self.assertEqual(len(schema_ids), 5)
        self.assertIn("CBOR-N018", schema_ids)
        self.assertNotIn("CBOR-N018", syntax_ids)

        error_codes = error_registry.get("error_codes", [])
        self.assertEqual(len(error_codes), 19)
        err_by_code = {item["code"]: item for item in error_codes}
        self.assertEqual(len(err_by_code), 19)
        n002_err = err_by_code["ERR_CBOR_NON_INTEGER_MAP_KEY"]
        self.assertEqual(n002_err.get("subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_err.get("normative_rule"), "CBOR-N002-AOS-SUBPROFILE-BOUNDARY")

        n018_err = err_by_code["ERR_SCHEMA_INT_OUT_OF_RANGE"]
        self.assertEqual(n018_err["fixtures"], ["CBOR-N018"])
        self.assertEqual(n018_err["error_layer"], "schema_profile_validation")
        self.assertEqual(n018_err.get("forbidden_error_layer"), "cbor_parser_syntax")

        # 8. Rastreabilidade consistente para todas as 34 fixtures.
        trace_entries = traceability.get("fixture_traceability", [])
        self.assertEqual(len(trace_entries), 34)
        trace_by_id = {item["fixture_id"]: item for item in trace_entries}
        self.assertEqual(set(trace_by_id.keys()), set(by_id.keys()))
        self.assertEqual(trace_by_id["CBOR-N002"].get("subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(trace_by_id["CBOR-N002"].get("map_key_policy"), "int_only")
        self.assertEqual(trace_by_id["CBOR-N018"]["error_layer"], "schema_profile_validation")
        self.assertEqual(
            trace_by_id["CBOR-N018"]["forbidden_layer_classification"],
            "cbor_parser_syntax",
        )

        # 9. generation-report.json deve registrar NOT_RUN sem execução simulada de parsers.
        self.assertEqual(generation_report.get("execution_status"), "NOT_RUN")
        self.assertIs(generation_report.get("parsers_authorized"), False)
        self.assertIs(generation_report.get("implementation_authorized"), False)
        self.assertIs(generation_report.get("freeze_authorized"), False)
        self.assertEqual(generation_report.get("homologation_status"), "NOT_ESTABLISHED")
        self.assertEqual(
            generation_report.get("governance_locks"),
            list(_CBOR_CORPUS_REQUIRED_LOCKS),
        )
        self.assertEqual(
            generation_report.get("fixture_counts"),
            {"positive": 15, "negative": 19, "total": 34},
        )
        self.assertEqual(generation_report.get("parser_runs"), [])
        self.assertEqual(generation_report.get("interop_results"), [])


if __name__ == "__main__":
    unittest.main()
