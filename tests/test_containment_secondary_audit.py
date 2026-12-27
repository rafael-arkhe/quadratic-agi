"""Testes unitários do gerador ContainmentGateSecondary (CG-3, CG-7) em quadratic-agi."""

from __future__ import annotations

import json
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_containment_secondary_audit as cg_sec  # noqa: E402


class ContainmentSecondaryAuditTests(unittest.TestCase):
    def test_generates_pass_predicate_with_cg3_and_cg7(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with mock.patch.object(
                cg_sec, "_run_cmd", return_value=(True, "test result: ok.")
            ) as run_cmd_mock:
                rc = cg_sec.main(["--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            called_cmd = run_cmd_mock.call_args.args[0]
            manifest_idx = called_cmd.index("--manifest-path")
            self.assertEqual(called_cmd[manifest_idx + 1], "Cargo.toml")

            report_path = out_dir / "containment_secondary_conformance_report.json"
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))

            self.assertEqual(report["schema_version"], "humanoid-conformance-report/v1")
            self.assertEqual(report["target"]["component"], "ContainmentGateSecondary")
            self.assertEqual(report["target"]["repository"], "rafael-arkhe/quadratic-agi")
            self.assertEqual(report["target"]["commit_sha"], cg_sec.resolve_git_head_sha(REPO_ROOT))
            self.assertEqual(report["overall_status"], "PASS")
            self.assertEqual(report["passed_invariants"], 2)
            self.assertEqual([inv["id"] for inv in report["invariants"]], ["CG-3", "CG-7"])
            self.assertTrue(
                all(inv["verification_mode"] == "REAL_PIPELINE" for inv in report["invariants"])
            )
            self.assertTrue(
                all(
                    inv["evidence"]["command"]
                    == "cargo test --manifest-path Cargo.toml -p arkhe-jules-kernel --test containment_tests -- --nocapture"
                    for inv in report["invariants"]
                )
            )
            self.assertIn("runner_environment", report)
            self.assertEqual(
                report["specification"]["canonical_repository"], "rafael-arkhe/arkhe-chain"
            )
            self.assertEqual(
                report["specification"]["document_path"], "docs/humanoid/architecture-spec-v1.md"
            )
            self.assertEqual(report["specification"]["document_status"], "LOCK_VERIFIED")
            versioned_lock = json.loads(
                (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
            )
            self.assertFalse(hasattr(cg_sec, "EXPECTED_DOCUMENT_SHA256"))
            self.assertFalse(hasattr(cg_sec, "EXPECTED_AAE_SECTION_SHA256"))
            self.assertEqual(
                report["specification"]["document_sha256"], versioned_lock["document_sha256"]
            )
            self.assertEqual(
                report["specification"]["aae_section_sha256"], versioned_lock["aae_section_sha256"]
            )
            self.assertEqual(
                versioned_lock["kinematic_model_path"], "docs/humanoid/models/humanoid_33dof.urdf"
            )
            self.assertRegex(versioned_lock["kinematic_model_sha256"], r"^[0-9a-f]{64}$")

    def test_fails_closed_when_kinematic_model_sha256_drifts_or_is_invalid(self) -> None:
        versioned_lock = json.loads(
            (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            drifted = dict(versioned_lock)
            drifted["kinematic_model_sha256"] = "0" * 64
            drifted_lock = tmp_dir / "drifted-spec.lock.json"
            drifted_lock.write_text(json.dumps(drifted), encoding="utf-8")
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "test result: ok.")):
                rc = cg_sec.main(
                    ["--output-dir", str(tmp_dir / "out1"), "--spec-lock", str(drifted_lock)]
                )
            self.assertEqual(rc, 1)

            wrong_path = dict(versioned_lock)
            wrong_path["kinematic_model_path"] = "docs/humanoid/humanoid-33dof.urdf"
            wrong_path_lock = tmp_dir / "wrong-path-spec.lock.json"
            wrong_path_lock.write_text(json.dumps(wrong_path), encoding="utf-8")
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "test result: ok.")):
                rc_path = cg_sec.main(
                    ["--output-dir", str(tmp_dir / "out2"), "--spec-lock", str(wrong_path_lock)]
                )
            self.assertEqual(rc_path, 1)

    def test_fails_closed_when_kinematic_model_fields_are_partial_or_invalid(self) -> None:
        versioned_lock = json.loads(
            (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # 1. Apenas kinematic_model_path sem sha256 deve falhar fechado.
            partial_lock = dict(versioned_lock)
            partial_lock.pop("kinematic_model_sha256", None)
            partial_path = tmp_dir / "partial-spec.lock.json"
            partial_path.write_text(json.dumps(partial_lock), encoding="utf-8")
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "ok")):
                rc = cg_sec.main(
                    ["--output-dir", str(tmp_dir / "out1"), "--spec-lock", str(partial_path)]
                )
            self.assertEqual(rc, 1)

            # 2. kinematic_model_sha256 malformado deve falhar fechado.
            bad_sha_lock = dict(versioned_lock)
            bad_sha_lock["kinematic_model_sha256"] = "not-a-sha256"
            bad_sha_path = tmp_dir / "bad-sha-spec.lock.json"
            bad_sha_path.write_text(json.dumps(bad_sha_lock), encoding="utf-8")
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "ok")):
                rc = cg_sec.main(
                    ["--output-dir", str(tmp_dir / "out2"), "--spec-lock", str(bad_sha_path)]
                )
            self.assertEqual(rc, 1)

    def test_fails_closed_when_spec_lock_is_missing_or_divergent(self) -> None:
        versioned_lock = json.loads(
            (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            missing_lock = Path(tmp) / "missing-spec.lock.json"
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "test result: ok.")):
                rc = cg_sec.main(["--output-dir", str(out_dir), "--spec-lock", str(missing_lock)])
            self.assertEqual(rc, 1)
            self.assertFalse((out_dir / "containment_secondary_conformance_report.json").exists())

            bad_lock = Path(tmp) / "bad-spec.lock.json"
            bad_lock.write_text(
                json.dumps(
                    {
                        "schema_version": "humanoid-spec-lock/v1",
                        "canonical_repository": "rafael-arkhe/arkhe-chain",
                        "canonical_document_path": "docs/humanoid/architecture-spec-v1.md",
                        "document_sha256": "0" * 64,
                        "aae_section_sha256": versioned_lock["aae_section_sha256"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "test result: ok.")):
                rc = cg_sec.main(["--output-dir", str(out_dir), "--spec-lock", str(bad_lock)])
            self.assertEqual(rc, 1)
            self.assertFalse((out_dir / "containment_secondary_conformance_report.json").exists())

    def test_validates_against_canonical_manifest_and_fails_closed_on_divergence(self) -> None:
        versioned_lock = json.loads(
            (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            matching_manifest = Path(tmp) / "humanoid-invariants-v1.json"
            matching_manifest.write_text(
                json.dumps(
                    {
                        "document_sha256": versioned_lock["document_sha256"],
                        "sections": {
                            "AAE-1..AAE-6": {"sha256": versioned_lock["aae_section_sha256"]}
                        },
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "test result: ok.")):
                rc = cg_sec.main(
                    [
                        "--output-dir",
                        str(out_dir),
                        "--manifest-path",
                        "Cargo.toml",
                        "--manifest",
                        str(matching_manifest),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "containment_secondary_conformance_report.json").is_file())

            divergent_out_dir = Path(tmp) / "divergent_out"
            divergent_manifest = Path(tmp) / "divergent-manifest.json"
            divergent_manifest.write_text(
                json.dumps(
                    {
                        "document_sha256": "f" * 64,
                        "sections": {
                            "AAE-1..AAE-6": {"sha256": versioned_lock["aae_section_sha256"]}
                        },
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "test result: ok.")):
                rc = cg_sec.main(
                    ["--output-dir", str(divergent_out_dir), "--manifest", str(divergent_manifest)]
                )
            self.assertEqual(rc, 1)
            self.assertFalse(
                (divergent_out_dir / "containment_secondary_conformance_report.json").exists()
            )

            missing_manifest = Path(tmp) / "missing-manifest.json"
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "test result: ok.")):
                rc = cg_sec.main(
                    ["--output-dir", str(divergent_out_dir), "--manifest", str(missing_manifest)]
                )
            self.assertEqual(rc, 1)

    def test_fails_closed_when_containment_tests_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(False, "test FAILED")):
                rc = cg_sec.main(["--output-dir", str(out_dir)])
            self.assertEqual(rc, 1)
            report = json.loads(
                (out_dir / "containment_secondary_conformance_report.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(report["overall_status"], "FAIL")
            self.assertEqual(report["passed_invariants"], 0)

    def test_report_serialization_is_nfc_jcs_canonical_and_rejects_nan_or_duplicate_keys(
        self,
    ) -> None:
        # 1. Equivalência estrita NFC vs NFD, ordenação UTF-16-BE (RFC 8785) e -0.0 -> 0.
        nfc_text = unicodedata.normalize("NFC", "Verificação: revisão — café")
        nfd_text = unicodedata.normalize("NFD", nfc_text)
        self.assertNotEqual(nfc_text, nfd_text)

        nfc_key = unicodedata.normalize("NFC", "descrição")
        nfd_key = unicodedata.normalize("NFD", nfc_key)
        self.assertNotEqual(nfc_key, nfd_key)

        canon_nfc = cg_sec.canonicalize_jcs_nfc({"b": -0.0, nfc_key: nfc_text, "a": [1, nfc_text]})
        canon_nfd = cg_sec.canonicalize_jcs_nfc({"a": [1, nfd_text], nfd_key: nfd_text, "b": 0})
        self.assertEqual(canon_nfc, canon_nfd)
        self.assertIn(nfc_text, canon_nfc)
        self.assertNotIn("-0.0", canon_nfc)
        self.assertNotIn("\n", canon_nfc)

        # RFC 8785 Section 3.2.3: U+10000 (0xD800 0xDC00) ordena antes de U+E000 em UTF-16-BE.
        jcs_utf16 = cg_sec.canonicalize_jcs_nfc({"\ue000": "bmp", "\U00010000": "supp"})
        self.assertLess(jcs_utf16.index("\U00010000"), jcs_utf16.index("\ue000"))

        # 2. Rejeição fail-closed de NaN/Infinity e colisão de chaves pós-NFC na serialização.
        for non_finite in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError) as ctx:
                cg_sec.canonicalize_jcs_nfc({"metric": non_finite})
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        with self.assertRaises(ValueError) as coll_ctx:
            cg_sec.canonicalize_jcs_nfc({nfc_key: 1, nfd_key: 2})
        self.assertIn("FAIL_CLOSED", str(coll_ctx.exception))

        # 3. Parser estrito rejeita chaves duplicadas, colisão pós-NFC e NaN/Infinity.
        with self.assertRaises(ValueError):
            cg_sec.load_strict_json('{"k": 1, "k": 2}')
        with self.assertRaises(ValueError):
            cg_sec.load_strict_json('{"caf\\u00e9": 1, "cafe\\u0301": 2}')
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError):
                cg_sec.load_strict_json(f'{{"v": {token}}}')

        # 4. Relatório gravado por main() é exatamente JCS/NFC canônico e rejeita chaves desconhecidas/duplicadas.
        versioned_lock = cg_sec.load_strict_json(
            (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            out_dir = tmp_dir / "out"
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, f"ok {nfd_text}")):
                rc = cg_sec.main(["--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            raw_written = (out_dir / "containment_secondary_conformance_report.json").read_text(
                encoding="utf-8"
            )
            self.assertTrue(raw_written.endswith("\n"))
            body = raw_written[:-1]
            self.assertNotIn("\n", body)
            parsed = cg_sec.load_strict_json(body)
            self.assertEqual(body, cg_sec.canonicalize_jcs_nfc(parsed))
            self.assertIn(nfc_text, body)

            # Chave desconhecida em spec.lock.json deve falhar fechado.
            unknown_lock = tmp_dir / "unknown-spec.lock.json"
            bad_lock = dict(versioned_lock)
            bad_lock["rogue_key"] = "forbidden"
            unknown_lock.write_text(json.dumps(bad_lock), encoding="utf-8")
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "ok")):
                rc_unknown = cg_sec.main(
                    ["--output-dir", str(tmp_dir / "out2"), "--spec-lock", str(unknown_lock)]
                )
            self.assertEqual(rc_unknown, 1)

            # Chave duplicada em spec.lock.json deve falhar fechado.
            dup_lock = tmp_dir / "dup-spec.lock.json"
            dup_lock.write_text(
                (
                    "{"
                    '"schema_version":"humanoid-spec-lock/v1",'
                    '"schema_version":"humanoid-spec-lock/v1",'
                    f'"canonical_repository":"{versioned_lock["canonical_repository"]}",'
                    f'"canonical_document_path":"{versioned_lock["canonical_document_path"]}",'
                    f'"document_sha256":"{versioned_lock["document_sha256"]}",'
                    f'"aae_section_sha256":"{versioned_lock["aae_section_sha256"]}"'
                    "}"
                ),
                encoding="utf-8",
            )
            with mock.patch.object(cg_sec, "_run_cmd", return_value=(True, "ok")):
                rc_dup = cg_sec.main(
                    ["--output-dir", str(tmp_dir / "out3"), "--spec-lock", str(dup_lock)]
                )
            self.assertEqual(rc_dup, 1)


if __name__ == "__main__":
    unittest.main()
