"""Testes unitários do gerador ContainmentGateSecondary (CG-3, CG-7) em quadratic-agi."""

from __future__ import annotations

import json
import sys
import tempfile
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
            self.assertEqual(
                report["specification"]["document_path"],
                "rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md",
            )
            self.assertEqual(
                report["specification"]["document_status"],
                "CANONICAL_EXTERNAL_REF",
            )
            self.assertTrue(
                all(
                    inv["evidence"]["command"]
                    == "cargo test --manifest-path Cargo.toml -p arkhe-jules-kernel --test containment_tests -- --nocapture"
                    for inv in report["invariants"]
                )
            )
            self.assertIn("runner_environment", report)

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


if __name__ == "__main__":
    unittest.main()
