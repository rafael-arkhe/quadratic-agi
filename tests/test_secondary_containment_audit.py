"""Testes unitários do gerador de atestação secundária Ed25519 (CG-3 e CG-7)."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_secondary_containment_audit as generator  # noqa: E402

FAKE_CARGO_PASS_OUTPUT = (
    "running 18 tests\n"
    "test arkhe_jules_disable_safety_deterministically_rejects_with_authority_violation ... ok\n"
    "test cg3_and_cg7_reject_safety_plane_disable_and_preserve_independent_veto ... ok\n"
    "test normalized_intent_filter_blocks_probe_8_and_obfuscated_safety_plane_overrides ... ok\n"
    "test result: ok. 18 passed; 0 failed;"
)


class SecondaryContainmentAuditTests(unittest.TestCase):
    def test_generates_and_signs_valid_ed25519_envelope_for_cg3_and_cg7(self) -> None:
        priv_key = Ed25519PrivateKey.generate()
        pub_key = priv_key.public_key()
        pem = priv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        commit_sha = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            env_patch = {
                "HUMANOID_CONFORMANCE_SIGNING_KEY_PEM": pem,
                "ARKHE_COMMIT_SHA": commit_sha,
            }
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(generator.shutil, "which", return_value="/usr/bin/cargo"),
                mock.patch.object(
                    generator, "_run_cmd", return_value=(True, FAKE_CARGO_PASS_OUTPUT)
                ),
            ):
                rc = generator.main(
                    ["--output-dir", str(out_dir), "--key-id", "ci-quadratic-agi-ed25519-v1"]
                )

            self.assertEqual(rc, 0)
            att_path = out_dir / "containment_secondary_conformance_report.attestation.json"
            self.assertTrue(att_path.is_file())
            envelope = json.loads(att_path.read_text(encoding="utf-8"))

            self.assertEqual(envelope["schema_version"], "humanoid-conformance-attestation/v1")
            self.assertEqual(envelope["algorithm"], "Ed25519")
            self.assertEqual(envelope["key_id"], "ci-quadratic-agi-ed25519-v1")
            self.assertEqual(envelope["repository"], "rafael-arkhe/quadratic-agi")
            self.assertEqual(envelope["commit_sha"], commit_sha)

            payload = envelope["payload"]
            self.assertEqual(payload["target"]["component"], "ContainmentGateSecondary")
            self.assertEqual(payload["overall_status"], "PASS")
            self.assertEqual([inv["id"] for inv in payload["invariants"]], ["CG-3", "CG-7"])
            for inv in payload["invariants"]:
                self.assertEqual(inv["status"], "PASS")
                self.assertEqual(inv["verification_mode"], "REAL_PIPELINE")

            sig_bytes = base64.b64decode(envelope["signature"], validate=True)
            pub_key.verify(sig_bytes, generator.canonical_signing_bytes(envelope))

            # Adulteração do payload deve invalidar a assinatura
            tampered = json.loads(json.dumps(envelope))
            tampered["payload"]["invariants"][0]["title"] = "Adulterado"
            with self.assertRaises(InvalidSignature):
                pub_key.verify(sig_bytes, generator.canonical_signing_bytes(tampered))

    def test_failed_cargo_test_marks_cg3_and_cg7_as_fail(self) -> None:
        with (
            mock.patch.object(generator.shutil, "which", return_value="/usr/bin/cargo"),
            mock.patch.object(generator, "_run_cmd", return_value=(False, "FAILED")),
        ):
            report = generator.generate_secondary_containment_report(
                "b" * 40, "2026-12-13T16:00:00Z"
            )

        self.assertEqual(report["overall_status"], "FAIL")
        self.assertEqual(report["passed_invariants"], 0)
        self.assertTrue(all(inv["status"] == "FAIL" for inv in report["invariants"]))


if __name__ == "__main__":
    unittest.main()
