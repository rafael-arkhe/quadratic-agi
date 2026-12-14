"""Testes unitários para a validação de caminhos selados em scripts/check_docs_i18n_parity.py."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_docs_i18n_parity.py"


def _write(path: Path, content: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _write_sealed_manifest(root: Path, rel_manifest: str, artifacts: list[dict]) -> None:
    manifest_path = root / rel_manifest
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    bundle_name = f"{manifest_path.name}.bundle"
    (manifest_path.parent / bundle_name).write_text("{}", encoding="utf-8")
    payload = {
        "schema_version": "arkhe-t0-v1",
        "artifacts": artifacts,
        "signatures": {
            "git_commit": "0123456789abcdef0123456789abcdef01234567",
            "sigstore_bundle": bundle_name,
        },
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _run_checker(tmp_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_root), "--mode", "strict"],
        capture_output=True,
        text=True,
    )


class TestCheckDocsI18nParitySealedGuard(unittest.TestCase):
    def test_sealed_path_with_matching_hash_and_bilingual_header_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            canonical_sha = _write(
                root / "spec" / "mmr-profile-v2.md",
                "# Perfil MMR v2 (`AKG-MMR-v2`)\n\n"
                "Idioma: Português (canônico) | [English](../docs/en/spec/mmr-profile-v2.md)\n",
            )
            _write(
                root / "docs" / "en" / "spec" / "mmr-profile-v2.md",
                "# MMR Profile v2 (`AKG-MMR-v2`)\n\n"
                "Language: [Português (canonical)](../../../spec/mmr-profile-v2.md) | English (reference mirror)\n",
            )
            _write_sealed_manifest(
                root,
                "arkhe-t1/T1.json",
                [{"path": "../spec/mmr-profile-v2.md", "sha256": canonical_sha, "normative": True}],
            )
            _write(
                root / "docs" / "i18n-manifest.json",
                json.dumps(
                    {
                        "version": 1,
                        "mode": "strict",
                        "pairs": [
                            {
                                "canonical": "spec/mmr-profile-v2.md",
                                "mirror": "docs/en/spec/mmr-profile-v2.md",
                            }
                        ],
                    }
                ),
            )

            proc = _run_checker(root)
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_sealed_path_with_divergent_hash_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "spec" / "mmr-profile-v1.md",
                "# Perfil MMR v1 (`AKG-MMR-v1`)\n\n"
                "Idioma: Português (canônico) | [English](../docs/en/spec/mmr-profile-v1.md)\n",
            )
            _write(
                root / "docs" / "en" / "spec" / "mmr-profile-v1.md",
                "# MMR Profile v1 (`AKG-MMR-v1`)\n\n"
                "Language: [Português (canonical)](../../../spec/mmr-profile-v1.md) | English (reference mirror)\n",
            )
            _write_sealed_manifest(
                root,
                "arkhe-t0/T0.json",
                [
                    {
                        "path": "../spec/mmr-profile-v1.md",
                        "sha256": "726cbbc3fcc83f119e4da52510622ffa2d5511d232100c8db200eb37388f6f8a",
                        "normative": True,
                    }
                ],
            )
            _write(
                root / "docs" / "i18n-manifest.json",
                json.dumps(
                    {
                        "version": 1,
                        "mode": "strict",
                        "pairs": [
                            {
                                "canonical": "spec/mmr-profile-v1.md",
                                "mirror": "docs/en/spec/mmr-profile-v1.md",
                            }
                        ],
                    }
                ),
            )

            proc = _run_checker(root)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("does not match sealed SHA-256 in 'arkhe-t0/T0.json'", proc.stdout)

    def test_sealed_path_without_bilingual_header_is_rejected_with_immutability_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            canonical_sha = _write(
                root / "spec" / "mmr-profile-v1.md",
                "# Arkhe MMR Profile v1 (AKG-MMR-v1)\n\nOriginal sealed English text.\n",
            )
            _write(
                root / "docs" / "en" / "spec" / "mmr-profile-v1.md",
                "# Arkhe MMR Profile v1 (AKG-MMR-v1)\n\n"
                "Language: [Português (canonical)](../../../spec/mmr-profile-v1.md) | English (reference mirror)\n",
            )
            _write_sealed_manifest(
                root,
                "arkhe-t0/T0.json",
                [{"path": "../spec/mmr-profile-v1.md", "sha256": canonical_sha, "normative": True}],
            )
            _write(
                root / "docs" / "i18n-manifest.json",
                json.dumps(
                    {
                        "version": 1,
                        "mode": "strict",
                        "pairs": [
                            {
                                "canonical": "spec/mmr-profile-v1.md",
                                "mirror": "docs/en/spec/mmr-profile-v1.md",
                            }
                        ],
                    }
                ),
            )

            proc = _run_checker(root)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("sealed by arkhe-t0/T0.json; do not edit in place", proc.stdout)

    def test_unsealed_path_passes_normally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "docs" / "guide.md",
                "# Guia\n\nIdioma: Português (canônico) | [English](en/guide.md)\n",
            )
            _write(
                root / "docs" / "en" / "guide.md",
                "# Guide\n\nLanguage: [Português (canonical)](../guide.md) | English (reference mirror)\n",
            )
            _write(
                root / "docs" / "i18n-manifest.json",
                json.dumps(
                    {
                        "version": 1,
                        "mode": "strict",
                        "pairs": [
                            {
                                "canonical": "docs/guide.md",
                                "mirror": "docs/en/guide.md",
                            }
                        ],
                    }
                ),
            )

            proc = _run_checker(root)
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
