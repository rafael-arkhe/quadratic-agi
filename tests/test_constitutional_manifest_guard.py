"""Testes unitários para o guarda de manifesto constitucional e pinos Cargo em quadratic-agi."""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_architecture_registry  # noqa: E402


class ConstitutionalManifestGuardTests(unittest.TestCase):
    def _clone_minimal_repo(self, target: Path) -> None:
        (target / "locales").mkdir(parents=True)
        (target / "docs").mkdir(parents=True)
        (target / "arkhe").mkdir(parents=True)
        (target / "arkhe-agi-p2p").mkdir(parents=True)

        shutil.copy2(ROOT / "architecture-registry.toml", target / "architecture-registry.toml")
        shutil.copy2(ROOT / "locales/pt-BR.json", target / "locales/pt-BR.json")
        shutil.copy2(ROOT / "locales/en-US.json", target / "locales/en-US.json")
        shutil.copy2(ROOT / "docs/ARCHITECTURE.md", target / "docs/ARCHITECTURE.md")
        shutil.copy2(ROOT / "arkhe/Cargo.toml", target / "arkhe/Cargo.toml")
        shutil.copy2(ROOT / "arkhe-agi-p2p/Cargo.toml", target / "arkhe-agi-p2p/Cargo.toml")

    def test_repository_passes_constitutional_manifest_guard(self) -> None:
        errors = check_architecture_registry.validate_repository(
            ROOT, "rafael-arkhe/quadratic-agi", ROOT / "architecture-registry.toml"
        )
        self.assertEqual(errors, [])

    def test_guard_rejects_stale_arkhe_core_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            cargo_path = tmp_root / "arkhe/Cargo.toml"
            cargo_path.write_text(
                re.sub(
                    r'(arkhe-core\s*=\s*\{[^}]*rev\s*=\s*")[0-9a-f]{40}(")',
                    r"\g<1>df9ca646c9c6cdf0c76fc503962cade19ad17711\g<2>",
                    cargo_path.read_text(encoding="utf-8"),
                ),
                encoding="utf-8",
            )
            errors = check_architecture_registry.validate_repository(
                tmp_root, "rafael-arkhe/quadratic-agi", tmp_root / "architecture-registry.toml"
            )
            self.assertTrue(any("pino obsoleto ou divergente de arkhe-core" in e for e in errors))

    def test_guard_rejects_pt_br_locale_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            pt_path = tmp_root / "locales/pt-BR.json"
            data = json.loads(pt_path.read_text(encoding="utf-8"))
            data["invariant.INV-ARKHE-01.title"] = "Título Divergente"
            pt_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

            errors = check_architecture_registry.validate_repository(
                tmp_root, "rafael-arkhe/quadratic-agi", tmp_root / "architecture-registry.toml"
            )
            self.assertTrue(any("Deriva detectada em locales/pt-BR.json" in e for e in errors))

    def test_guard_rejects_architecture_spec_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            arch_path = tmp_root / "docs/ARCHITECTURE.md"
            arch_path.write_text(
                arch_path.read_text(encoding="utf-8").replace(
                    "INV-ARKHE-18 (Autonomous Capability Expansion Is Forbidden)",
                    "INV-ARKHE-18 (Drifted Title)",
                ),
                encoding="utf-8",
            )
            errors = check_architecture_registry.validate_repository(
                tmp_root, "rafael-arkhe/quadratic-agi", tmp_root / "architecture-registry.toml"
            )
            self.assertTrue(any("Deriva detectada em docs/ARCHITECTURE.md" in e for e in errors))

    def test_guard_rejects_external_manifest_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            fake_manifest = tmp_root / "constitutional_invariants.json"
            fake_manifest.write_text(
                '{"manifest_version":"1.0.0","invariants":[]}', encoding="utf-8"
            )

            errors = check_architecture_registry.validate_repository(
                tmp_root,
                "rafael-arkhe/quadratic-agi",
                tmp_root / "architecture-registry.toml",
                manifest_override=fake_manifest,
            )
            self.assertTrue(any("Divergência de hash SHA-256" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
