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
        (target / ".github/workflows").mkdir(parents=True)

        shutil.copy2(ROOT / "architecture-registry.toml", target / "architecture-registry.toml")
        shutil.copy2(ROOT / "locales/pt-BR.json", target / "locales/pt-BR.json")
        shutil.copy2(ROOT / "locales/en-US.json", target / "locales/en-US.json")
        shutil.copy2(ROOT / "docs/ARCHITECTURE.md", target / "docs/ARCHITECTURE.md")
        shutil.copy2(ROOT / "Cargo.toml", target / "Cargo.toml")
        shutil.copy2(ROOT / "Cargo.lock", target / "Cargo.lock")
        shutil.copy2(ROOT / ".github/workflows/ci.yml", target / ".github/workflows/ci.yml")

    def test_repository_passes_constitutional_manifest_guard(self) -> None:
        errors = check_architecture_registry.validate_repository(
            ROOT, "rafael-arkhe/quadratic-agi", ROOT / "architecture-registry.toml"
        )
        self.assertEqual(errors, [])

    def test_guard_rejects_stale_arkhe_core_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            cargo_path = tmp_root / "Cargo.toml"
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

    def test_guard_rejects_duplicate_crate_in_single_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            lock_path = tmp_root / "Cargo.lock"
            duplicate_block = (
                "\n[[package]]\n"
                'name = "arkhe-verify-primitives"\n'
                'version = "0.1.0"\n'
                'source = "git+https://github.com/rafael-arkhe/arkhe'
                "?rev=2d1914b171e7f4c35577c5a613db581d6b3117a4"
                '#2d1914b171e7f4c35577c5a613db581d6b3117a4"\n'
            )
            lock_path.write_text(
                lock_path.read_text(encoding="utf-8") + duplicate_block, encoding="utf-8"
            )

            errors = check_architecture_registry.validate_repository(
                tmp_root, "rafael-arkhe/quadratic-agi", tmp_root / "architecture-registry.toml"
            )
            self.assertTrue(
                any("duplicata proibida do crate 'arkhe-verify-primitives'" in e for e in errors)
            )

    def test_guard_rejects_cross_workspace_mmr_revision_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            secondary = tmp_root / "secondary-ws"
            secondary.mkdir(parents=True)
            (secondary / "Cargo.toml").write_text(
                "[workspace]\n"
                'resolver = "2"\n'
                "members = []\n"
                "[workspace.dependencies]\n"
                'arkhe-mmr = { git = "https://github.com/rafael-arkhe/arkhe", '
                'rev = "137a0be12491696a2005e636ef8ae7aee22590bd" }\n',
                encoding="utf-8",
            )
            (secondary / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-mmr"\n'
                'version = "0.1.0"\n'
                'source = "git+https://github.com/rafael-arkhe/arkhe'
                "?rev=137a0be12491696a2005e636ef8ae7aee22590bd"
                '#137a0be12491696a2005e636ef8ae7aee22590bd"\n',
                encoding="utf-8",
            )

            errors = check_architecture_registry.validate_repository(
                tmp_root, "rafael-arkhe/quadratic-agi", tmp_root / "architecture-registry.toml"
            )
            self.assertTrue(
                any("Revisões divergentes de 'arkhe-mmr' entre workspaces" in e for e in errors)
            )

    def test_guard_rejects_dot_git_suffix_in_canonical_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._clone_minimal_repo(tmp_root)
            cargo_path = tmp_root / "Cargo.toml"
            cargo_path.write_text(
                cargo_path.read_text(encoding="utf-8").replace(
                    'arkhe-mmr = { git = "https://github.com/rafael-arkhe/arkhe"',
                    'arkhe-mmr = { git = "https://github.com/rafael-arkhe/arkhe.git"',
                ),
                encoding="utf-8",
            )

            errors = check_architecture_registry.validate_repository(
                tmp_root, "rafael-arkhe/quadratic-agi", tmp_root / "architecture-registry.toml"
            )
            self.assertTrue(any("sem sufixo '.git'" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
