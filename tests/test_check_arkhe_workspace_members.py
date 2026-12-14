"""Testes unitários para scripts/check_arkhe_workspace_members.py."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_arkhe_workspace_members as guard  # noqa: E402


class TestCheckArkheWorkspaceMembers(unittest.TestCase):
    def test_real_arkhe_workspace_approves_all_crates(self) -> None:
        all_crates, missing_crates = guard.find_undeclared_crates(ROOT)
        self.assertEqual(len(all_crates), 10)
        self.assertEqual(missing_crates, [])
        self.assertIn("arkhe/crates/arkhe-rfc0002-attestation", all_crates)

    def test_fails_when_member_is_removed_from_workspace_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            for name in ("crate-a", "crate-b"):
                crate_dir = ws / "arkhe" / "crates" / name
                crate_dir.mkdir(parents=True)
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\n',
                    encoding="utf-8",
                )

            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n    "arkhe/crates/crate-a",\n]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("arkhe/crates/crate-b", stderr.getvalue())

    def test_accepts_crate_declared_in_workspace_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            for name in ("crate-a", "crate-excluded"):
                crate_dir = ws / "arkhe" / "crates" / name
                crate_dir.mkdir(parents=True)
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\n',
                    encoding="utf-8",
                )

            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["arkhe/crates/crate-a"]\n'
                'exclude = ["arkhe/crates/crate-excluded"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 0)
            self.assertIn("OK:", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
