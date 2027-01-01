"""Testes unitários para scripts/check_arkhe_workspace_members.py."""

from __future__ import annotations

import io
import re
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_arkhe_workspace_members as guard  # noqa: E402


class TestCheckArkheWorkspaceMembers(unittest.TestCase):
    def test_real_arkhe_workspace_approves_all_crates(self) -> None:
        expected_crates = sorted(
            path.parent.relative_to(ROOT).as_posix()
            for path in (ROOT / "arkhe" / "crates").glob("*/Cargo.toml")
        )
        all_crates, missing_crates = guard.find_undeclared_crates(ROOT)
        self.assertGreater(len(all_crates), 0)
        self.assertEqual(all_crates, expected_crates)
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

    def test_rejects_duplicate_entries_in_workspace_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            crate_dir = ws / "arkhe" / "crates" / "crate-a"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (ws / "Cargo.toml").write_text(
                "[workspace]\nmembers = [\n"
                '    "arkhe/crates/crate-a",\n'
                '    "./arkhe/crates/crate-a/",\n'
                "]\n",
                encoding="utf-8",
            )

            errors = guard.validate_workspace_structure(ws)
            self.assertTrue(any("workspace.members" in err for err in errors))

            with self.assertRaisesRegex(ValueError, "workspace.members.*arkhe/crates/crate-a"):
                guard.find_undeclared_crates(ws)

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("workspace.members", stderr.getvalue())
            self.assertIn("arkhe/crates/crate-a", stderr.getvalue())

    def test_rejects_duplicate_entries_in_workspace_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            crate_dir = ws / "arkhe" / "crates" / "crate-excluded"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-excluded"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (ws / "Cargo.toml").write_text(
                "[workspace]\nmembers = []\n"
                'exclude = ["arkhe/crates/crate-excluded", "arkhe/crates/crate-excluded/"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("workspace.exclude", stderr.getvalue())
            self.assertIn("arkhe/crates/crate-excluded", stderr.getvalue())

    def test_rejects_overlap_between_members_and_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            crate_dir = ws / "arkhe" / "crates" / "crate-overlap"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-overlap"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["arkhe/crates/crate-overlap"]\n'
                'exclude = ["./arkhe/crates/crate-overlap"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("simultaneamente", stderr.getvalue())
            self.assertIn("arkhe/crates/crate-overlap", stderr.getvalue())

    def test_rejects_member_declaring_nested_workspace_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            crate_dir = ws / "arkhe" / "crates" / "crate-standalone"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-standalone"\nversion = "0.1.0"\n\n[workspace]\n',
                encoding="utf-8",
            )
            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["arkhe/crates/crate-standalone"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("[workspace]", stderr.getvalue())
            self.assertIn("arkhe/crates/crate-standalone", stderr.getvalue())

    def test_accepts_standalone_workspace_when_excluded_from_glob_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            member_dir = ws / "arkhe" / "crates" / "crate-a"
            member_dir.mkdir(parents=True)
            (member_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            standalone_dir = ws / "arkhe" / "crates" / "crate-standalone"
            standalone_dir.mkdir(parents=True)
            (standalone_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-standalone"\nversion = "0.1.0"\n\n[workspace]\n',
                encoding="utf-8",
            )
            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["arkhe/crates/*"]\n'
                'exclude = ["arkhe/crates/crate-standalone"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 0)
            self.assertIn("OK:", stdout.getvalue())

    def test_accepts_excluded_crate_with_workspace_and_own_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            crate_a = ws / "arkhe" / "crates" / "crate-a"
            crate_a.mkdir(parents=True)
            (crate_a / "Cargo.toml").write_text(
                '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            isolated = ws / "arkhe" / "crates" / "crate-isolated"
            isolated.mkdir(parents=True)
            (isolated / "Cargo.toml").write_text(
                '[package]\nname = "crate-isolated"\nversion = "0.1.0"\n\n[workspace]\n',
                encoding="utf-8",
            )
            (isolated / "Cargo.lock").write_text("# lockfile\n", encoding="utf-8")

            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["arkhe/crates/crate-a"]\n'
                'exclude = ["arkhe/crates/crate-isolated"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 0)
            self.assertIn("OK:", stdout.getvalue())
            self.assertEqual(stderr.getvalue(), "")

    def test_fails_when_excluded_crate_with_lockfile_lacks_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            isolated = ws / "arkhe" / "crates" / "crate-isolated"
            isolated.mkdir(parents=True)
            (isolated / "Cargo.toml").write_text(
                '[package]\nname = "crate-isolated"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (isolated / "Cargo.lock").write_text("# lockfile\n", encoding="utf-8")

            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\nexclude = ["arkhe/crates/crate-isolated"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("Cargo.lock", stderr.getvalue())
            self.assertIn("[workspace]", stderr.getvalue())

    def test_fails_on_duplicate_entries_in_members_or_exclude(self) -> None:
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
                "[workspace]\n"
                'members = ["arkhe/crates/crate-a", "./arkhe/crates/crate-a/"]\n'
                'exclude = ["arkhe/crates/crate-excluded", "arkhe/crates/crate-excluded"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            err_output = stderr.getvalue()
            self.assertIn("workspace.members", err_output)
            self.assertIn("workspace.exclude", err_output)
            self.assertIn("duplicada", err_output)

    def test_fails_on_overlap_between_members_and_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            crate_dir = ws / "arkhe" / "crates" / "crate-both"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-both"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            (ws / "Cargo.toml").write_text(
                "[workspace]\n"
                'members = ["arkhe/crates/crate-both"]\n'
                'exclude = ["arkhe/crates/crate-both"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("sobreposição", stderr.getvalue())
            self.assertIn("arkhe/crates/crate-both", stderr.getvalue())

    def test_fails_when_member_declares_nested_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            crate_dir = ws / "arkhe" / "crates" / "crate-nested"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "crate-nested"\nversion = "0.1.0"\n\n[workspace]\n',
                encoding="utf-8",
            )

            (ws / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["arkhe/crates/crate-nested"]\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = guard.main([str(ws)])

            self.assertEqual(code, 1)
            self.assertIn("[workspace]", stderr.getvalue())
            self.assertIn("arkhe/crates/crate-nested", stderr.getvalue())

    def test_real_arkhe_workspace_passes_main(self) -> None:
        self.assertEqual(guard.validate_workspace_structure(ROOT), [])
        stderr = io.StringIO()
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = guard.main([str(ROOT)])

        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("OK:", stdout.getvalue())

    def test_cargo_lock_forbids_vulnerable_rustls_webpki_0_102(self) -> None:
        cargo_lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        versions = [
            str(pkg["version"])
            for pkg in cargo_lock.get("package", [])
            if pkg.get("name") == "rustls-webpki"
        ]
        self.assertTrue(versions, "Cargo.lock deve resolver rustls-webpki")
        vulnerable = [v for v in versions if v.startswith("0.102.")]
        self.assertEqual(
            vulnerable,
            [],
            f"Cargo.lock ainda contém rustls-webpki 0.102.* vulnerável (GHSA-82j2-j2ch-gfr8): {vulnerable}",
        )

    def test_uv_lock_enforces_cryptography_floor_50(self) -> None:
        uv_lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
        versions = [
            str(pkg["version"])
            for pkg in uv_lock.get("package", [])
            if pkg.get("name") == "cryptography"
        ]
        self.assertTrue(versions, "uv.lock deve resolver cryptography")
        below_floor: list[str] = []
        for version in versions:
            match = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
            if match is None:
                self.fail(f"Versão inválida de cryptography em uv.lock: {version}")
            parsed = tuple(int(part) for part in match.groups())
            if parsed < (50, 0, 0):
                below_floor.append(version)
        self.assertEqual(
            below_floor,
            [],
            "uv.lock contém cryptography < 50.0.0 "
            f"(CVE-2026-69247/CVE-2026-69249/GHSA-537c-gmf6-5ccf): {below_floor}",
        )

    def test_ci_workflow_pins_rust_toolchain_to_rust_toolchain_toml(self) -> None:
        toolchain_cfg = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        expected_channel = str(toolchain_cfg["toolchain"]["channel"])
        self.assertEqual(expected_channel, "1.100.1")

        ci_lines = (
            (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8").splitlines()
        )
        uses_indices = [
            idx for idx, line in enumerate(ci_lines) if "uses: dtolnay/rust-toolchain@" in line
        ]
        self.assertGreaterEqual(
            len(uses_indices),
            4,
            "Esperadas ao menos 4 invocações de dtolnay/rust-toolchain em .github/workflows/ci.yml",
        )

        missing_pin: list[int] = []
        toolchain_re = re.compile(
            rf'^\s+toolchain:\s*["\']?{re.escape(expected_channel)}["\']?\s*(?:#.*)?$'
        )
        for idx in uses_indices:
            uses_indent = len(ci_lines[idx]) - len(ci_lines[idx].lstrip(" "))
            pinned = False
            for follow in ci_lines[idx + 1 :]:
                stripped = follow.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(follow) - len(follow.lstrip(" "))
                if indent < uses_indent or (indent == uses_indent and stripped.startswith("- ")):
                    break
                if indent == uses_indent and not stripped.startswith("with:"):
                    break
                if toolchain_re.match(follow):
                    pinned = True
                    break
            if not pinned:
                missing_pin.append(idx + 1)

        self.assertEqual(
            missing_pin,
            [],
            f"Invocações de dtolnay/rust-toolchain sem toolchain: {expected_channel!r} "
            f"em .github/workflows/ci.yml (linhas 1-indexed): {missing_pin}",
        )


if __name__ == "__main__":
    unittest.main()
