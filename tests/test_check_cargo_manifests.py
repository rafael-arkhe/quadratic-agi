"""Testes unitários para o guarda de manifestos Cargo (`scripts/check_cargo_manifests.py`)."""

from __future__ import annotations

import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from scripts import check_cargo_manifests

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestCheckCargoManifests(unittest.TestCase):
    def test_repository_manifests_pass(self) -> None:
        manifest_count, errors = check_cargo_manifests.check_manifests(REPO_ROOT)
        self.assertGreater(manifest_count, 0)
        self.assertEqual(errors, [])

    def test_detects_missing_workspace_dependency_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = root / "arkhe" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                '[workspace]\nmembers = []\n\n[workspace.dependencies]\narkhe-mmr = { path = "../crates/arkhe-mmr" }\n',
                encoding="utf-8",
            )

            stderr = io.StringIO()
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = check_cargo_manifests.main(["--root", str(root)])

            self.assertEqual(code, 1)
            output = stderr.getvalue()
            self.assertIn("arkhe/Cargo.toml", output)
            self.assertIn("arkhe-mmr", output)
            self.assertIn("../crates/arkhe-mmr", output)

    def test_detects_directory_without_cargo_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "crates" / "empty-dep").mkdir(parents=True)
            manifest = root / "crates" / "app" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nempty-dep = { path = "../empty-dep" }\n',
                encoding="utf-8",
            )

            _, errors = check_cargo_manifests.check_manifests(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("crates/app/Cargo.toml", errors[0])
            self.assertIn("empty-dep", errors[0])
            self.assertIn("Cargo.toml", errors[0])

    def test_detects_missing_path_in_target_and_patch_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = root / "Cargo.toml"
            manifest.write_text(
                """
[package]
name = "demo"
version = "0.1.0"

[dev-dependencies]
dev-missing = { path = "crates/dev-missing" }

[target.'cfg(unix)'.dependencies]
unix-missing = { path = "crates/unix-missing" }

[patch.crates-io]
patched-missing = { path = "crates/patched-missing" }
""",
                encoding="utf-8",
            )

            _, errors = check_cargo_manifests.check_manifests(root)
            self.assertEqual(len(errors), 3)
            joined = "\n".join(errors)
            self.assertIn("dev-missing", joined)
            self.assertIn("unix-missing", joined)
            self.assertIn("patched-missing", joined)

    def test_ignores_archive_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            archived = root / "archive" / "legacy" / "Cargo.toml"
            archived.parent.mkdir(parents=True)
            archived.write_text(
                '[dependencies]\nbroken = { path = "../does-not-exist" }\n',
                encoding="utf-8",
            )

            valid_dep = root / "crates" / "dep" / "Cargo.toml"
            valid_dep.parent.mkdir(parents=True)
            valid_dep.write_text(
                '[package]\nname = "dep"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            valid_app = root / "crates" / "app" / "Cargo.toml"
            valid_app.parent.mkdir(parents=True)
            valid_app.write_text(
                '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\ndep = { path = "../dep" }\n',
                encoding="utf-8",
            )

            manifest_count, errors = check_cargo_manifests.check_manifests(root)
            self.assertEqual(manifest_count, 2)
            self.assertEqual(errors, [])

    def test_detects_duplicate_toml_section_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = root / "crates" / "proto" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                """
[package]
name = "proto"
version = "0.1.0"

[features]
default = ["aws-lc-rs"]
aws-lc-rs = []

[features]
default = ["aws-lc-rs"]
aws-lc-rs = []
""",
                encoding="utf-8",
            )

            _, errors = check_cargo_manifests.check_manifests(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("crates/proto/Cargo.toml", errors[0])
            self.assertIn("TOML", errors[0])

    def test_detects_duplicate_workspace_members_overlap_and_nested_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nested = root / "crates" / "standalone" / "Cargo.toml"
            nested.parent.mkdir(parents=True)
            nested.write_text(
                '[package]\nname = "standalone"\nversion = "0.1.0"\n\n[workspace]\n',
                encoding="utf-8",
            )

            root_manifest = root / "Cargo.toml"
            root_manifest.write_text(
                """
[workspace]
members = [
    "crates/standalone",
    "crates/standalone",
]
exclude = [
    "crates/standalone",
]
""",
                encoding="utf-8",
            )

            _, errors = check_cargo_manifests.check_manifests(root)
            self.assertEqual(len(errors), 3)
            joined = "\n".join(errors)
            self.assertIn("membro duplicado `crates/standalone`", joined)
            self.assertIn("também aparece em `exclude`", joined)
            self.assertIn("`[workspace]` aninhado", joined)

    def test_allows_excluded_standalone_workspace_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            member = root / "crates" / "core" / "Cargo.toml"
            member.parent.mkdir(parents=True)
            member.write_text(
                '[package]\nname = "core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            standalone = root / "crates" / "standalone" / "Cargo.toml"
            standalone.parent.mkdir(parents=True)
            standalone.write_text(
                '[package]\nname = "standalone"\nversion = "0.1.0"\n\n[workspace]\n',
                encoding="utf-8",
            )

            root_manifest = root / "Cargo.toml"
            root_manifest.write_text(
                """
[workspace]
members = ["crates/core"]
exclude = ["crates/standalone"]
""",
                encoding="utf-8",
            )

            manifest_count, errors = check_cargo_manifests.check_manifests(root)
            self.assertEqual(manifest_count, 3)
            self.assertEqual(errors, [])

    def test_rejects_direct_and_renamed_fips204_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            root_manifest = root / "Cargo.toml"
            root_manifest.write_text(
                """
[workspace]
members = ["crates/app"]

[workspace.dependencies]
fips204 = "=0.4.6"
""",
                encoding="utf-8",
            )

            app_manifest = root / "crates" / "app" / "Cargo.toml"
            app_manifest.parent.mkdir(parents=True)
            app_manifest.write_text(
                """
[package]
name = "app"
version = "0.1.0"

[dependencies]
fips204.workspace = true

[dev-dependencies]
pqc_raw = { package = "fips204", version = "=0.4.6" }
""",
                encoding="utf-8",
            )

            _, errors = check_cargo_manifests.check_manifests(root)
            self.assertEqual(len(errors), 3)
            joined = "\n".join(errors)
            self.assertIn("Cargo.toml [workspace.dependencies]", joined)
            self.assertIn("crates/app/Cargo.toml [dependencies]", joined)
            self.assertIn("crates/app/Cargo.toml [dev-dependencies]", joined)
            self.assertIn("arkhe-pqc-core", joined)

    def test_rejects_multi_sha_per_git_repo_and_dot_git_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            root_manifest = root / "Cargo.toml"
            root_manifest.write_text(
                """
[workspace]
members = ["crates/app"]

[workspace.dependencies]
arkhe-core = { git = "https://github.com/rafael-arkhe/arkhe-chain.git", rev = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }

[patch."https://github.com/rafael-arkhe/arkhe-chain.git"]
arkhe-mmr = { git = "https://github.com/rafael-arkhe/arkhe", rev = "1111111111111111111111111111111111111111" }
""",
                encoding="utf-8",
            )

            app_manifest = root / "crates" / "app" / "Cargo.toml"
            app_manifest.parent.mkdir(parents=True)
            app_manifest.write_text(
                '[package]\nname = "app"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            lockfile = root / "Cargo.lock"
            lockfile.write_text(
                """
version = 4

[[package]]
name = "arkhe-mmr"
version = "0.1.0"
source = "git+https://github.com/rafael-arkhe/arkhe?rev=1111111111111111111111111111111111111111#1111111111111111111111111111111111111111"

[[package]]
name = "arkhe-pqc-core"
version = "0.1.0"
source = "git+https://github.com/rafael-arkhe/arkhe?rev=2222222222222222222222222222222222222222#2222222222222222222222222222222222222222"

[[package]]
name = "arkhe-core"
version = "0.1.0"
source = "git+https://github.com/rafael-arkhe/arkhe-chain.git?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
""",
                encoding="utf-8",
            )

            lock_errors = check_cargo_manifests.check_lockfile_git_repo_sha_uniqueness(lockfile)
            lock_joined = "\n".join(lock_errors)
            self.assertEqual(len(lock_errors), 2)
            self.assertIn("múltiplos SHAs", lock_joined)
            self.assertIn("https://github.com/rafael-arkhe/arkhe", lock_joined)
            self.assertIn("sufixo `.git`", lock_joined)

            _, manifest_errors = check_cargo_manifests.check_manifests(root)
            joined = "\n".join(manifest_errors)
            self.assertIn("Cargo.toml [workspace.dependencies]", joined)
            self.assertIn("Cargo.toml [patch]", joined)
            self.assertIn("múltiplos SHAs", joined)
            self.assertIn("sufixo `.git`", joined)

            clean_lock = {
                "package": [
                    {
                        "name": "arkhe-mmr",
                        "version": "0.1.0",
                        "source": (
                            "git+https://github.com/rafael-arkhe/arkhe"
                            "?rev=1111111111111111111111111111111111111111"
                            "#1111111111111111111111111111111111111111"
                        ),
                    },
                    {
                        "name": "arkhe-pqc-core",
                        "version": "0.1.0",
                        "source": (
                            "git+https://github.com/rafael-arkhe/arkhe"
                            "?rev=1111111111111111111111111111111111111111"
                            "#1111111111111111111111111111111111111111"
                        ),
                    },
                    {
                        "name": "arkhe-core",
                        "version": "0.1.0",
                        "source": (
                            "git+https://github.com/rafael-arkhe/arkhe-chain"
                            "?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            "#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        ),
                    },
                ]
            }
            self.assertEqual(
                check_cargo_manifests.check_lockfile_git_repo_sha_uniqueness(clean_lock),
                [],
            )


if __name__ == "__main__":
    unittest.main()
