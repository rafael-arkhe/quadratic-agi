"""Tests for ArkheOS CI tooling, allowlist validation, migration script, and pipeline contracts."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECK_SCRIPT = REPO_ROOT / "tools" / "check-reprotest-allowlist.py"
MIGRATE_SCRIPT = REPO_ROOT / "tools" / "migrate-to-composefs.sh"
CONTAINERFILE = REPO_ROOT / "Containerfile"
TOOLCHAIN_CONTAINERFILE = REPO_ROOT / "Containerfile.ci-toolchain"
WORKFLOW_FILE = REPO_ROOT / ".github" / "workflows" / "arkheos-ci.yml"
TOOLCHAIN_WORKFLOW_FILE = REPO_ROOT / ".github" / "workflows" / "arkheos-ci-toolchain.yml"
TOOLCHAIN_DOC_FILE = REPO_ROOT / "docs" / "arkheos-ci-toolchain.md"
ALLOWLIST_FILE = REPO_ROOT / "reprotest-allowlist.toml"


def _run_allowlist(*args: str, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECK_SCRIPT), *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )


def _make_deb_package(packages_dir: Path, name: str) -> Path:
    debian_dir = packages_dir / name / "debian"
    debian_dir.mkdir(parents=True, exist_ok=True)
    (debian_dir / "control").write_text(f"Source: {name}\n", encoding="utf-8")
    return packages_dir / name


class TestReprotestAllowlist:
    def test_repo_allowlist_is_valid(self) -> None:
        res = _run_allowlist("validate")
        assert res.returncode == 0, res.stderr
        assert "is valid" in res.stdout

    def test_repo_discover_returns_only_debian_packages(self) -> None:
        packages_root = REPO_ROOT / "packages"
        expected = sorted(
            entry.name
            for entry in packages_root.iterdir()
            if entry.is_dir() and (entry / "debian" / "control").is_file()
        )
        non_debian = {
            entry.name
            for entry in packages_root.iterdir()
            if entry.is_dir() and not (entry / "debian" / "control").is_file()
        }

        res = _run_allowlist("discover")
        assert res.returncode == 0, res.stderr
        discovered = res.stdout.splitlines()
        assert discovered == expected
        assert non_debian.isdisjoint(discovered)
        for pkg in discovered:
            debian_dir = packages_root / pkg / "debian"
            assert (debian_dir / "control").is_file()
            assert (debian_dir / "changelog").is_file()
            rules = debian_dir / "rules"
            assert rules.is_file()
            assert os.access(rules, os.X_OK), f"{rules} must be executable"
            assert (debian_dir / "source" / "format").is_file()

    def test_discover_finds_sorted_debian_packages(self, tmp_path: Path) -> None:
        packages_dir = tmp_path / "packages"
        _make_deb_package(packages_dir, "z-pkg")
        _make_deb_package(packages_dir, "a-pkg")
        (packages_dir / "non-deb").mkdir(parents=True)

        res = _run_allowlist("--packages-dir", str(packages_dir), "discover")
        assert res.returncode == 0
        assert res.stdout.splitlines() == ["a-pkg", "z-pkg"]

    def test_discover_require_packages_fails_closed_when_empty(self, tmp_path: Path) -> None:
        empty_dir = tmp_path / "packages"
        empty_dir.mkdir()
        (empty_dir / "python-only").mkdir()

        res = _run_allowlist("--packages-dir", str(empty_dir), "discover", "--require-packages")
        assert res.returncode != 0
        assert "no Debian packages" in res.stderr

    def test_discover_require_packages_succeeds_when_packages_exist(self, tmp_path: Path) -> None:
        packages_dir = tmp_path / "packages"
        _make_deb_package(packages_dir, "arkhe-demo")

        res = _run_allowlist("--packages-dir", str(packages_dir), "discover", "--require-packages")
        assert res.returncode == 0, res.stderr
        assert res.stdout.splitlines() == ["arkhe-demo"]

        expected_repo_pkgs = sorted(
            entry.name
            for entry in (REPO_ROOT / "packages").iterdir()
            if entry.is_dir() and (entry / "debian" / "control").is_file()
        )
        repo_res = _run_allowlist("discover", "--require-packages")
        if expected_repo_pkgs:
            assert repo_res.returncode == 0, repo_res.stderr
            assert repo_res.stdout.splitlines() == expected_repo_pkgs
        else:
            assert repo_res.returncode != 0
            assert "no Debian packages" in repo_res.stderr

    def test_validate_and_gate_active_entry(self, tmp_path: Path) -> None:
        packages_dir = tmp_path / "packages"
        _make_deb_package(packages_dir, "arkhe-demo")
        allowlist = tmp_path / "allowlist.toml"
        allowlist.write_text(
            """
[[package]]
name = "arkhe-demo"
reason = "Known build timestamp drift"
deadline = "2026-12-31"
issue = "ARKHE-999"
owner = "boot-team"
""",
            encoding="utf-8",
        )

        val = _run_allowlist(
            "--allowlist",
            str(allowlist),
            "--packages-dir",
            str(packages_dir),
            "--today",
            "2026-12-10",
            "validate",
        )
        assert val.returncode == 0, val.stderr

        allowed = _run_allowlist(
            "--allowlist",
            str(allowlist),
            "--packages-dir",
            str(packages_dir),
            "--today",
            "2026-12-10",
            "check-failure",
            "--package",
            "arkhe-demo",
        )
        assert allowed.returncode == 0
        assert "ARKHE-999" in allowed.stderr

        blocked = _run_allowlist(
            "--allowlist",
            str(allowlist),
            "--packages-dir",
            str(packages_dir),
            "--today",
            "2026-12-10",
            "check-failure",
            "--package",
            "unlisted-pkg",
        )
        assert blocked.returncode == 1
        assert "not covered" in blocked.stderr

    def test_validate_fails_on_expired_deadline(self, tmp_path: Path) -> None:
        packages_dir = tmp_path / "packages"
        _make_deb_package(packages_dir, "arkhe-demo")
        allowlist = tmp_path / "allowlist.toml"
        allowlist.write_text(
            """
[[package]]
name = "arkhe-demo"
reason = "Expired exception"
deadline = "2026-12-01"
issue = "ARKHE-100"
owner = "boot-team"
""",
            encoding="utf-8",
        )

        res = _run_allowlist(
            "--allowlist",
            str(allowlist),
            "--packages-dir",
            str(packages_dir),
            "--today",
            "2026-12-10",
            "validate",
        )
        assert res.returncode == 1
        assert "expired" in res.stderr

        # check-failure must also fail closed on expired allowlist entries
        gate = _run_allowlist(
            "--allowlist",
            str(allowlist),
            "--packages-dir",
            str(packages_dir),
            "--today",
            "2026-12-10",
            "check-failure",
            "--package",
            "arkhe-demo",
        )
        assert gate.returncode == 1
        assert "expired" in gate.stderr

    def test_validate_fails_on_nonexistent_package(self, tmp_path: Path) -> None:
        packages_dir = tmp_path / "packages"
        packages_dir.mkdir()
        allowlist = tmp_path / "allowlist.toml"
        allowlist.write_text(
            """
[[package]]
name = "arkhe-pix"
reason = "Ghost package"
deadline = "2027-01-01"
issue = "ARKHE-123"
owner = "boot-team"
""",
            encoding="utf-8",
        )

        res = _run_allowlist(
            "--allowlist",
            str(allowlist),
            "--packages-dir",
            str(packages_dir),
            "--today",
            "2026-12-10",
            "validate",
        )
        assert res.returncode == 1
        assert "does not exist" in res.stderr

    def test_validate_fails_on_missing_required_fields_or_duplicates(self, tmp_path: Path) -> None:
        packages_dir = tmp_path / "packages"
        _make_deb_package(packages_dir, "arkhe-demo")
        allowlist = tmp_path / "allowlist.toml"
        allowlist.write_text(
            """
[[package]]
name = "arkhe-demo"
reason = "Missing issue and owner"
deadline = "2027-01-01"
""",
            encoding="utf-8",
        )
        res = _run_allowlist(
            "--allowlist",
            str(allowlist),
            "--packages-dir",
            str(packages_dir),
            "--today",
            "2026-12-10",
            "validate",
        )
        assert res.returncode == 1
        assert "missing or empty required field" in res.stderr


class TestMigrateToComposefs:
    def _run_migrate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(MIGRATE_SCRIPT), *args],
            text=True,
            capture_output=True,
            check=False,
        )

    def test_bash_syntax_is_valid(self) -> None:
        res = subprocess.run(
            ["bash", "-n", str(MIGRATE_SCRIPT)],
            text=True,
            capture_output=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr

    @pytest.mark.parametrize(
        "args",
        [
            (),
            ("--target-image",),
            ("--target-image", "--dry-run"),
            ("--target-image=",),
            ("--target-image", ""),
        ],
    )
    def test_rejects_missing_target_image_value(self, args: tuple[str, ...]) -> None:
        res = self._run_migrate(*args)
        assert res.returncode != 0
        assert "ERRO:" in res.stderr

    @pytest.mark.parametrize(
        "image",
        [
            "ghcr.io/arkhe-os/arkhe:stable",
            "ghcr.io/arkhe-os/arkhe:latest",
            "ghcr.io/arkhe-os/arkhe@sha256:short",
            "ghcr.io/arkhe-os/arkhe@sha256:" + ("G" * 64),
            "@sha256:" + ("a" * 64),
        ],
    )
    def test_rejects_unpinned_or_invalid_digest(self, image: str) -> None:
        res = self._run_migrate("--target-image", image)
        assert res.returncode != 0
        assert "@sha256:" in res.stderr

    def test_accepts_valid_digest_past_validation(self, tmp_path: Path) -> None:
        digest = "a" * 64
        env = os.environ.copy()
        # Use an empty PATH so bootc-migrate check fails predictably AFTER digest validation passes
        env["PATH"] = str(tmp_path)
        res = subprocess.run(
            [
                "/usr/bin/bash",
                str(MIGRATE_SCRIPT),
                "--target-image",
                f"ghcr.io/arkhe-os/arkhe@sha256:{digest}",
            ],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        assert res.returncode != 0
        assert "Verificando bootc-migrate" in res.stdout
        assert "bootc-migrate não encontrado" in res.stderr

    def test_allow_unpinned_image_flag_bypasses_digest_guard(self, tmp_path: Path) -> None:
        env = os.environ.copy()
        env["PATH"] = str(tmp_path)
        res = subprocess.run(
            [
                "/usr/bin/bash",
                str(MIGRATE_SCRIPT),
                "--target-image",
                "ghcr.io/arkhe-os/arkhe:stable",
                "--allow-unpinned-image",
            ],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        assert res.returncode != 0
        assert "AVISO: --allow-unpinned-image activo" in res.stderr
        assert "Verificando bootc-migrate" in res.stdout


class TestPipelineContracts:
    def test_containerfile_determinism_contracts(self) -> None:
        content = CONTAINERFILE.read_text(encoding="utf-8")
        assert re.search(
            r"^FROM debian:trixie@sha256:[0-9a-f]{64} AS rootfs$",
            content,
            re.MULTILINE,
        )
        assert "/etc/apt/sources.list.d/debian.sources" in content
        assert "deb [snapshot=" not in content
        assert (
            "deb [check-valid-until=no] "
            "http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ trixie main"
        ) in content
        assert (
            "deb [check-valid-until=no] "
            "http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}/ "
            "trixie-security main"
        ) in content
        assert "$(uname -r)" not in content
        assert "uname -r" not in content
        for line in content.splitlines():
            if line.strip().startswith("COPY "):
                assert "$(" not in line, f"Unexpanded command substitution in COPY: {line}"
        assert 'org.opencontainers.image.revision="${GIT_REVISION}"' in content
        assert 'org.opencontainers.image.created="${IMAGE_CREATED}"' in content
        assert re.search(
            r"^FROM debian:trixie@sha256:[0-9a-f]{64} AS deb-builder$",
            content,
            re.MULTILINE,
        )
        assert "COPY --from=deb-builder /out/ /tmp/local-debs/" in content
        assert "find /tmp/local-debs -maxdepth 1 -type f -name '*.deb'" in content
        assert "dracut --force --no-hostonly --reproducible" in content
        assert re.search(
            r"\bdracut\b[^\n]*--reproducible",
            content,
        ), "dracut invocation in Containerfile must include --reproducible"

    def test_workflow_contracts(self) -> None:
        content = WORKFLOW_FILE.read_text(encoding="utf-8")
        assert "github.event.pull_request.updated_at" not in content
        assert ":ci-b-" not in content
        assert content.count("--timestamp") >= 2
        assert "--html diffoscope-report.html" in content
        assert "> /tmp/boot.log 2>&1" in content
        assert "debuild" not in content
        assert "schroot" not in content
        assert "-- null" in content
        assert "DEB_BUILD_OPTIONS: reproducible=+fixfilepath" in content
        assert "domain_host" in content
        assert "tools/check-reprotest-allowlist.py validate" in content
        assert "tools/check-reprotest-allowlist.py discover --require-packages" in content
        assert "tools/check-reprotest-allowlist.py check-failure" in content

        # Active branch trigger and unrestricted pull_request trigger
        assert "create-quadratic-agi-repo-10910192364603196741" in content
        assert re.search(
            r"^\s+pull_request:\s*$",
            content,
            re.MULTILINE,
        ), "pull_request trigger must not be restricted exclusively to main"

        # Dedicated contract test job
        assert re.search(r"^  ci-tools-contracts:\s*$", content, re.MULTILINE)
        assert "pytest tests/test_arkheos_ci_tools.py -v" in content

        # Hermetic toolchain execution (no host apt-get install or cargo install)
        assert "apt-get install" not in content
        assert "cargo install" not in content
        assert "bootc install to-disk" in content
        assert "qemu-system-x86_64" in content

        # Reprotest discovery gate (no silent exit 0 bypass)
        assert re.search(r"^  detect-debian-packages:\s*$", content, re.MULTILINE)
        assert "needs: [detect-debian-packages]" in content
        assert "needs.detect-debian-packages.outputs.package_count != '0'" in content
        assert "skipping reprotest" not in content
        assert "reprotest job will be skipped" not in content

    def test_allowlist_has_no_nonexistent_packages(self) -> None:
        content = ALLOWLIST_FILE.read_text(encoding="utf-8")
        assert 'name = "arkhe-pix"' not in content
        assert 'name = "arkhe-gguf"' not in content

    def test_containerfile_dracut_uses_reproducible_flag(self) -> None:
        content = CONTAINERFILE.read_text(encoding="utf-8")
        assert re.search(
            r"dracut\b[^\n]*--reproducible",
            content,
        ), "Containerfile must invoke dracut with --reproducible"

    def test_toolchain_containerfile_contracts(self) -> None:
        assert TOOLCHAIN_CONTAINERFILE.is_file(), "Containerfile.ci-toolchain is missing"
        os_content = CONTAINERFILE.read_text(encoding="utf-8")
        tc_content = TOOLCHAIN_CONTAINERFILE.read_text(encoding="utf-8")

        base_match = re.search(
            r"^FROM (debian:trixie@sha256:[0-9a-f]{64}) AS rootfs$",
            os_content,
            re.MULTILINE,
        )
        assert base_match is not None
        pinned_base = base_match.group(1)

        snap_match = re.search(
            r"^ARG DEBIAN_SNAPSHOT=(\S+)$",
            os_content,
            re.MULTILINE,
        )
        assert snap_match is not None
        debian_snapshot = snap_match.group(1)

        assert f"FROM {pinned_base} AS bootc-builder" in tc_content
        assert f"FROM {pinned_base} AS toolchain" in tc_content
        assert f"ARG DEBIAN_SNAPSHOT={debian_snapshot}" in tc_content
        assert "deb [snapshot=" not in tc_content
        assert (
            "deb [check-valid-until=no] "
            "http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ trixie main"
        ) in tc_content
        assert "/etc/apt/sources.list.d/debian.sources" in tc_content

        for pkg in (
            "debhelper",
            "diffoscope",
            "disorderfs",
            "reprotest",
            "devscripts",
            "qemu-system-x86",
            "qemu-utils",
            "ovmf",
            "python3-pytest",
        ):
            assert re.search(rf"\b{re.escape(pkg)}\b", tc_content), (
                f"Containerfile.ci-toolchain must install {pkg}"
            )

        assert re.search(r"^ARG BOOTC_VERSION=[0-9]+\.[0-9]+\.[0-9]+$", tc_content, re.MULTILINE)
        assert re.search(r"^ARG BOOTC_SRC_SHA256=[0-9a-f]{64}$", tc_content, re.MULTILINE)
        assert re.search(r"^ARG BOOTC_VENDOR_SHA256=[0-9a-f]{64}$", tc_content, re.MULTILINE)
        assert "test -f Cargo.lock" in tc_content
        assert "cargo build --release --locked --offline" in tc_content
        assert "GITHUB_TOKEN" not in tc_content
        assert "PRIVATE KEY" not in tc_content

    def test_workflow_hermetic_toolchain_and_triggers_contracts(self) -> None:
        content = WORKFLOW_FILE.read_text(encoding="utf-8")
        os_content = CONTAINERFILE.read_text(encoding="utf-8")

        snap_match = re.search(
            r"^ARG DEBIAN_SNAPSHOT=(\S+)$",
            os_content,
            re.MULTILINE,
        )
        assert snap_match is not None
        assert f'DEBIAN_SNAPSHOT: "{snap_match.group(1)}"' in content

        # Active branch and unrestricted pull_request triggers
        assert "create-quadratic-agi-repo-10910192364603196741" in content
        assert re.search(r"^\s*pull_request:\s*$", content, re.MULTILINE)

        # Pinned hermetic toolchain image by immutable @sha256: digest
        assert re.search(
            r'TOOLCHAIN_IMAGE:\s*"ghcr\.io/[^"]+@sha256:[0-9a-f]{64}"',
            content,
        )

        # Zero unpinned apt-get install or cargo install steps in arkheos-ci.yml
        assert "apt-get install" not in content
        assert "cargo install" not in content

        # Contract test suite executes in CI
        assert "tests/test_arkheos_ci_tools.py" in content

        # Fail-closed reprotest discovery in reprotest job (no silent exit 0 on empty packages)
        assert "tools/check-reprotest-allowlist.py validate" in content
        assert "tools/check-reprotest-allowlist.py discover --require-packages" in content
        assert "--fail-on-empty" not in content
        assert "skipping reprotest" not in content
        assert "exit 0" not in content

    def test_toolchain_publish_workflow_and_docs_exist(self) -> None:
        assert TOOLCHAIN_WORKFLOW_FILE.is_file()
        wf_content = TOOLCHAIN_WORKFLOW_FILE.read_text(encoding="utf-8")
        assert "Containerfile.ci-toolchain" in wf_content
        assert "ghcr.io/arkhe-os/arkhe-ci-toolchain" in wf_content
        assert "--digestfile" in wf_content
        assert "create-quadratic-agi-repo-10910192364603196741" in wf_content

        assert TOOLCHAIN_DOC_FILE.is_file()
        doc_content = TOOLCHAIN_DOC_FILE.read_text(encoding="utf-8")
        assert "DEBIAN_SNAPSHOT" in doc_content
        assert "Containerfile.ci-toolchain" in doc_content
        assert "TOOLCHAIN_IMAGE" in doc_content
