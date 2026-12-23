"""Unit tests for scripts/check_workflow_permissions.py."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402


class WorkflowPermissionsAuditTests(unittest.TestCase):
    def _audit_yaml(self, content: str, filename: str = "sample.yml") -> list[cwp.Violation]:
        with tempfile.TemporaryDirectory() as tmpdir:
            wf_path = Path(tmpdir) / filename
            wf_path.write_text(content, encoding="utf-8")
            return cwp.audit_workflow_file(wf_path, display_path=filename)

    def test_cognition_attestation_pattern_passes(self) -> None:
        yaml_text = """
name: ci
on: [push, pull_request, workflow_dispatch]
permissions:
  contents: read
jobs:
  cognition-attestation:
    needs: [cognition-evidence]
    if: >-
      needs.cognition-evidence.result == 'success' &&
      (github.event_name == 'push' || github.event_name == 'workflow_dispatch') &&
      github.ref == format('refs/heads/{0}', github.event.repository.default_branch) &&
      (github.event.repository.private == false || vars.ARKHE_ATTESTATIONS_ENABLED == 'true')
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      id-token: write
      attestations: write
    steps:
      - run: echo "attest"
"""
        self.assertEqual(self._audit_yaml(yaml_text), [])

    def test_explicit_pull_request_exclusion_passes(self) -> None:
        yaml_text = """
name: toolchain
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  build-toolchain:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - run: echo "build"
  publish-toolchain:
    needs: [build-toolchain]
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      packages: write
    steps:
      - run: echo "publish"
"""
        self.assertEqual(self._audit_yaml(yaml_text), [])

    def test_non_pr_workflow_with_write_permissions_passes(self) -> None:
        yaml_text = """
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      packages: write
    steps:
      - run: echo "publish"
"""
        self.assertEqual(self._audit_yaml(yaml_text), [])

    def test_missing_job_level_if_fails(self) -> None:
        yaml_text = """
name: insecure
on: [push, pull_request]
permissions:
  contents: read
jobs:
  build-and-publish-toolchain:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      packages: write
    steps:
      - run: echo "oops"
"""
        violations = self._audit_yaml(yaml_text, "arkheos-ci-toolchain.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].file, "arkheos-ci-toolchain.yml")
        self.assertEqual(violations[0].job, "build-and-publish-toolchain")
        self.assertIn("packages: write", violations[0].message)

    def test_same_repo_pr_allowlist_with_write_permissions_fails(self) -> None:
        yaml_text = """
name: salesforce-crm-bridge
on:
  pull_request:
  push:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  sandbox:
    if: >-
      (github.event_name == 'workflow_dispatch' && inputs.run_sandbox) ||
      (github.event_name != 'workflow_dispatch' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository))
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - run: echo "sandbox"
"""
        violations = self._audit_yaml(yaml_text, "salesforce-crm-bridge.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].job, "sandbox")
        self.assertIn("attestations: write", violations[0].message)
        self.assertIn("id-token: write", violations[0].message)

    def test_top_level_write_permissions_inherited_by_job_fails(self) -> None:
        yaml_text = """
name: top-level-write
on: pull_request
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "build"
"""
        violations = self._audit_yaml(yaml_text, "bad.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].job, "build")
        self.assertIn("write-all", violations[0].message)

    def test_malformed_yaml_fails_closed(self) -> None:
        yaml_text = "name: broken\non: [pull_request\njobs:\n  a: [\n"
        violations = self._audit_yaml(yaml_text, "broken.yml")
        self.assertEqual(len(violations), 1)
        self.assertIn("YAML parse error", violations[0].message)

    def test_unparseable_if_expression_fails_closed(self) -> None:
        yaml_text = """
name: bad-if
on: [pull_request, push]
permissions:
  contents: read
jobs:
  publish:
    if: "(github.event_name != 'pull_request'"
    runs-on: ubuntu-latest
    permissions:
      packages: write
    steps:
      - run: echo "publish"
"""
        violations = self._audit_yaml(yaml_text, "bad-if.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].job, "publish")

    def test_repository_workflows_pass_audit(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        violations = cwp.audit_workflows_dir(workflows_dir, repo_root=REPO_ROOT)
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format() for v in violations),
        )

    def test_agi_n1_copilot_verifier_scopes_uv_sync_without_all_packages(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        jobs = workflow.get("jobs", {})
        self.assertIn("agi-n1-copilot-verifier", jobs)
        steps = jobs["agi-n1-copilot-verifier"].get("steps", [])

        lock_steps = [
            step.get("run", "") for step in steps if "uv lock --check" in str(step.get("run", ""))
        ]
        self.assertTrue(
            lock_steps,
            msg="Job agi-n1-copilot-verifier deve manter 'uv lock --check'.",
        )

        sync_steps = [
            str(step.get("run", "")) for step in steps if "uv sync" in str(step.get("run", ""))
        ]
        self.assertEqual(
            len(sync_steps),
            1,
            msg="Job agi-n1-copilot-verifier deve possuir exatamente um passo 'uv sync'.",
        )
        sync_cmd = sync_steps[0]
        self.assertNotIn(
            "--all-packages",
            sync_cmd,
            msg="Job agi-n1-copilot-verifier não pode usar '--all-packages' em 'uv sync'.",
        )
        for required_flag in (
            "--frozen",
            "--no-install-project",
            "--package agi-core",
            "--package agi-n1-stages",
            "--extra dev",
        ):
            self.assertIn(
                required_flag,
                sync_cmd,
                msg=f"Passo 'uv sync' deve incluir '{required_flag}': {sync_cmd!r}",
            )

        uv_run_steps = [
            str(step.get("run", "")) for step in steps if "uv run" in str(step.get("run", ""))
        ]
        self.assertTrue(
            uv_run_steps,
            msg="Job agi-n1-copilot-verifier deve executar testes via 'uv run'.",
        )
        for run_cmd in uv_run_steps:
            self.assertIn(
                "--frozen",
                run_cmd,
                msg=f"Passo 'uv run' deve manter '--frozen': {run_cmd!r}",
            )
            self.assertIn(
                "--no-sync",
                run_cmd,
                msg=f"Passo 'uv run' deve manter '--no-sync': {run_cmd!r}",
            )

    def test_agi_core_release_publish_job_enforces_slsa_attestation(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "agi-core-release.yml"
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        jobs = workflow.get("jobs", {})
        self.assertIn("publish-release", jobs)

        publish_job = jobs["publish-release"]
        permissions = publish_job.get("permissions", {})
        self.assertIsInstance(permissions, dict)
        self.assertEqual(permissions.get("contents"), "write")
        self.assertEqual(
            permissions.get("id-token"),
            "write",
            msg="Job publish-release deve declarar 'id-token: write' para atestação SLSA.",
        )
        self.assertEqual(
            permissions.get("attestations"),
            "write",
            msg="Job publish-release deve declarar 'attestations: write' para atestação SLSA.",
        )

        job_if = publish_job.get("if")
        self.assertIs(
            cwp.evaluate_if_for_event(job_if, "pull_request"),
            False,
            msg=f"Job publish-release deve excluir explicitamente 'pull_request': {job_if!r}",
        )
        self.assertIs(
            cwp.evaluate_if_for_event(job_if, "pull_request_target"),
            False,
            msg=f"Job publish-release deve excluir explicitamente 'pull_request_target': {job_if!r}",
        )

        steps = publish_job.get("steps", [])
        pinned_attest_re = re.compile(r"^actions/attest-build-provenance@[0-9a-f]{40}$")
        attest_entries = [
            (idx, step)
            for idx, step in enumerate(steps)
            if isinstance(step, dict) and pinned_attest_re.match(str(step.get("uses", "")).strip())
        ]
        self.assertEqual(
            len(attest_entries),
            1,
            msg="Job publish-release deve conter exatamente um passo 'actions/attest-build-provenance@<40-hex>'.",
        )
        attest_idx, attest_step = attest_entries[0]

        attest_if = str(attest_step.get("if", ""))
        self.assertIn(
            "github.event.repository.private == false",
            attest_if,
            msg=f"Passo de atestação SLSA deve guardar repositórios privados: {attest_if!r}",
        )
        self.assertIn(
            "vars.ARKHE_ATTESTATIONS_ENABLED == 'true'",
            attest_if,
            msg=f"Passo de atestação SLSA deve permitir opt-in via ARKHE_ATTESTATIONS_ENABLED: {attest_if!r}",
        )

        subject_path = str(attest_step.get("with", {}).get("subject-path", ""))
        subject_lines = [line.strip() for line in subject_path.splitlines() if line.strip()]
        for required_subject in ("dist/agi-core/*.whl", "dist/agi-core/SHA256SUMS"):
            self.assertIn(
                required_subject,
                subject_lines,
                msg=f"subject-path da atestação SLSA deve cobrir '{required_subject}': {subject_lines!r}",
            )

        release_indices = [
            idx
            for idx, step in enumerate(steps)
            if isinstance(step, dict) and "gh release" in str(step.get("run", ""))
        ]
        self.assertTrue(
            release_indices,
            msg="Job publish-release deve conter o passo de publicação via 'gh release'.",
        )
        self.assertLess(
            attest_idx,
            release_indices[0],
            msg="Passo de atestação SLSA deve executar antes de 'gh release create/upload'.",
        )


if __name__ == "__main__":
    unittest.main()
