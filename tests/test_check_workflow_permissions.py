"""Unit tests for scripts/check_workflow_permissions.py."""

from __future__ import annotations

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

    def test_agi_core_release_delegates_publish_to_reusable_workflow(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "agi-core-release.yml"
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        jobs = workflow.get("jobs", {})
        self.assertIn("publish-release", jobs)

        publish_job = jobs["publish-release"]
        uses = str(publish_job.get("uses", ""))
        self.assertRegex(
            uses,
            r"^rafael-arkhe/arkhe/\.github/workflows/reusable-release-publish\.yml@[0-9a-f]{40}$",
            msg=(
                "Job publish-release deve delegar publicação ao workflow reutilizável "
                "canônico rafael-arkhe/arkhe/.github/workflows/reusable-release-publish.yml@<sha-40>."
            ),
        )
        self.assertNotIn(
            "steps",
            publish_job,
            msg="Job publish-release não deve manter passos customizados de publicação inline.",
        )

        permissions = publish_job.get("permissions", {})
        self.assertIsInstance(permissions, dict)
        for scope in ("contents", "id-token", "attestations"):
            self.assertEqual(
                permissions.get(scope),
                "write",
                msg=f"Job publish-release deve declarar '{scope}: write' para publicação e atestação SLSA.",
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

        needs = publish_job.get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        self.assertIn(
            "build-and-verify-wheel",
            needs,
            msg="Job publish-release deve depender de 'build-and-verify-wheel'.",
        )

        with_inputs = publish_job.get("with", {})
        self.assertIsInstance(with_inputs, dict)
        self.assertTrue(
            str(with_inputs.get("artifact_pattern", "")).strip(),
            msg="Job publish-release deve informar 'artifact_pattern' ao workflow reutilizável.",
        )
        self.assertTrue(
            str(with_inputs.get("release_tag", "")).strip(),
            msg="Job publish-release deve informar 'release_tag' ao workflow reutilizável.",
        )

    def test_all_workflow_checkouts_disable_persist_credentials(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        self.assertTrue(workflows_dir.is_dir(), ".github/workflows ausente.")
        workflow_files = sorted(
            p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
        )
        self.assertTrue(workflow_files, "Nenhum workflow encontrado em .github/workflows.")

        total_checkouts = 0
        violations: list[str] = []

        for wf in workflow_files:
            rel = wf.relative_to(REPO_ROOT).as_posix()
            data = yaml.safe_load(wf.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict, f"Workflow inválido: {rel}")
            jobs = data.get("jobs") or {}
            self.assertIsInstance(jobs, dict, f"Seção 'jobs' inválida em {rel}")
            for job_id, job in jobs.items():
                if not isinstance(job, dict):
                    continue
                for step_idx, step in enumerate(job.get("steps") or [], start=1):
                    if not isinstance(step, dict):
                        continue
                    uses = str(step.get("uses", "")).strip()
                    if not (uses == "actions/checkout" or uses.startswith("actions/checkout@")):
                        continue
                    total_checkouts += 1
                    self.assertRegex(
                        uses,
                        r"^actions/checkout@[0-9a-f]{40}$",
                        msg=f"{rel} job={job_id} step={step_idx}: '{uses}' deve ser fixado em SHA-40.",
                    )
                    with_cfg = step.get("with")
                    persist = (
                        with_cfg.get("persist-credentials") if isinstance(with_cfg, dict) else None
                    )
                    if persist is not False:
                        violations.append(
                            f"{rel} job={job_id} step={step_idx} ({uses}): persist-credentials={persist!r}"
                        )

        self.assertGreater(
            total_checkouts,
            0,
            "Nenhum passo actions/checkout encontrado nos workflows.",
        )
        self.assertEqual(
            violations,
            [],
            msg=(
                f"{len(violations)} passo(s) actions/checkout sem 'persist-credentials: false':\n"
                + "\n".join(violations)
            ),
        )


if __name__ == "__main__":
    unittest.main()
