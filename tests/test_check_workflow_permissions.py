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

    @staticmethod
    def _audit_hub_caller_ref_parity(workflow_text: str, rel_path: str) -> tuple[int, list[str]]:
        """Valida que todo caller do Guardrail Hub mantém uses:@<sha> idêntico ao input *_ref."""
        hub_workflow_prefix = "rafael-arkhe/arkhe/.github/workflows/"
        hub_workflow_sha_re = re.compile(
            r"^(rafael-arkhe/arkhe/\.github/workflows/[^@\s]+)@([0-9a-f]{40})$"
        )
        sha40_re = re.compile(r"^[0-9a-f]{40}$")
        ref_input_keys = ("guard_ref", "tools_ref", "hub_ref", "glossary_ref", "harness_ref")

        data = yaml.safe_load(workflow_text) or {}
        if not isinstance(data, dict):
            return 0, [f"{rel_path}: documento YAML inválido"]
        jobs = data.get("jobs") or {}
        if not isinstance(jobs, dict):
            return 0, [f"{rel_path}: seção 'jobs' inválida"]

        checked_pairs = 0
        violations: list[str] = []

        for job_id, job_cfg in jobs.items():
            if not isinstance(job_cfg, dict):
                continue
            uses_raw = job_cfg.get("uses")
            if not isinstance(uses_raw, str):
                continue
            uses_ref = uses_raw.strip()
            if not uses_ref.startswith(hub_workflow_prefix):
                continue

            match = hub_workflow_sha_re.match(uses_ref)
            if match is None:
                violations.append(
                    f"{rel_path} [job: {job_id}]: referência do Hub não fixada em SHA-40 ('{uses_ref}')"
                )
                continue

            _target, uses_sha = match.groups()
            with_cfg = job_cfg.get("with")
            if not isinstance(with_cfg, dict):
                continue

            for key in ref_input_keys:
                if key not in with_cfg:
                    continue
                checked_pairs += 1
                raw_val = with_cfg.get(key)
                if not isinstance(raw_val, str) or not sha40_re.match(raw_val.strip()):
                    violations.append(
                        f"{rel_path} [job: {job_id}]: input '{key}' deve ser SHA-40 (obtido: {raw_val!r})"
                    )
                    continue
                ref_val = raw_val.strip()
                if ref_val != uses_sha:
                    violations.append(
                        f"{rel_path} [job: {job_id}]: divergência entre uses@{uses_sha} e {key}={ref_val}"
                    )

        return checked_pairs, violations

    def test_hub_reusable_caller_uses_matches_ref_inputs(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        self.assertTrue(workflows_dir.is_dir(), ".github/workflows ausente.")
        workflow_files = sorted(
            p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
        )
        self.assertTrue(workflow_files, "Nenhum workflow encontrado em .github/workflows.")

        total_pairs = 0
        violations: list[str] = []
        for wf in workflow_files:
            rel = wf.relative_to(REPO_ROOT).as_posix()
            pairs, wf_violations = self._audit_hub_caller_ref_parity(
                wf.read_text(encoding="utf-8"),
                rel,
            )
            total_pairs += pairs
            violations.extend(wf_violations)

        self.assertGreater(
            total_pairs,
            0,
            "Esperado ao menos um caller do Guardrail Hub com input guard_ref/tools_ref/hub_ref.",
        )
        self.assertEqual(violations, [], msg="\n".join(violations))

    def test_hub_reusable_caller_divergent_guard_ref_fails(self) -> None:
        adversarial_yaml = """
name: CI Supply Chain Guard
on: [pull_request]
permissions:
  contents: read
jobs:
  supply-chain-guard:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@9772ff843095f57b760c62e21a8f2f50b50f62d0
    with:
      guard_ref: a32075c1280c2286e04db67289cc027dd6e7800b
  workflow-lint:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml@1111a4c3730df6df42d535daab04ddbcd3f0e5cb
    with:
      tools_ref: 9772ff843095f57b760c62e21a8f2f50b50f62d0
  guardrail-audit:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml@82d2ff76c551d7d1caf29adddf77fe1c1bdc9634
    with:
      hub_ref: main
"""
        pairs, violations = self._audit_hub_caller_ref_parity(
            adversarial_yaml,
            ".github/workflows/ci-supply-chain-guard.yml",
        )
        self.assertEqual(pairs, 3)
        self.assertEqual(len(violations), 3)
        self.assertIn("guard_ref=a32075c1280c2286e04db67289cc027dd6e7800b", violations[0])
        self.assertIn("tools_ref=9772ff843095f57b760c62e21a8f2f50b50f62d0", violations[1])
        self.assertIn("input 'hub_ref' deve ser SHA-40", violations[2])

    def test_dora_workflow_pin_matches_hub_ref_and_excludes_buggy_revision(self) -> None:
        dora_uses_re = re.compile(
            r"^[ \t]+uses:\s*rafael-arkhe/arkhe/\.github/workflows/reusable-dora-metrics\.yml@([0-9a-f]{40})\b",
            re.MULTILINE,
        )
        dora_hub_ref_re = re.compile(
            r"^[ \t]+hub_ref:\s*['\"]?([0-9a-f]{40})['\"]?\s*(?:#.*)?$",
            re.MULTILINE,
        )
        denylist_dora_shas = frozenset({"da5bb1e39158a8cec5cb6ea2aff2dd05344d6c49"})

        workflow_path = REPO_ROOT / ".github" / "workflows" / "dora-metrics.yml"
        self.assertTrue(workflow_path.is_file(), f"Workflow ausente: {workflow_path}")
        content = workflow_path.read_text(encoding="utf-8")

        uses_match = dora_uses_re.search(content)
        self.assertIsNotNone(
            uses_match,
            msg="dora-metrics.yml deve fixar reusable-dora-metrics.yml por SHA-40 hexadecimal.",
        )
        hub_ref_match = dora_hub_ref_re.search(content)
        self.assertIsNotNone(
            hub_ref_match,
            msg="dora-metrics.yml deve declarar with.hub_ref com SHA-40 hexadecimal.",
        )
        assert uses_match is not None and hub_ref_match is not None

        uses_sha = uses_match.group(1)
        hub_ref_sha = hub_ref_match.group(1)
        self.assertEqual(
            uses_sha,
            hub_ref_sha,
            msg=f"Drift detectado em dora-metrics.yml: uses@{uses_sha} != hub_ref={hub_ref_sha}",
        )
        self.assertNotIn(
            uses_sha,
            denylist_dora_shas,
            msg=f"dora-metrics.yml referencia SHA DORA obsoleto com viés multi-workflow: {uses_sha}",
        )


if __name__ == "__main__":
    unittest.main()
