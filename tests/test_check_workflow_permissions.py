"""Unit tests for scripts/check_workflow_permissions.py."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import tomllib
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

    def test_devcontainer_publish_workflow_contract(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "devcontainer-publish.yml"
        self.assertTrue(
            workflow_path.is_file(),
            msg="Workflow dedicado .github/workflows/devcontainer-publish.yml ausente.",
        )
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        self.assertIsInstance(workflow, dict)

        top_permissions = workflow.get("permissions")
        self.assertEqual(
            top_permissions,
            {"contents": "read"},
            msg=f"Permissões de nível superior devem ser estritamente contents: read (obtido: {top_permissions!r}).",
        )

        concurrency = workflow.get("concurrency")
        self.assertIsInstance(concurrency, dict)
        self.assertTrue(str(concurrency.get("group", "")).strip())
        self.assertIn("cancel-in-progress", concurrency)

        on_block = workflow.get("on") if "on" in workflow else workflow.get(True)
        self.assertIsInstance(on_block, dict)
        for trigger in ("push", "pull_request"):
            trigger_cfg = on_block.get(trigger)
            self.assertIsInstance(
                trigger_cfg, dict, f"Gatilho '{trigger}' deve definir filtros paths."
            )
            paths = trigger_cfg.get("paths") or []
            self.assertIn(".devcontainer/**", paths)
            self.assertIn(".github/workflows/devcontainer-publish.yml", paths)

        jobs = workflow.get("jobs") or {}
        self.assertIn("build-and-scan-devcontainer", jobs)
        self.assertIn("publish-devcontainer", jobs)

        sha40_uses_re = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
        for job_id, job_cfg in jobs.items():
            for step_idx, step in enumerate(job_cfg.get("steps") or [], start=1):
                uses = str(step.get("uses", "")).strip()
                if uses:
                    self.assertRegex(
                        uses,
                        sha40_uses_re,
                        msg=f"devcontainer-publish.yml job={job_id} step={step_idx}: '{uses}' deve estar pinado em SHA-40.",
                    )

        scan_job = jobs["build-and-scan-devcontainer"]
        self.assertEqual(scan_job.get("permissions"), {"contents": "read"})
        scan_steps = scan_job.get("steps") or []
        scan_build_steps = [
            s for s in scan_steps if str(s.get("uses", "")).startswith("docker/build-push-action@")
        ]
        self.assertEqual(len(scan_build_steps), 1)
        scan_build_with = scan_build_steps[0].get("with") or {}
        self.assertEqual(scan_build_with.get("file"), ".devcontainer/Dockerfile")
        self.assertEqual(scan_build_with.get("target"), "published")
        self.assertIs(scan_build_with.get("load"), True)
        self.assertIs(scan_build_with.get("push"), False)

        scan_trivy_steps = [
            s for s in scan_steps if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")
        ]
        self.assertEqual(len(scan_trivy_steps), 1)
        scan_trivy_with = scan_trivy_steps[0].get("with") or {}
        self.assertEqual(scan_trivy_with.get("scan-type"), "image")
        self.assertEqual(str(scan_trivy_with.get("exit-code")), "1")
        self.assertIn("HIGH", str(scan_trivy_with.get("severity", "")))
        self.assertIn("CRITICAL", str(scan_trivy_with.get("severity", "")))

        publish_job = jobs["publish-devcontainer"]
        needs = publish_job.get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        self.assertIn("build-and-scan-devcontainer", needs)

        job_if = publish_job.get("if")
        self.assertIs(
            cwp.evaluate_if_for_event(job_if, "pull_request"),
            False,
            msg=f"Job publish-devcontainer deve excluir 'pull_request': {job_if!r}",
        )
        self.assertIs(
            cwp.evaluate_if_for_event(job_if, "pull_request_target"),
            False,
            msg=f"Job publish-devcontainer deve excluir 'pull_request_target': {job_if!r}",
        )
        self.assertEqual(
            publish_job.get("permissions"),
            {"contents": "read", "packages": "write"},
            msg="Job publish-devcontainer deve declarar exatamente contents: read e packages: write.",
        )

        pub_steps = publish_job.get("steps") or []
        login_steps = [
            s for s in pub_steps if str(s.get("uses", "")).startswith("docker/login-action@")
        ]
        self.assertEqual(len(login_steps), 1)
        self.assertEqual((login_steps[0].get("with") or {}).get("registry"), "ghcr.io")

        meta_steps = [
            s for s in pub_steps if str(s.get("uses", "")).startswith("docker/metadata-action@")
        ]
        self.assertEqual(len(meta_steps), 1)
        self.assertEqual(
            (meta_steps[0].get("with") or {}).get("images"),
            "ghcr.io/rafael-arkhe/quadratic-agi-devcontainer",
        )

        trivy_idx = next(
            (
                idx
                for idx, step in enumerate(pub_steps)
                if str(step.get("uses", "")).startswith("aquasecurity/trivy-action@")
            ),
            None,
        )
        push_idx = next(
            (
                idx
                for idx, step in enumerate(pub_steps)
                if str(step.get("uses", "")).startswith("docker/build-push-action@")
                and (step.get("with") or {}).get("push") is True
            ),
            None,
        )
        self.assertIsNotNone(trivy_idx, "Job publish-devcontainer deve executar varredura Trivy.")
        self.assertIsNotNone(push_idx, "Job publish-devcontainer deve executar push para o GHCR.")
        assert trivy_idx is not None and push_idx is not None
        self.assertLess(
            trivy_idx,
            push_idx,
            msg="Varredura Trivy fail-closed deve ocorrer antes do push da imagem no GHCR.",
        )

        pub_trivy_with = pub_steps[trivy_idx].get("with") or {}
        self.assertEqual(pub_trivy_with.get("scan-type"), "image")
        self.assertEqual(str(pub_trivy_with.get("exit-code")), "1")

        push_with = pub_steps[push_idx].get("with") or {}
        self.assertEqual(push_with.get("file"), ".devcontainer/Dockerfile")
        self.assertEqual(push_with.get("target"), "published")
        self.assertIs(push_with.get("push"), True)
        self.assertIs(push_with.get("provenance"), True)
        self.assertIs(push_with.get("sbom"), True)

    def test_devcontainer_dockerfile_published_stage_excludes_sudo_nopasswd(self) -> None:
        dockerfile_path = REPO_ROOT / ".devcontainer" / "Dockerfile"
        self.assertTrue(dockerfile_path.is_file(), ".devcontainer/Dockerfile ausente.")
        content = dockerfile_path.read_text(encoding="utf-8")

        stage_re = re.compile(r"^FROM\s+\S+(?:\s+AS\s+([A-Za-z0-9_.-]+))?\s*$", re.IGNORECASE)
        stages: dict[str, list[str]] = {}
        stage_order: list[str] = []
        current_stage: str | None = None

        for line in content.splitlines():
            match = stage_re.match(line.strip())
            if match:
                stage_name = (match.group(1) or f"stage_{len(stage_order)}").lower()
                current_stage = stage_name
                stage_order.append(stage_name)
                stages[stage_name] = []
            elif current_stage is not None:
                stages[current_stage].append(line)

        self.assertIn("base", stages, ".devcontainer/Dockerfile deve definir estágio 'base'.")
        self.assertIn("dev", stages, ".devcontainer/Dockerfile deve definir estágio 'dev'.")
        self.assertIn(
            "published",
            stages,
            ".devcontainer/Dockerfile deve definir estágio 'published'.",
        )
        self.assertEqual(
            stage_order[-1],
            "published",
            msg="O estágio final padrão de .devcontainer/Dockerfile deve ser 'published' (fail-closed).",
        )

        for hardened_stage in ("base", "published"):
            stage_body = "\n".join(stages[hardened_stage])
            self.assertNotIn(
                "NOPASSWD:ALL",
                stage_body,
                msg=f"Estágio '{hardened_stage}' não pode conceder sudo NOPASSWD:ALL.",
            )
            self.assertNotIn(
                "/etc/sudoers.d",
                stage_body,
                msg=f"Estágio '{hardened_stage}' não pode configurar /etc/sudoers.d.",
            )
            self.assertNotRegex(
                stage_body,
                r"(?m)^\s*sudo\s*\\?$",
                msg=f"Estágio '{hardened_stage}' não pode instalar o pacote sudo.",
            )

        published_body = "\n".join(stages["published"])
        self.assertRegex(
            published_body,
            r"(?m)^USER\s+(?!root\b)\S+",
            msg="Estágio 'published' deve declarar USER não-root explícito.",
        )

        dev_body = "\n".join(stages["dev"])
        self.assertIn(
            "NOPASSWD:ALL",
            dev_body,
            msg="Estágio 'dev' deve manter sudo NOPASSWD:ALL isolado para desenvolvimento local.",
        )

        devcontainer_json_path = REPO_ROOT / ".devcontainer" / "devcontainer.json"
        devcontainer_cfg = json.loads(devcontainer_json_path.read_text(encoding="utf-8"))
        self.assertEqual(
            (devcontainer_cfg.get("build") or {}).get("target"),
            "dev",
            msg=".devcontainer/devcontainer.json deve selecionar build.target='dev'.",
        )

    @staticmethod
    def _parse_semver_tuple(raw_version: str) -> tuple[int, ...]:
        parts = re.findall(r"\d+", raw_version)
        return tuple(int(part) for part in parts[:3])

    @staticmethod
    def _audit_rust_toolchain_workflow_parity(
        workflow_text: str,
        rel_path: str,
        expected_channel: str,
    ) -> tuple[int, list[str]]:
        """Valida que todo passo dtolnay/rust-toolchain declara with.toolchain idêntico ao rust-toolchain.toml."""
        data = yaml.safe_load(workflow_text) or {}
        if not isinstance(data, dict):
            return 0, [f"{rel_path}: documento YAML inválido"]
        jobs = data.get("jobs") or {}
        if not isinstance(jobs, dict):
            return 0, [f"{rel_path}: seção 'jobs' inválida"]

        checked_steps = 0
        violations: list[str] = []

        for job_id, job_cfg in jobs.items():
            if not isinstance(job_cfg, dict):
                continue
            for step_idx, step in enumerate(job_cfg.get("steps") or [], start=1):
                if not isinstance(step, dict):
                    continue
                uses = str(step.get("uses", "")).strip()
                if not (
                    uses == "dtolnay/rust-toolchain" or uses.startswith("dtolnay/rust-toolchain@")
                ):
                    continue
                checked_steps += 1
                with_cfg = step.get("with")
                toolchain_val = (
                    str(with_cfg.get("toolchain", "")).strip()
                    if isinstance(with_cfg, dict) and with_cfg.get("toolchain") is not None
                    else ""
                )
                if toolchain_val != expected_channel:
                    violations.append(
                        f"{rel_path} [job: {job_id}, step: {step_idx}]: "
                        f"with.toolchain={toolchain_val!r} diverge de rust-toolchain.toml ({expected_channel!r})"
                    )

        return checked_steps, violations

    def test_all_workflows_rust_toolchain_matches_rust_toolchain_toml(self) -> None:
        toolchain_path = REPO_ROOT / "rust-toolchain.toml"
        self.assertTrue(toolchain_path.is_file(), "rust-toolchain.toml ausente na raiz.")
        toolchain_data = tomllib.loads(toolchain_path.read_text(encoding="utf-8"))
        expected_channel = str((toolchain_data.get("toolchain") or {}).get("channel", "")).strip()
        self.assertRegex(
            expected_channel,
            r"^\d+\.\d+\.\d+$",
            msg=f"rust-toolchain.toml deve fixar channel semver exato (obtido: {expected_channel!r}).",
        )

        workflows_dir = REPO_ROOT / ".github" / "workflows"
        workflow_files = sorted(
            p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
        )
        self.assertTrue(workflow_files, "Nenhum workflow encontrado em .github/workflows.")

        total_steps = 0
        violations: list[str] = []
        for wf in workflow_files:
            rel = wf.relative_to(REPO_ROOT).as_posix()
            steps_count, wf_violations = self._audit_rust_toolchain_workflow_parity(
                wf.read_text(encoding="utf-8"),
                rel,
                expected_channel,
            )
            total_steps += steps_count
            violations.extend(wf_violations)

        self.assertGreater(
            total_steps,
            0,
            "Esperado ao menos um passo dtolnay/rust-toolchain nos workflows.",
        )
        self.assertEqual(
            violations,
            [],
            msg=(
                f"Drift entre rust-toolchain.toml ({expected_channel}) e .github/workflows/*.yml:\n"
                + "\n".join(violations)
            ),
        )

    def test_rust_toolchain_parity_audit_rejects_missing_or_drifted_toolchain(self) -> None:
        adversarial_yaml = """
name: CI
on: [pull_request]
permissions:
  contents: read
jobs:
  missing-toolchain:
    runs-on: ubuntu-latest
    steps:
      - uses: dtolnay/rust-toolchain@9681addb66443584de5037dd6593c03758c0f8d0 # stable
  drifted-toolchain:
    runs-on: ubuntu-latest
    steps:
      - uses: dtolnay/rust-toolchain@9681addb66443584de5037dd6593c03758c0f8d0 # 1.99.0
        with:
          toolchain: "1.99.0"
"""
        checked, violations = self._audit_rust_toolchain_workflow_parity(
            adversarial_yaml,
            ".github/workflows/ci.yml",
            "1.100.1",
        )
        self.assertEqual(checked, 2)
        self.assertEqual(len(violations), 2)
        self.assertIn("with.toolchain=''", violations[0])
        self.assertIn("with.toolchain='1.99.0'", violations[1])

    def test_lockfiles_satisfy_supply_chain_cve_floors(self) -> None:
        cargo_lock_path = REPO_ROOT / "Cargo.lock"
        self.assertTrue(cargo_lock_path.is_file(), "Cargo.lock ausente na raiz.")
        cargo_lock = tomllib.loads(cargo_lock_path.read_text(encoding="utf-8"))
        webpki_versions = [
            str(pkg.get("version", ""))
            for pkg in cargo_lock.get("package", [])
            if isinstance(pkg, dict) and pkg.get("name") == "rustls-webpki"
        ]
        self.assertTrue(webpki_versions, "rustls-webpki esperado em Cargo.lock.")
        vulnerable_webpki = [
            ver for ver in webpki_versions if self._parse_semver_tuple(ver) < (0, 103, 0)
        ]
        self.assertEqual(
            vulnerable_webpki,
            [],
            msg=(
                "Cargo.lock contém versão vulnerável de rustls-webpki (< 0.103.0 / GHSA-82j2-j2ch-gfr8): "
                f"{vulnerable_webpki}"
            ),
        )

        uv_lock_path = REPO_ROOT / "uv.lock"
        self.assertTrue(uv_lock_path.is_file(), "uv.lock ausente na raiz.")
        uv_lock = tomllib.loads(uv_lock_path.read_text(encoding="utf-8"))
        crypto_versions = [
            str(pkg.get("version", ""))
            for pkg in uv_lock.get("package", [])
            if isinstance(pkg, dict) and pkg.get("name") == "cryptography"
        ]
        self.assertTrue(crypto_versions, "cryptography esperado em uv.lock.")
        vulnerable_crypto = [
            ver for ver in crypto_versions if self._parse_semver_tuple(ver) < (50, 0, 0)
        ]
        self.assertEqual(
            vulnerable_crypto,
            [],
            msg=(
                "uv.lock contém versão vulnerável de cryptography "
                "(< 50.0.0 / CVE-2026-69247, CVE-2026-69249, GHSA-537c-gmf6-5ccf): "
                f"{vulnerable_crypto}"
            ),
        )

        floor_re = re.compile(r"^cryptography\s*>=\s*(\d+\.\d+(?:\.\d+)?)")
        for pyproject_rel in (
            "packages/agi-core/pyproject.toml",
            "packages/agi-n1-stages/pyproject.toml",
            "packages/arkhe-juno-relayer/pyproject.toml",
        ):
            pyproject_path = REPO_ROOT / pyproject_rel
            pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
            project_cfg = pyproject_data.get("project") or {}
            all_specs: list[str] = list(project_cfg.get("dependencies") or [])
            for extra_specs in (project_cfg.get("optional-dependencies") or {}).values():
                all_specs.extend(extra_specs or [])
            crypto_specs = [spec for spec in all_specs if spec.strip().startswith("cryptography")]
            self.assertTrue(
                crypto_specs,
                msg=f"{pyproject_rel} deve declarar dependência cryptography.",
            )
            for spec in crypto_specs:
                match = floor_re.match(spec.strip())
                self.assertIsNotNone(
                    match,
                    msg=f"{pyproject_rel}: especificador cryptography inválido ({spec!r}).",
                )
                if match is not None:
                    self.assertGreaterEqual(
                        self._parse_semver_tuple(match.group(1)),
                        (50, 0, 0),
                        msg=f"{pyproject_rel} deve exigir cryptography>=50.0.0 (obtido: {spec!r}).",
                    )

    def test_dependabot_config_enforces_grouped_weekly_cargo_and_uv(self) -> None:
        dependabot_path = REPO_ROOT / ".github" / "dependabot.yml"
        self.assertTrue(dependabot_path.is_file(), ".github/dependabot.yml ausente.")
        cfg = yaml.safe_load(dependabot_path.read_text(encoding="utf-8"))
        self.assertIsInstance(cfg, dict)
        self.assertEqual(cfg.get("version"), 2)

        updates = cfg.get("updates") or []
        self.assertIsInstance(updates, list)
        by_ecosystem: dict[str, list[dict[str, object]]] = {}
        for entry in updates:
            if isinstance(entry, dict):
                eco = str(entry.get("package-ecosystem", "")).strip().lower()
                if eco:
                    by_ecosystem.setdefault(eco, []).append(entry)

        for required_eco in ("cargo", "uv"):
            entries = by_ecosystem.get(required_eco, [])
            self.assertTrue(
                entries,
                msg=f".github/dependabot.yml deve configurar ecossistema '{required_eco}'.",
            )
            for entry in entries:
                schedule = entry.get("schedule")
                self.assertIsInstance(schedule, dict)
                if isinstance(schedule, dict):
                    self.assertEqual(
                        str(schedule.get("interval", "")).strip().lower(),
                        "weekly",
                        msg=f"Entrada '{required_eco}' em .github/dependabot.yml deve usar interval: 'weekly'.",
                    )
                groups = entry.get("groups")
                self.assertIsInstance(
                    groups,
                    dict,
                    msg=f"Entrada '{required_eco}' em .github/dependabot.yml deve declarar bloco 'groups'.",
                )
                if isinstance(groups, dict):
                    if required_eco == "cargo":
                        has_minor_patch_group = any(
                            isinstance(grp_cfg, dict)
                            and "*" in (grp_cfg.get("patterns") or [])
                            and sorted(
                                str(t).strip().lower() for t in (grp_cfg.get("update-types") or [])
                            )
                            == ["minor", "patch"]
                            for grp_cfg in groups.values()
                        )
                        self.assertTrue(
                            has_minor_patch_group,
                            msg=(
                                "Entrada 'cargo' em .github/dependabot.yml deve agrupar "
                                "atualizações semanais com patterns: ['*'] restritas a "
                                "update-types: ['minor', 'patch'] (bloqueando major bumps)."
                            ),
                        )

                        ignore_entries = entry.get("ignore")
                        self.assertIsInstance(
                            ignore_entries,
                            list,
                            msg=(
                                "Entrada 'cargo' em .github/dependabot.yml deve declarar "
                                "bloco 'ignore' explícito para bloquear bumps incompatíveis "
                                "de ed25519-dalek, rand e curve25519-dalek."
                            ),
                        )
                        ignored_by_dep: dict[str, set[str]] = {}
                        if isinstance(ignore_entries, list):
                            for rule in ignore_entries:
                                if not isinstance(rule, dict):
                                    continue
                                dep_name = str(rule.get("dependency-name", "")).strip().lower()
                                raw_types = rule.get("update-types") or []
                                if dep_name and isinstance(raw_types, list):
                                    ignored_by_dep.setdefault(dep_name, set()).update(
                                        str(t).strip().lower() for t in raw_types
                                    )

                        required_ignores: dict[str, set[str]] = {
                            "ed25519-dalek": {"version-update:semver-major"},
                            "rand": {
                                "version-update:semver-minor",
                                "version-update:semver-major",
                            },
                            "curve25519-dalek": {"version-update:semver-major"},
                        }
                        for dep_name, required_types in required_ignores.items():
                            actual_types = ignored_by_dep.get(dep_name, set())
                            missing_types = sorted(required_types - actual_types)
                            self.assertEqual(
                                missing_types,
                                [],
                                msg=(
                                    f"Entrada 'cargo' em .github/dependabot.yml deve ignorar "
                                    f"'{dep_name}' para update-types {sorted(required_types)} "
                                    f"(ausentes: {missing_types}; obtidos: {sorted(actual_types)})."
                                ),
                            )
                    else:
                        has_wildcard_full_group = any(
                            isinstance(grp_cfg, dict)
                            and "*" in (grp_cfg.get("patterns") or [])
                            and not grp_cfg.get("update-types")
                            for grp_cfg in groups.values()
                        )
                        self.assertTrue(
                            has_wildcard_full_group,
                            msg=(
                                f"Entrada '{required_eco}' em .github/dependabot.yml deve agrupar "
                                "atualizações semanais com patterns: ['*'] sem restringir apenas a minor/patch."
                            ),
                        )


if __name__ == "__main__":
    unittest.main()
