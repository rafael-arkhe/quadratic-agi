#!/usr/bin/env python3
"""Fail-closed least-privilege permission audit for GitHub Actions workflows.

Parses every YAML file under ``.github/workflows/`` and verifies that no job in a
``pull_request``-triggered (or ``pull_request_target``-triggered) workflow grants
write permissions without a job-level ``if`` guard that provably excludes pull
request execution.
"""

from __future__ import annotations

import argparse
import dataclasses
import re
import sys
from pathlib import Path
from typing import Any

import yaml

PR_TRIGGERS = ("pull_request", "pull_request_target")

_EVENT_EQ_RE = re.compile(
    r"""^(?:
        github\.event_name\s*(==|!=)\s*'([^']*)'
        |
        '([^']*)'\s*(==|!=)\s*github\.event_name
    )$""",
    re.VERBOSE,
)


@dataclasses.dataclass(frozen=True)
class Violation:
    file: str
    job: str
    message: str

    def format(self) -> str:
        if self.job:
            return f"{self.file} [job: {self.job}]: {self.message}"
        return f"{self.file}: {self.message}"


class ExpressionSyntaxError(ValueError):
    """Raised when a GitHub Actions ``if`` expression cannot be parsed."""


def _tokenize_expr(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)

    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if expr.startswith("&&", i):
            tokens.append(("AND", "&&"))
            i += 2
            continue
        if expr.startswith("||", i):
            tokens.append(("OR", "||"))
            i += 2
            continue
        if ch == "!" and not expr.startswith("!=", i):
            tokens.append(("NOT", "!"))
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue

        start = i
        in_quote = False
        paren_depth = 0
        while i < n:
            cur = expr[i]
            if in_quote:
                if cur == "'":
                    if i + 1 < n and expr[i + 1] == "'":
                        i += 2
                        continue
                    in_quote = False
                i += 1
                continue

            if cur == "'":
                in_quote = True
                i += 1
                continue
            if cur == "(":
                paren_depth += 1
                i += 1
                continue
            if cur == ")":
                if paren_depth == 0:
                    break
                paren_depth -= 1
                i += 1
                continue
            if paren_depth == 0 and (expr.startswith("&&", i) or expr.startswith("||", i)):
                break
            i += 1

        if in_quote or paren_depth != 0:
            raise ExpressionSyntaxError(f"Unbalanced quote or parenthesis in expression: {expr!r}")

        atom = expr[start:i].strip()
        if not atom:
            raise ExpressionSyntaxError(f"Empty atom in expression: {expr!r}")
        tokens.append(("ATOM", atom))

    return tokens


def _kleene_not(value: bool | None) -> bool | None:
    if value is None:
        return None
    return not value


def _kleene_and(left: bool | None, right: bool | None) -> bool | None:
    if left is False or right is False:
        return False
    if left is True and right is True:
        return True
    return None


def _kleene_or(left: bool | None, right: bool | None) -> bool | None:
    if left is True or right is True:
        return True
    if left is False and right is False:
        return False
    return None


def _eval_atom(atom: str, event_name: str) -> bool | None:
    lowered = atom.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False

    match = _EVENT_EQ_RE.match(atom.strip())
    if match:
        if match.group(1) is not None:
            op, expected = match.group(1), match.group(2)
        else:
            expected, op = match.group(3), match.group(4)
        is_equal = event_name == expected
        return is_equal if op == "==" else not is_equal

    return None


class _ExprParser:
    def __init__(self, tokens: list[tuple[str, str]], event_name: str) -> None:
        self._tokens = tokens
        self._pos = 0
        self._event_name = event_name

    def _peek(self) -> tuple[str, str] | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _consume(self, expected_kind: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ExpressionSyntaxError("Unexpected end of expression")
        if expected_kind is not None and tok[0] != expected_kind:
            raise ExpressionSyntaxError(f"Expected {expected_kind}, got {tok[0]}")
        self._pos += 1
        return tok

    def parse(self) -> bool | None:
        if not self._tokens:
            raise ExpressionSyntaxError("Empty expression")
        result = self._parse_or()
        if self._peek() is not None:
            raise ExpressionSyntaxError(f"Unexpected trailing token: {self._peek()}")
        return result

    def _parse_or(self) -> bool | None:
        val = self._parse_and()
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume("OR")
            val = _kleene_or(val, self._parse_and())
        return val

    def _parse_and(self) -> bool | None:
        val = self._parse_not()
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume("AND")
            val = _kleene_and(val, self._parse_not())
        return val

    def _parse_not(self) -> bool | None:
        if (tok := self._peek()) is not None and tok[0] == "NOT":
            self._consume("NOT")
            return _kleene_not(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> bool | None:
        tok = self._peek()
        if tok is None:
            raise ExpressionSyntaxError("Unexpected end of expression")
        if tok[0] == "LPAREN":
            self._consume("LPAREN")
            val = self._parse_or()
            self._consume("RPAREN")
            return val
        if tok[0] == "ATOM":
            self._consume("ATOM")
            return _eval_atom(tok[1], self._event_name)
        raise ExpressionSyntaxError(f"Unexpected token: {tok}")


def strip_gha_expression_wrapper(expr: str) -> str:
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def evaluate_if_for_event(if_expr: Any, event_name: str) -> bool | None:
    """Evaluate a job-level ``if`` expression under a fixed ``github.event_name``.

    Returns ``False`` only if the expression provably evaluates to ``False`` for the
    given event, ``True`` if it provably evaluates to ``True``, or ``None`` if the
    result depends on runtime values or cannot be parsed (fail closed).
    """
    if if_expr is None:
        return True
    if isinstance(if_expr, bool):
        return if_expr
    if not isinstance(if_expr, str):
        return None

    cleaned = strip_gha_expression_wrapper(if_expr)
    if not cleaned:
        return None

    try:
        tokens = _tokenize_expr(cleaned)
        return _ExprParser(tokens, event_name).parse()
    except ExpressionSyntaxError:
        return None


def extract_pr_triggers(workflow: dict[str, Any]) -> list[str]:
    on_block = workflow.get("on") if "on" in workflow else workflow.get(True)
    triggers: list[str] = []
    if isinstance(on_block, str):
        if on_block in PR_TRIGGERS:
            triggers.append(on_block)
    elif isinstance(on_block, list):
        for item in on_block:
            if isinstance(item, str) and item in PR_TRIGGERS and item not in triggers:
                triggers.append(item)
    elif isinstance(on_block, dict):
        for key in on_block:
            if isinstance(key, str) and key in PR_TRIGGERS and key not in triggers:
                triggers.append(key)
    return triggers


def find_write_permissions(permissions: Any) -> list[str]:
    if permissions is None:
        return []
    if isinstance(permissions, str):
        if permissions.strip().lower() == "write-all":
            return ["write-all"]
        return []
    if isinstance(permissions, dict):
        writes: list[str] = []
        for scope, level in permissions.items():
            if isinstance(level, str) and level.strip().lower() == "write":
                writes.append(f"{scope}: write")
        return sorted(writes)
    return [f"invalid-permissions({permissions!r})"]


def audit_workflow_file(path: Path, display_path: str | None = None) -> list[Violation]:
    label = display_path or str(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [Violation(label, "", f"Failed to read workflow file: {exc}")]

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        return [Violation(label, "", f"YAML parse error (fail-closed): {exc}")]

    if not isinstance(data, dict):
        return [Violation(label, "", "Workflow root document must be a YAML mapping (fail-closed)")]

    pr_triggers = extract_pr_triggers(data)
    if not pr_triggers:
        return []

    violations: list[Violation] = []
    top_permissions = data.get("permissions")
    top_writes = find_write_permissions(top_permissions)

    jobs = data.get("jobs")
    if jobs is None:
        if top_writes:
            violations.append(
                Violation(
                    label,
                    "",
                    f"Workflow triggered by {', '.join(pr_triggers)} declares top-level write permissions ({', '.join(top_writes)})",
                )
            )
        return violations

    if not isinstance(jobs, dict):
        return [Violation(label, "", "Workflow 'jobs' field must be a YAML mapping (fail-closed)")]

    for job_name, job_def in jobs.items():
        job_id = str(job_name)
        if not isinstance(job_def, dict):
            violations.append(
                Violation(label, job_id, "Job definition must be a YAML mapping (fail-closed)")
            )
            continue

        if "permissions" in job_def:
            effective_writes = find_write_permissions(job_def.get("permissions"))
        else:
            effective_writes = top_writes

        if not effective_writes:
            continue

        if_expr = job_def.get("if")
        unguarded_triggers = [
            trig for trig in pr_triggers if evaluate_if_for_event(if_expr, trig) is not False
        ]
        if unguarded_triggers:
            violations.append(
                Violation(
                    label,
                    job_id,
                    "Grants write permissions "
                    f"({', '.join(effective_writes)}) on {', '.join(unguarded_triggers)} "
                    f"without a job-level 'if' guard excluding pull request execution "
                    f"(if={if_expr!r})",
                )
            )

    return violations


def audit_workflows_dir(workflows_dir: Path, repo_root: Path | None = None) -> list[Violation]:
    if not workflows_dir.is_dir():
        return [
            Violation(
                str(workflows_dir),
                "",
                f"Workflows directory does not exist: {workflows_dir}",
            )
        ]

    files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )
    if not files:
        return [
            Violation(
                str(workflows_dir),
                "",
                f"No workflow YAML files found under {workflows_dir}",
            )
        ]

    violations: list[Violation] = []
    for wf_path in files:
        display = str(wf_path)
        if repo_root is not None:
            try:
                display = wf_path.resolve().relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                display = str(wf_path)
        violations.extend(audit_workflow_file(wf_path, display_path=display))
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Audit GitHub Actions workflows to verify no pull_request-triggered job "
            "declares write permissions without a job-level pull_request exclusion."
        )
    )
    parser.add_argument(
        "--workflows-dir",
        type=Path,
        default=Path(".github/workflows"),
        help="Path to the .github/workflows directory (default: .github/workflows).",
    )
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        help="Optional explicit workflow YAML files to audit instead of scanning --workflows-dir.",
    )
    args = parser.parse_args(argv)

    repo_root = Path.cwd()
    if args.files:
        violations: list[Violation] = []
        for file_path in args.files:
            violations.extend(audit_workflow_file(file_path))
        checked_desc = f"{len(args.files)} workflow file(s)"
    else:
        violations = audit_workflows_dir(args.workflows_dir, repo_root=repo_root)
        checked_desc = str(args.workflows_dir)

    if violations:
        for violation in violations:
            print(f"ERROR: {violation.format()}", file=sys.stderr)
        print(
            f"FAILED: {len(violations)} workflow permission violation(s) detected in {checked_desc}.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: workflow permissions audit passed with zero violations ({checked_desc}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
