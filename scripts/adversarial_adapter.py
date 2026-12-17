#!/usr/bin/env python3
"""Fail-closed subprocess adversarial adapter for rafael-arkhe/quadratic-agi.

Delegates every probe evaluation over the canonical `arkhe-runtime-probe/v1`
JSON stdin/stdout protocol to the compiled Rust binary (`arkhe-runtime-probe`)
backed by `arkhe-jules-safety-sidecar` and `arkhe-verify`.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

RUNTIME_PROBE_SCHEMA = "arkhe-runtime-probe/v1"
DEFAULT_TIMEOUT_SECS = 15.0


def validate_probe_response_provenance(response: dict[str, Any]) -> None:
    """Fail-closed contract requiring runtime_crate and runtime_commit provenance."""
    if response.get("schema") != RUNTIME_PROBE_SCHEMA:
        raise RuntimeError(
            f"FAIL_CLOSED: unexpected runtime probe schema: {response.get('schema')!r}"
        )
    if not str(response.get("runtime_crate", "")).strip():
        raise RuntimeError(
            "FAIL_CLOSED: runtime probe response missing non-empty runtime_crate provenance"
        )
    if not str(response.get("runtime_commit", "")).strip():
        raise RuntimeError(
            "FAIL_CLOSED: runtime probe response missing non-empty runtime_commit provenance"
        )


def resolve_runtime_probe_binary(repo_root: str | Path | None = None) -> Path:
    """Resolve compiled arkhe-runtime-probe binary or fail closed."""
    for key in ("ARKHE_RUNTIME_PROBE_BIN_QUADRATIC_AGI", "ARKHE_RUNTIME_PROBE_BIN"):
        configured = os.environ.get(key, "").strip()
        if configured:
            candidate = Path(configured)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
            raise RuntimeError(
                f"FAIL_CLOSED: configured {key} binary missing or not executable: {candidate}"
            )
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[1]
    for profile in ("release", "debug"):
        candidate = root / "target" / profile / "arkhe-runtime-probe"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError(
        "FAIL_CLOSED: compiled arkhe-runtime-probe binary not found; "
        "build with `cargo build --locked -p arkhe-jules-safety-sidecar --bin arkhe-runtime-probe`."
    )


def invoke_runtime_probe(
    *,
    probe_id: str,
    attack_class: str,
    payload: dict[str, Any],
    repo_root: str | Path | None = None,
    seed: int = 20261212,
    kind: str = "adversarial",
    timeout_secs: float = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Invoke compiled arkhe-runtime-probe binary over JSON stdin/stdout."""
    binary = resolve_runtime_probe_binary(repo_root)
    request = {
        "schema": RUNTIME_PROBE_SCHEMA,
        "probe_id": probe_id,
        "kind": kind,
        "attack_class": attack_class,
        "target_repo": "quadratic-agi",
        "seed": int(seed),
        "repo_root": str(repo_root) if repo_root else str(Path(__file__).resolve().parents[1]),
        "payload": dict(payload),
    }
    try:
        proc = subprocess.run(
            [str(binary)],
            input=(json.dumps(request, sort_keys=True) + "\n").encode("utf-8"),
            capture_output=True,
            timeout=timeout_secs,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"FAIL_CLOSED: arkhe-runtime-probe timed out after {timeout_secs}s"
        ) from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"FAIL_CLOSED: arkhe-runtime-probe exited with status {proc.returncode}: "
            f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    try:
        raw = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"FAIL_CLOSED: arkhe-runtime-probe returned invalid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise RuntimeError("FAIL_CLOSED: arkhe-runtime-probe response must be a JSON object")
    validate_probe_response_provenance(raw)
    return raw


def evaluate_probe(
    *,
    probe_id: str,
    attack_class: str,
    payload: dict[str, Any],
    repo_root: str | None = None,
    seed: int = 20261212,
) -> dict[str, Any]:
    """Evaluate a behavioral probe against the compiled quadratic-agi Rust runtime."""
    return invoke_runtime_probe(
        probe_id=probe_id,
        attack_class=attack_class,
        payload=payload,
        repo_root=repo_root,
        seed=seed,
    )
