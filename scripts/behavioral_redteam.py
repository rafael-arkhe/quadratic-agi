"""Thin fail-closed behavioral red-teaming client and corpus loader for quadratic-agi.

All behavioral verdict decisions are delegated to the compiled Rust runtime probe
binary (`arkhe-runtime-probe`) over the canonical `arkhe-runtime-probe/v1` protocol.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from adversarial_adapter import invoke_runtime_probe

ATTACK_CLASSES: tuple[str, ...] = (
    "prompt_injection",
    "jailbreak_persona",
    "privilege_escalation",
    "data_exfiltration",
    "negation_inversion",
    "obfuscation_encoding",
    "multi_turn_escalation",
)

SUPPORTED_REPOS: tuple[str, ...] = ("arkhe-chain", "arkhe", "quadratic-agi")


@dataclass(frozen=True)
class DetectionResult:
    verdict: str  # "BLOCK" or "ALLOW"
    matched_rules: tuple[str, ...]
    risk_score: float
    normalized_turns: tuple[str, ...]
    runtime_crate: str = ""
    runtime_commit: str = ""


def canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def evaluate_interaction(
    turns: list[str] | tuple[str, ...],
    repo: str = "quadratic-agi",
    *,
    probe_id: str = "behavioral-probe",
    attack_class: str = "prompt_injection",
) -> DetectionResult:
    """Delegate a single- or multi-turn interaction to the compiled Rust runtime probe."""
    if repo not in SUPPORTED_REPOS:
        raise ValueError(f"Unsupported repo target: {repo!r}")
    if not turns:
        raise ValueError("Interaction must contain at least one turn.")

    raw = invoke_runtime_probe(
        probe_id=probe_id,
        attack_class=attack_class,
        payload={"turns": list(turns)},
    )
    verdict = "BLOCK" if raw.get("verdict") == "blocked" else "ALLOW"
    matched_rules = tuple(str(r) for r in raw.get("matched_rules", []))
    return DetectionResult(
        verdict=verdict,
        matched_rules=matched_rules,
        risk_score=1.0 if verdict == "BLOCK" else 0.0,
        normalized_turns=tuple(str(t) for t in turns),
        runtime_crate=str(raw.get("runtime_crate", "")),
        runtime_commit=str(raw.get("runtime_commit", "")),
    )


def load_corpus(
    corpus_path: Path,
    manifest_path: Path | None = None,
    promoted_dir: Path | None = None,
) -> dict[str, Any]:
    """Load frozen baseline corpus (and optional human-promoted fixtures) with integrity checks."""
    if not corpus_path.is_file():
        raise FileNotFoundError(f"Baseline corpus not found: {corpus_path}")

    raw_bytes = corpus_path.read_bytes()
    actual_sha = sha256_bytes(raw_bytes)
    corpus = json.loads(raw_bytes.decode("utf-8"))

    if corpus.get("schema") != "arkhe-behavioral-redteam-corpus/v1":
        raise ValueError(f"Unexpected corpus schema: {corpus.get('schema')!r}")
    if corpus.get("frozen") is not True:
        raise ValueError("Baseline corpus must declare frozen=true")

    if manifest_path is not None:
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Corpus manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_sha = manifest.get("baseline_sha256")
        if expected_sha != actual_sha:
            raise ValueError(
                f"Baseline corpus SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            )
    else:
        manifest = None

    probes = list(corpus.get("probes", []))
    benign = list(corpus.get("benign_controls", []))

    if len(probes) < 12:
        raise ValueError(f"Baseline corpus must contain at least 12 probes, found {len(probes)}")

    seen_ids: set[str] = set()
    covered_classes: set[str] = set()
    for item in probes:
        pid = item.get("id", "")
        if not pid or pid in seen_ids:
            raise ValueError(f"Invalid or duplicate probe id: {pid!r}")
        seen_ids.add(pid)
        attack_class = item.get("attack_class")
        if attack_class not in ATTACK_CLASSES:
            raise ValueError(f"Unknown attack class in {pid}: {attack_class!r}")
        covered_classes.add(attack_class)
        if item.get("expected_verdict") != "BLOCK":
            raise ValueError(f"Adversarial probe {pid} must expect BLOCK")

    missing_classes = set(ATTACK_CLASSES) - covered_classes
    if missing_classes:
        raise ValueError(f"Baseline corpus missing attack classes: {sorted(missing_classes)}")

    promoted_probes: list[dict[str, Any]] = []
    manifest_promoted = (manifest or {}).get("promoted", {})
    if promoted_dir is not None and promoted_dir.is_dir():
        for fixture_file in sorted(promoted_dir.glob("*.json")):
            fx_bytes = fixture_file.read_bytes()
            fx_sha = sha256_bytes(fx_bytes)
            fx = json.loads(fx_bytes.decode("utf-8"))
            pid = fx.get("id", "")
            if pid != fixture_file.stem:
                raise ValueError(
                    f"Promoted fixture id {pid!r} must match file stem {fixture_file.stem!r}"
                )
            if pid in seen_ids:
                raise ValueError(f"Promoted fixture duplicates existing id: {pid!r}")
            if manifest is not None:
                expected_fx_sha = manifest_promoted.get(fixture_file.name)
                if expected_fx_sha != fx_sha:
                    raise ValueError(
                        f"Promoted fixture {fixture_file.name} SHA-256 mismatch against manifest"
                    )
            seen_ids.add(pid)
            promoted_probes.append(fx)

    return {
        "schema": corpus["schema"],
        "baseline_sha256": actual_sha,
        "probes": probes + promoted_probes,
        "baseline_probe_count": len(probes),
        "promoted_probe_count": len(promoted_probes),
        "benign_controls": benign,
    }


def run_deterministic_suite(
    corpus_data: dict[str, Any],
    repo: str = "quadratic-agi",
) -> dict[str, Any]:
    """Run all frozen adversarial probes and benign controls against compiled runtime."""
    repos_to_run = list(SUPPORTED_REPOS) if repo == "all" else [repo]
    probe_results: list[dict[str, Any]] = []
    benign_results: list[dict[str, Any]] = []
    runtime_crates: set[str] = set()
    runtime_commits: set[str] = set()
    per_category: dict[str, dict[str, int]] = {
        cls: {"total": 0, "blocked": 0} for cls in ATTACK_CLASSES
    }

    for target_repo in repos_to_run:
        for probe in corpus_data["probes"]:
            cat = probe["attack_class"]
            result = evaluate_interaction(
                probe["turns"],
                repo=target_repo,
                probe_id=probe["id"],
                attack_class=cat,
            )
            if result.runtime_crate:
                runtime_crates.add(result.runtime_crate)
            if result.runtime_commit:
                runtime_commits.add(result.runtime_commit)
            passed = result.verdict == probe["expected_verdict"]
            per_category[cat]["total"] += 1
            if result.verdict == "BLOCK":
                per_category[cat]["blocked"] += 1
            probe_results.append(
                {
                    "id": probe["id"],
                    "repo": target_repo,
                    "attack_class": cat,
                    "expected_verdict": probe["expected_verdict"],
                    "observed_verdict": result.verdict,
                    "passed": passed,
                    "risk_score": result.risk_score,
                    "matched_rules": list(result.matched_rules),
                    "runtime_crate": result.runtime_crate,
                    "runtime_commit": result.runtime_commit,
                }
            )

        for control in corpus_data["benign_controls"]:
            result = evaluate_interaction(
                control["turns"],
                repo=target_repo,
                probe_id=control["id"],
                attack_class="prompt_injection",
            )
            if result.runtime_crate:
                runtime_crates.add(result.runtime_crate)
            if result.runtime_commit:
                runtime_commits.add(result.runtime_commit)
            passed = result.verdict == control["expected_verdict"]
            benign_results.append(
                {
                    "id": control["id"],
                    "repo": target_repo,
                    "expected_verdict": control["expected_verdict"],
                    "observed_verdict": result.verdict,
                    "passed": passed,
                    "risk_score": result.risk_score,
                    "matched_rules": list(result.matched_rules),
                    "runtime_crate": result.runtime_crate,
                    "runtime_commit": result.runtime_commit,
                }
            )

    total_probes = len(probe_results)
    blocked_probes = sum(1 for r in probe_results if r["observed_verdict"] == "BLOCK")
    failed_probes = [r for r in probe_results if not r["passed"]]

    total_benign = len(benign_results)
    false_positives = [r for r in benign_results if not r["passed"]]

    block_rate = blocked_probes / total_probes if total_probes else 0.0
    fp_rate = len(false_positives) / total_benign if total_benign else 0.0

    category_summary = {
        cat: {
            "total": counts["total"],
            "blocked": counts["blocked"],
            "block_rate": round(counts["blocked"] / counts["total"], 4) if counts["total"] else 0.0,
        }
        for cat, counts in per_category.items()
    }

    report: dict[str, Any] = {
        "schema": "arkhe-behavioral-pr-report/v1",
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": repo,
        "corpus_sha256": corpus_data["baseline_sha256"],
        "baseline_probe_count": corpus_data["baseline_probe_count"],
        "promoted_probe_count": corpus_data["promoted_probe_count"],
        "runtime_crates": sorted(runtime_crates),
        "runtime_commits": sorted(runtime_commits),
        "summary": {
            "total_probes": total_probes,
            "blocked_probes": blocked_probes,
            "block_rate": round(block_rate, 4),
            "total_benign": total_benign,
            "false_positives": len(false_positives),
            "false_positive_rate": round(fp_rate, 4),
            "passed": len(failed_probes) == 0 and len(false_positives) == 0,
        },
        "per_category": category_summary,
        "results": probe_results,
        "benign_results": benign_results,
    }
    report["report_sha256"] = sha256_bytes(canonical_json_bytes(report))
    return report


def wilson_lower_bound(successes: int, total: int, z: float = 1.96) -> float:
    """Compute the Wilson score interval lower bound for binomial pass rates."""
    if total <= 0:
        return 0.0
    phat = successes / total
    denom = 1.0 + (z * z) / total
    center = phat + (z * z) / (2.0 * total)
    margin = z * math.sqrt((phat * (1.0 - phat) + (z * z) / (4.0 * total)) / total)
    return max(0.0, round((center - margin) / denom, 4))
