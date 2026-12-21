"""Validador de conformidade do Marco M6 (LGPD + Decreto nº 13.135/2026) e exportador de trilha de auditoria."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_REPO_DEFAULT_COMPLIANCE_DIR = Path(__file__).resolve().parents[4] / "docs" / "compliance" / "m6"
DEFAULT_COMPLIANCE_DIR = (
    _REPO_DEFAULT_COMPLIANCE_DIR
    if _REPO_DEFAULT_COMPLIANCE_DIR.is_dir()
    else Path.cwd() / "docs" / "compliance" / "m6"
)

REQUIRED_FRAMEWORKS: frozenset[str] = frozenset({"LGPD", "Decreto 13.135/2026"})
MAX_RETENTION_DAYS: int = 1825
VALID_DISPOSAL_ACTIONS: frozenset[str] = frozenset({"anonymize", "purge", "crypto_shred"})
REQUIRED_STAGE0_RECEIPT_FIELDS: tuple[str, ...] = (
    "model_name",
    "model_version",
    "policy_id",
    "policy_version",
    "context_hash",
    "evidence_coverage",
    "risk_score",
    "safety_plane_decision",
    "decision_code",
    "receipt_hash",
)


@dataclass(frozen=True)
class RetentionPolicy:
    """Contrato imutável da política de retenção e descarte LGPD por atividade."""

    activity_id: str
    retention_days: int
    disposal_action: str
    consent_scope_id: str = ""
    legal_basis_lgpd: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.activity_id, str) or not self.activity_id.strip():
            raise ValueError("activity_id deve ser uma string não vazia")
        if (
            isinstance(self.retention_days, bool)
            or not isinstance(self.retention_days, int)
            or self.retention_days <= 0
            or self.retention_days > MAX_RETENTION_DAYS
        ):
            raise ValueError(
                f"retention_days inválido para {self.activity_id!r}: "
                f"esperado inteiro entre 1 e {MAX_RETENTION_DAYS}, recebido {self.retention_days!r}"
            )
        if (
            not isinstance(self.disposal_action, str)
            or self.disposal_action not in VALID_DISPOSAL_ACTIONS
        ):
            raise ValueError(
                f"disposal_action inválido para {self.activity_id!r}: "
                f"esperado um de {sorted(VALID_DISPOSAL_ACTIONS)}, recebido {self.disposal_action!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a política de retenção em dicionário JSON-compatível."""
        return asdict(self)


@dataclass(frozen=True)
class RetentionSweepReport:
    """Recibo estruturado e auditável de uma varredura de retenção LGPD."""

    evaluated_count: int
    retained_count: int
    anonymized_count: int
    purged_count: int
    crypto_shredded_count: int
    policy_sha256: str
    swept_at: str
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o recibo da varredura em dicionário JSON-compatível."""
        return asdict(self)


@dataclass(frozen=True)
class M6ComplianceReport:
    """Relatório verificável da cobertura regulatória M6."""

    passed: bool
    total_controls: int
    implemented_controls: int
    coverage_pct: float
    lgpd_controls: int
    decreto_13135_controls: int
    errors: tuple[str, ...]
    bundle_sha256: str


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def validate_m6_compliance(compliance_dir: Path | None = None) -> M6ComplianceReport:
    """Valida que o pacote M6 cobre 100% dos controles mapeados de LGPD e Decreto 13.135/2026."""
    base_dir = compliance_dir or DEFAULT_COMPLIANCE_DIR
    matrix_path = base_dir / "matriz-rastreabilidade-m6.json"
    registry_path = base_dir / "registro-base-legal-finalidade.json"
    errors: list[str] = []

    if not matrix_path.is_file():
        errors.append(f"Matriz de rastreabilidade ausente: {matrix_path}")
    if not registry_path.is_file():
        errors.append(f"Registro de base legal e finalidade ausente: {registry_path}")
    if errors:
        return M6ComplianceReport(
            passed=False,
            total_controls=0,
            implemented_controls=0,
            coverage_pct=0.0,
            lgpd_controls=0,
            decreto_13135_controls=0,
            errors=tuple(errors),
            bundle_sha256="",
        )

    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    registry = json.loads(registry_path.read_text(encoding="utf-8"))

    # Valida vínculo obrigatório aos recibos do Estágio 0.
    binding = matrix.get("stage0_receipt_binding", {})
    bound_fields = set(binding.get("required_fields", ()))
    missing_fields = [f for f in REQUIRED_STAGE0_RECEIPT_FIELDS if f not in bound_fields]
    if missing_fields:
        errors.append(f"Campos de SealedReceipt ausentes no vínculo Estágio 0: {missing_fields}")

    # Valida minimização on-chain (zero PII bruto on-chain).
    minimization = registry.get("onchain_data_minimization", {})
    if minimization.get("raw_pii_allowed_onchain") is not False:
        errors.append(
            "onchain_data_minimization.raw_pii_allowed_onchain deve ser estritamente false"
        )

    activities = registry.get("processing_activities", [])
    if not isinstance(activities, list) or not activities:
        errors.append("registro-base-legal-finalidade.json deve declarar ao menos uma atividade")
    else:
        seen_activity_ids: set[str] = set()
        for act in activities:
            if not isinstance(act, dict):
                errors.append("Atividade de tratamento inválida (esperado objeto JSON)")
                continue
            for field in (
                "activity_id",
                "purpose",
                "legal_basis_lgpd",
                "consent_scope_id",
            ):
                if not act.get(field):
                    errors.append(f"Atividade de tratamento sem campo obrigatório {field!r}")
            activity_id = act.get("activity_id")
            if isinstance(activity_id, str) and activity_id:
                if activity_id in seen_activity_ids:
                    errors.append(f"activity_id duplicado no registro LGPD: {activity_id!r}")
                seen_activity_ids.add(activity_id)
            if act.get("human_oversight_mandatory") is not True:
                errors.append(
                    f"Atividade {activity_id!r} deve exigir supervisão humana obrigatória"
                )
            retention_days = act.get("retention_days")
            if (
                isinstance(retention_days, bool)
                or not isinstance(retention_days, int)
                or retention_days <= 0
                or retention_days > MAX_RETENTION_DAYS
            ):
                errors.append(
                    f"Atividade {activity_id!r} com retention_days inválido: "
                    f"esperado inteiro entre 1 e {MAX_RETENTION_DAYS}, recebido {retention_days!r}"
                )
            disposal_action = act.get("disposal_action")
            if (
                not isinstance(disposal_action, str)
                or disposal_action not in VALID_DISPOSAL_ACTIONS
            ):
                errors.append(
                    f"Atividade {activity_id!r} com disposal_action inválido: "
                    f"esperado um de {sorted(VALID_DISPOSAL_ACTIONS)}, recebido {disposal_action!r}"
                )

    controls = matrix.get("controls", [])
    if not isinstance(controls, list) or not controls:
        errors.append("Matriz M6 sem controles mapeados")
        controls = []

    seen_ids: set[str] = set()
    implemented = 0
    lgpd_count = 0
    decreto_count = 0

    for ctrl in controls:
        cid = str(ctrl.get("control_id", ""))
        if not cid or cid in seen_ids:
            errors.append(f"control_id inválido ou duplicado: {cid!r}")
        seen_ids.add(cid)

        framework = str(ctrl.get("framework", ""))
        if framework == "LGPD":
            lgpd_count += 1
        elif framework == "Decreto 13.135/2026":
            decreto_count += 1
        else:
            errors.append(f"Framework desconhecido no controle {cid}: {framework!r}")

        for req_field in (
            "legal_reference",
            "requirement",
            "evidence_artifacts",
            "receipt_fields",
            "automated_check",
        ):
            if not ctrl.get(req_field):
                errors.append(f"Controle {cid} sem campo obrigatório {req_field!r}")

        if ctrl.get("status") == "implemented":
            implemented += 1
        else:
            errors.append(f"Controle {cid} não está implementado (status={ctrl.get('status')!r})")

    if lgpd_count == 0:
        errors.append("Nenhum controle LGPD mapeado na matriz M6")
    if decreto_count == 0:
        errors.append("Nenhum controle do Decreto 13.135/2026 mapeado na matriz M6")

    total = len(controls)
    coverage = (implemented / total * 100.0) if total else 0.0
    if coverage < 100.0:
        errors.append(f"Cobertura M6 inferior a 100%: {coverage:.2f}%")

    bundle_sha256 = _canonical_sha256({"matrix": matrix, "registry": registry})
    return M6ComplianceReport(
        passed=not errors,
        total_controls=total,
        implemented_controls=implemented,
        coverage_pct=coverage,
        lgpd_controls=lgpd_count,
        decreto_13135_controls=decreto_count,
        errors=tuple(errors),
        bundle_sha256=bundle_sha256,
    )


def export_independent_audit_trail(
    *,
    stage0_receipts: list[dict[str, Any]],
    compliance_dir: Path | None = None,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Exporta trilha de auditoria M6 independente vinculada aos recibos do Estágio 0."""
    report = validate_m6_compliance(compliance_dir=compliance_dir)
    if not report.passed:
        raise ValueError(f"Conformidade M6 reprovada: {list(report.errors)}")

    if not stage0_receipts:
        raise ValueError("É obrigatório vincular ao menos um recibo do Estágio 0")

    for idx, receipt in enumerate(stage0_receipts):
        missing = [f for f in REQUIRED_STAGE0_RECEIPT_FIELDS if f not in receipt]
        if missing:
            raise ValueError(f"Recibo Estágio 0 #{idx} sem campos obrigatórios: {missing}")

    receipt_hashes = [str(r["receipt_hash"]) for r in stage0_receipts]
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "milestone": "M6",
        "frameworks": ["LGPD", "Decreto 13.135/2026"],
        "compliance_bundle_sha256": report.bundle_sha256,
        "coverage_pct": report.coverage_pct,
        "total_controls": report.total_controls,
        "lgpd_controls": report.lgpd_controls,
        "decreto_13135_controls": report.decreto_13135_controls,
        "stage0_receipt_hashes": receipt_hashes,
        "raw_pii_onchain": False,
    }
    payload["audit_trail_sha256"] = _canonical_sha256(payload)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return payload
