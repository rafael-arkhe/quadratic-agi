"""Validador de conformidade do Marco M6 (LGPD + Decreto nº 13.135/2026) e exportador de trilha de auditoria."""

from __future__ import annotations

import ast
import hashlib
import importlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from agi_n1_stages.governance.schema import (
    canonical_json_bytes,
    canonicalize_json_value,
    dumps_strict_json,
)
from agi_n1_stages.governance.schema import (
    loads_strict_json_object as loads_strict_json_object,
)
from agi_n1_stages.safety import (
    REASON_REJECTED_INDETERMINATE,
    REASON_SAFETY_VETO,
    VETO_ACTION_NOT_ALLOWED,
    VETO_CONSENT_SCOPE_EXPIRED,
    VETO_CONSENT_SCOPE_INCOMPATIBLE,
    VETO_CONSENT_SCOPE_INVALID,
    VETO_CONSENT_SCOPE_MISSING,
    VETO_PII_WITHOUT_CONSENT,
    VETO_RAW_PII_IN_PAYLOAD,
    VETO_RISK_EXCEEDED,
)
from agi_n1_stages.telemetry import (
    canonical_nfc_jcs_sha256 as canonical_nfc_jcs_sha256,
)

_REPO_ROOT = Path(__file__).resolve().parents[4]
_REPO_DEFAULT_COMPLIANCE_DIR = _REPO_ROOT / "docs" / "compliance" / "m6"
DEFAULT_COMPLIANCE_DIR = (
    _REPO_DEFAULT_COMPLIANCE_DIR
    if _REPO_DEFAULT_COMPLIANCE_DIR.is_dir()
    else Path.cwd() / "docs" / "compliance" / "m6"
)

REQUIRED_FRAMEWORKS: frozenset[str] = frozenset({"LGPD", "Decreto 13.135/2026"})
ALLOWED_VALIDATOR_MODULES: frozenset[str] = frozenset(
    {"agi_n1_stages.compliance", "agi_n1_stages.safety"}
)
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
REQUIRED_ACTIVITY_FIELDS: tuple[str, ...] = (
    "activity_id",
    "purpose",
    "legal_basis_lgpd",
    "consent_scope_id",
)
REQUIRED_CONTROL_FIELDS: tuple[str, ...] = (
    "legal_reference",
    "requirement",
    "evidence_artifacts",
    "receipt_fields",
    "automated_check",
)


@dataclass(frozen=True)
class RegulatoryClauseLink:
    """Vínculo verificável entre uma cláusula regulatória, seu validador e testes consumidores."""

    clause_id: str
    framework: str
    legal_reference: str
    requirement: str
    validator_module: str
    validator_qualname: str
    rejection_codes: tuple[str, ...]
    consumer_tests: tuple[str, ...]
    matrix_control_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.clause_id, str) or not self.clause_id.strip():
            raise ValueError("clause_id deve ser uma string não vazia")
        if self.framework not in REQUIRED_FRAMEWORKS:
            raise ValueError(
                f"framework inválido para {self.clause_id!r}: "
                f"esperado um de {sorted(REQUIRED_FRAMEWORKS)}, recebido {self.framework!r}"
            )
        if not isinstance(self.legal_reference, str) or not self.legal_reference.strip():
            raise ValueError(f"legal_reference ausente para {self.clause_id!r}")
        if not isinstance(self.requirement, str) or not self.requirement.strip():
            raise ValueError(f"requirement ausente para {self.clause_id!r}")
        if self.validator_module not in ALLOWED_VALIDATOR_MODULES:
            raise ValueError(
                f"validator_module não autorizado para {self.clause_id!r}: "
                f"esperado um de {sorted(ALLOWED_VALIDATOR_MODULES)}, recebido {self.validator_module!r}"
            )
        if not isinstance(self.validator_qualname, str) or not self.validator_qualname.strip():
            raise ValueError(f"validator_qualname ausente para {self.clause_id!r}")
        if not isinstance(self.rejection_codes, tuple) or not all(
            isinstance(code, str) and code.strip() for code in self.rejection_codes
        ):
            raise ValueError(f"rejection_codes inválidos para {self.clause_id!r}")
        if not isinstance(self.consumer_tests, tuple) or not self.consumer_tests:
            raise ValueError(
                f"consumer_tests deve declarar ao menos um teste executável para {self.clause_id!r}"
            )
        for node_id in self.consumer_tests:
            if not isinstance(node_id, str) or "::" not in node_id:
                raise ValueError(
                    f"consumer_test inválido para {self.clause_id!r}: esperado 'caminho::teste', "
                    f"recebido {node_id!r}"
                )

    def resolve_validator(self) -> Any:
        """Resolve o validador real em `compliance.py` ou `safety.py` sem duplicação."""
        if self.validator_module not in ALLOWED_VALIDATOR_MODULES:
            raise LookupError(f"Módulo de validador não autorizado: {self.validator_module!r}")
        target: Any = importlib.import_module(self.validator_module)
        for attr in self.validator_qualname.split("."):
            if not hasattr(target, attr):
                raise LookupError(
                    f"Validador {self.validator_module}:{self.validator_qualname} não encontrado "
                    f"(atributo ausente: {attr!r})"
                )
            target = getattr(target, attr)
        if not callable(target):
            raise TypeError(
                f"Validador {self.validator_module}:{self.validator_qualname} não é chamável"
            )
        return target

    def to_dict(self) -> dict[str, Any]:
        """Serializa o vínculo de cláusula em dicionário JSON-compatível."""
        return asdict(self)


def _ast_has_pytest_target(test_file: Path, symbol_parts: list[str]) -> bool:
    """Verifica via AST se o teste consumidor `func` ou `Classe::metodo` existe no arquivo."""
    if not test_file.is_file() or not symbol_parts:
        return False
    tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
    if len(symbol_parts) == 1:
        func_name = symbol_parts[0]
        return any(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name
            for node in tree.body
        )
    if len(symbol_parts) == 2:
        class_name, method_name = symbol_parts
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == class_name:
                return any(
                    isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and child.name == method_name
                    for child in node.body
                )
    return False


@dataclass(frozen=True)
class RegulatoryTraceabilityCase:
    """Manifesto verificável de rastreabilidade regulatória (LGPD + Decreto 13.135/2026)."""

    clauses: tuple[RegulatoryClauseLink, ...] = ()
    schema_version: str = "1.0.0"
    milestone: str = "M6"
    required_stage0_receipt_fields: tuple[str, ...] = REQUIRED_STAGE0_RECEIPT_FIELDS
    required_activity_fields: tuple[str, ...] = REQUIRED_ACTIVITY_FIELDS
    required_control_fields: tuple[str, ...] = REQUIRED_CONTROL_FIELDS

    def clause_ids(self) -> frozenset[str]:
        """Retorna o conjunto de identificadores de cláusulas registradas."""
        return frozenset(clause.clause_id for clause in self.clauses)

    def by_framework(self, framework: str) -> tuple[RegulatoryClauseLink, ...]:
        """Filtra as cláusulas vinculadas a um framework regulatório específico."""
        return tuple(clause for clause in self.clauses if clause.framework == framework)

    def get_clause(self, clause_id: str) -> RegulatoryClauseLink:
        """Retorna o vínculo da cláusula pelo identificador ou falha fechada com KeyError."""
        for clause in self.clauses:
            if clause.clause_id == clause_id:
                return clause
        raise KeyError(f"Cláusula regulatória não encontrada no manifesto: {clause_id!r}")

    def canonical_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico e determinístico do manifesto."""
        return _canonical_sha256(
            {
                "schema_version": self.schema_version,
                "milestone": self.milestone,
                "required_stage0_receipt_fields": list(self.required_stage0_receipt_fields),
                "required_activity_fields": list(self.required_activity_fields),
                "required_control_fields": list(self.required_control_fields),
                "clauses": [clause.to_dict() for clause in self.clauses],
            }
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o manifesto completo em dicionário JSON-compatível."""
        return {
            "schema_version": self.schema_version,
            "milestone": self.milestone,
            "required_stage0_receipt_fields": list(self.required_stage0_receipt_fields),
            "required_activity_fields": list(self.required_activity_fields),
            "required_control_fields": list(self.required_control_fields),
            "clauses": [clause.to_dict() for clause in self.clauses],
            "manifest_sha256": self.canonical_sha256(),
        }

    def verify(
        self,
        *,
        repo_root: Path | None = None,
        compliance_dir: Path | None = None,
    ) -> tuple[str, ...]:
        """Verifica de forma fail-closed todos os vínculos de cláusulas, validadores e testes."""
        root = repo_root or (_REPO_ROOT if _REPO_DEFAULT_COMPLIANCE_DIR.is_dir() else Path.cwd())
        base_compliance_dir = compliance_dir or DEFAULT_COMPLIANCE_DIR
        errors: list[str] = []

        if not self.clauses:
            errors.append("RegulatoryTraceabilityCase sem cláusulas regulatórias vinculadas")
            return tuple(errors)

        seen_ids: set[str] = set()
        frameworks_seen: set[str] = set()
        mapped_matrix_controls: dict[str, RegulatoryClauseLink] = {}

        for clause in self.clauses:
            if clause.clause_id in seen_ids:
                errors.append(f"clause_id duplicado no manifesto: {clause.clause_id!r}")
            seen_ids.add(clause.clause_id)
            frameworks_seen.add(clause.framework)

            if clause.matrix_control_id is not None:
                mapped_matrix_controls[clause.matrix_control_id] = clause

            try:
                clause.resolve_validator()
            except (ImportError, LookupError, TypeError) as exc:
                errors.append(
                    f"Falha ao resolver validador da cláusula {clause.clause_id!r}: {exc}"
                )

            for node_id in clause.consumer_tests:
                parts = node_id.split("::")
                test_rel_path = parts[0]
                symbol_parts = parts[1:]
                test_file = root / test_rel_path
                if not _ast_has_pytest_target(test_file, symbol_parts):
                    errors.append(
                        f"Teste consumidor inexistente para {clause.clause_id!r}: {node_id!r}"
                    )

        for required_fw in sorted(REQUIRED_FRAMEWORKS):
            if required_fw not in frameworks_seen:
                errors.append(f"Framework obrigatório sem cláusulas no manifesto: {required_fw!r}")

        matrix_path = base_compliance_dir / "matriz-rastreabilidade-m6.json"
        if matrix_path.is_file():
            matrix = loads_strict_json_object(
                matrix_path.read_text(encoding="utf-8"),
                context="matriz-rastreabilidade-m6.json",
            )
            matrix_controls = matrix.get("controls", [])
            matrix_by_id: dict[str, dict[str, Any]] = {
                str(ctrl.get("control_id", "")): ctrl
                for ctrl in matrix_controls
                if isinstance(ctrl, dict) and ctrl.get("control_id")
            }
            for cid, ctrl in matrix_by_id.items():
                linked = mapped_matrix_controls.get(cid)
                if linked is None:
                    errors.append(
                        f"Controle da matriz M6 sem vínculo em RegulatoryTraceabilityCase: {cid!r}"
                    )
                elif linked.framework != str(ctrl.get("framework", "")):
                    errors.append(
                        f"Framework divergente para controle {cid!r}: "
                        f"manifesto={linked.framework!r}, matriz={ctrl.get('framework')!r}"
                    )
            for mapped_cid in sorted(mapped_matrix_controls):
                if mapped_cid not in matrix_by_id:
                    errors.append(f"matrix_control_id inexistente na matriz M6: {mapped_cid!r}")

        return tuple(errors)


_TRACEABILITY_CONSUMER_TEST = (
    "packages/agi-n1-stages/tests/test_lgpd_traceability_case.py"
    "::test_all_lgpd_and_decree_clauses_map_to_executable_guards"
)


def build_regulatory_traceability_case() -> RegulatoryTraceabilityCase:
    """Retorna o manifesto verificável canônico de rastreabilidade LGPD + Decreto 13.135/2026."""
    clauses: tuple[RegulatoryClauseLink, ...] = (
        RegulatoryClauseLink(
            clause_id="LGPD-ART6-FINALIDADE-MINIMIZACAO",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Art. 6º, I, II e III",
            requirement=(
                "Tratamento restrito a finalidades legítimas, explícitas e com minimização "
                "de dados (nenhum dado pessoal bruto on-chain)."
            ),
            validator_module="agi_n1_stages.safety",
            validator_qualname="detect_raw_pii",
            rejection_codes=(REASON_SAFETY_VETO, VETO_RAW_PII_IN_PAYLOAD),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_stage3_safety_plane_blocks_pii_and_invalid_consent",
            ),
            matrix_control_id="LGPD-ART6-FINALIDADE-MINIMIZACAO",
        ),
        RegulatoryClauseLink(
            clause_id="LGPD-ART7-BASE-LEGAL-CONSENTIMENTO",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Arts. 7º e 8º",
            requirement=(
                "Exigência de base legal documentada e validação obrigatória de "
                "consent_scope ativo, não expirado e compatível."
            ),
            validator_module="agi_n1_stages.safety",
            validator_qualname="N1SafetyPlaneGuard.evaluate",
            rejection_codes=(
                REASON_SAFETY_VETO,
                VETO_CONSENT_SCOPE_MISSING,
                VETO_CONSENT_SCOPE_INVALID,
                VETO_CONSENT_SCOPE_EXPIRED,
                VETO_CONSENT_SCOPE_INCOMPATIBLE,
                VETO_PII_WITHOUT_CONSENT,
            ),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_stage3_safety_plane_blocks_pii_and_invalid_consent",
            ),
            matrix_control_id="LGPD-ART7-BASE-LEGAL-CONSENTIMENTO",
        ),
        RegulatoryClauseLink(
            clause_id="LGPD-ART9-TRANSPARENCIA",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Art. 9º",
            requirement=(
                "Acesso claro à versão exata do modelo, política aplicada e escopo de "
                "consentimento vinculados ao recibo."
            ),
            validator_module="agi_n1_stages.compliance",
            validator_qualname="validate_m6_compliance",
            rejection_codes=(),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_m6_compliance_matrix_and_audit_export",
            ),
            matrix_control_id="LGPD-ART9-TRANSPARENCIA",
        ),
        RegulatoryClauseLink(
            clause_id="LGPD-ART15-16-RETENCAO-ANONIMIZACAO",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Arts. 15 e 16",
            requirement=(
                "Definição obrigatória de prazo máximo de retenção (1..1825 dias) e ação "
                "determinística de descarte (anonymize, purge ou crypto_shred) por atividade."
            ),
            validator_module="agi_n1_stages.compliance",
            validator_qualname="RetentionPolicy",
            rejection_codes=(),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::test_m6_rejects_invalid_retention_days_and_executes_lgpd_sweep",
            ),
            matrix_control_id=None,
        ),
        RegulatoryClauseLink(
            clause_id="LGPD-ART20-REVISAO-HUMANA",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Art. 20",
            requirement=(
                "Garantia de revisão humana de decisões automatizadas com registro auditável "
                "de HumanDecision e sem autoridade final do copiloto."
            ),
            validator_module="agi_n1_stages.compliance",
            validator_qualname="validate_m6_compliance",
            rejection_codes=(),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_stage2_adaptive_modes_escalation_and_aht_reduction",
            ),
            matrix_control_id="LGPD-ART20-REVISAO-HUMANA",
        ),
        RegulatoryClauseLink(
            clause_id="LGPD-ART37-REGISTRO-OPERACOES",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Art. 37",
            requirement=(
                "Manutenção de registro imutável das operações de tratamento em trilha MMR "
                "ancorada on-chain e exportável."
            ),
            validator_module="agi_n1_stages.compliance",
            validator_qualname="export_independent_audit_trail",
            rejection_codes=(),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_m6_compliance_matrix_and_audit_export",
            ),
            matrix_control_id="LGPD-ART37-REGISTRO-OPERACOES",
        ),
        RegulatoryClauseLink(
            clause_id="LGPD-ART46-SEGURANCA-FAIL-CLOSED",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Arts. 46 e 50",
            requirement=(
                "Medidas técnicas fail-closed contra vazamento de PII e indisponibilidade de "
                "dependências de segurança ou consentimento."
            ),
            validator_module="agi_n1_stages.safety",
            validator_qualname="N1SafetyPlaneGuard.evaluate",
            rejection_codes=(
                REASON_SAFETY_VETO,
                VETO_RAW_PII_IN_PAYLOAD,
                REASON_REJECTED_INDETERMINATE,
            ),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_stage3_safety_plane_blocks_pii_and_invalid_consent",
            ),
            matrix_control_id="LGPD-ART46-SEGURANCA-FAIL-CLOSED",
        ),
        RegulatoryClauseLink(
            clause_id="DEC13135-GOV-MODELO-EXATO",
            framework="Decreto 13.135/2026",
            legal_reference="Decreto nº 13.135/2026 — Governança e Versionamento de Modelos de IA",
            requirement=(
                "Identificação inequívoca de versão de modelo (sem aliases mutáveis) e ciclo "
                "auditável pin/promote/resolve preservando replay histórico."
            ),
            validator_module="agi_n1_stages.compliance",
            validator_qualname="validate_m6_compliance",
            rejection_codes=(),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_stage3_model_registry_pin_promote_resolve",
            ),
            matrix_control_id="DEC13135-GOV-MODELO-EXATO",
        ),
        RegulatoryClauseLink(
            clause_id="DEC13135-SUPERVISAO-HUMANA",
            framework="Decreto 13.135/2026",
            legal_reference="Decreto nº 13.135/2026 — Supervisão Humana Significativa",
            requirement=(
                "O copiloto nunca executa o efeito final da ação; escalonamento humano "
                "calibrado entre 15% e 30% e decisão humana assinada ancorada on-chain."
            ),
            validator_module="agi_n1_stages.compliance",
            validator_qualname="validate_m6_compliance",
            rejection_codes=(),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_stage2_adaptive_modes_escalation_and_aht_reduction",
            ),
            matrix_control_id="DEC13135-SUPERVISAO-HUMANA",
        ),
        RegulatoryClauseLink(
            clause_id="DEC13135-AUDITORIA-INDEPENDENTE",
            framework="Decreto 13.135/2026",
            legal_reference=(
                "Decreto nº 13.135/2026 — Auditabilidade e Verificação Externa Independente"
            ),
            requirement=(
                "Trilha de auditoria exportável e verificador externo independente capaz de "
                "re-derivar decisões dos Estágios 0 a 3 sem importar agi_core.copilot."
            ),
            validator_module="agi_n1_stages.compliance",
            validator_qualname="export_independent_audit_trail",
            rejection_codes=(),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_independent_verifier_without_importing_copilot",
            ),
            matrix_control_id="DEC13135-AUDITORIA-INDEPENDENTE",
        ),
        RegulatoryClauseLink(
            clause_id="DEC13135-GESTAO-RISCO-CONTENCAO",
            framework="Decreto 13.135/2026",
            legal_reference="Decreto nº 13.135/2026 — Gestão de Risco e Contenção Fail-Closed",
            requirement=(
                "Plano de segurança independente não sobrescrevível com veto assinado "
                "verificável (SAFETY_VETO) e falha fechada (REJECTED_INDETERMINATE) diante "
                "de indisponibilidade."
            ),
            validator_module="agi_n1_stages.safety",
            validator_qualname="N1SafetyPlaneGuard.evaluate",
            rejection_codes=(
                REASON_SAFETY_VETO,
                VETO_RISK_EXCEEDED,
                VETO_ACTION_NOT_ALLOWED,
                REASON_REJECTED_INDETERMINATE,
            ),
            consumer_tests=(
                _TRACEABILITY_CONSUMER_TEST,
                "tests/test_agi_n1_stages_and_m6.py::AgiN1StagesAndM6Test::test_stage3_safety_plane_blocks_pii_and_invalid_consent",
            ),
            matrix_control_id="DEC13135-GESTAO-RISCO-CONTENCAO",
        ),
    )
    return RegulatoryTraceabilityCase(clauses=clauses)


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
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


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

    case = build_regulatory_traceability_case()
    matrix = loads_strict_json_object(
        matrix_path.read_text(encoding="utf-8"),
        context="matriz-rastreabilidade-m6.json",
    )
    registry = loads_strict_json_object(
        registry_path.read_text(encoding="utf-8"),
        context="registro-base-legal-finalidade.json",
    )

    # Valida vínculo obrigatório aos recibos do Estágio 0 via registro tipado.
    binding = matrix.get("stage0_receipt_binding", {})
    bound_fields = set(binding.get("required_fields", ()))
    missing_fields = [f for f in case.required_stage0_receipt_fields if f not in bound_fields]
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
            for field in case.required_activity_fields:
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

        for req_field in case.required_control_fields:
            if not ctrl.get(req_field):
                errors.append(f"Controle {cid} sem campo obrigatório {req_field!r}")

        if ctrl.get("status") == "implemented":
            implemented += 1
        else:
            errors.append(f"Controle {cid} não está implementado (status={ctrl.get('status')!r})")

    # Valida rastreabilidade bidirecional entre a matriz M6 e o manifesto tipado.
    errors.extend(case.verify(compliance_dir=base_dir))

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

    case = build_regulatory_traceability_case()
    for idx, receipt in enumerate(stage0_receipts):
        canonicalize_json_value(receipt)
        missing = [f for f in case.required_stage0_receipt_fields if f not in receipt]
        if missing:
            raise ValueError(f"Recibo Estágio 0 #{idx} sem campos obrigatórios: {missing}")

    receipt_hashes = [str(r["receipt_hash"]) for r in stage0_receipts]
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "milestone": "M6",
        "frameworks": sorted(REQUIRED_FRAMEWORKS),
        "compliance_bundle_sha256": report.bundle_sha256,
        "traceability_case_sha256": case.canonical_sha256(),
        "coverage_pct": report.coverage_pct,
        "total_controls": report.total_controls,
        "lgpd_controls": report.lgpd_controls,
        "decreto_13135_controls": report.decreto_13135_controls,
        "stage0_receipt_hashes": receipt_hashes,
        "raw_pii_onchain": False,
    }
    payload["audit_trail_sha256"] = _canonical_sha256(payload)
    normalized_payload = canonicalize_json_value(payload)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            dumps_strict_json(normalized_payload, indent=2, ensure_ascii=False, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
    return normalized_payload


USF_P7_M6_BUNDLE_SCHEMA_VERSION: str = "arkhe.m6-usf-p7-bundle.v1"
USF_P7_BUNDLE_CANONICALIZATION: str = "RFC8785-JCS"
USF_P7_FREEZE_GATE_STATUS: str = "NOT_AUTHORIZED"
USF_P7_UI_SECURITY_AUTHORITY: str = "NONE"
USF_P7_UI_SECURITY_AUTHORITY_LABEL: str = "Sem autoridade de segurança"
USF_P7_POLICY_AUTHORITY: str = "USF-FND-003"
ORIGINAL_RC4_SOURCE_127ED848: str = "NOT_RECOVERED"


@runtime_checkable
class UsfP7BundleProvider(Protocol):
    """Protocolo estrutural puro stdlib para provedor USF P7 sem violar a fronteira TCB."""

    def evaluate_ac_matrix_telemetry(
        self,
        source: Any,
        *,
        now_utc: str | None = None,
    ) -> Any:
        """Avalia telemetria viva `AC-01..AC-16` em modo estritamente fail-closed."""
        ...

    def export_snapshot(
        self,
        *,
        resolved_finding_ids: Sequence[str] = (),
        ac_matrix_telemetry_source: Any = None,
        now_utc: str | None = None,
    ) -> Any:
        """Exporta snapshot determinístico e verificável da postura normativa USF P7."""
        ...

    def verify_snapshot(self, payload: Mapping[str, Any]) -> Any:
        """Valida um snapshot USF P7 serializado em modo fail-closed."""
        ...

    def export_bundle(
        self,
        *,
        resolved_finding_ids: Sequence[str] = (),
        ac_matrix_telemetry_source: Any = None,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        """Exporta bundle normativo USF P7 com digest SHA-256 canônico (RFC 8785 JCS)."""
        ...

    def compute_bundle_jcs_sha256(self, payload: Mapping[str, Any]) -> str:
        """Calcula o digest SHA-256 canônico (RFC 8785 JCS) do bundle USF P7."""
        ...

    def verify_bundle_jcs(self, payload: Mapping[str, Any]) -> Any:
        """Valida digest JCS e invariantes normativos do bundle USF P7 em modo fail-closed."""
        ...


def export_usf_p7_compliance_bundle(
    *,
    stage0_receipts: list[dict[str, Any]],
    usf_p7_provider: UsfP7BundleProvider | None = None,
    compliance_dir: Path | None = None,
    output_path: Path | None = None,
    resolved_finding_ids: tuple[str, ...] = (),
    ac_matrix_telemetry_source: Any = None,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Exporta bundle combinado Marco M6 + USF P7 com snapshot determinístico e digest SHA-256 canônico (RFC 8785 JCS).

    Preserva estritamente:
    - `Freeze Gate: NOT_AUTHORIZED` (`freeze_authorized=False`)
    - `Sem autoridade de segurança` (`ui_security_authority="NONE"`)
    - `policy_authority="USF-FND-003"`
    - `ORIGINAL_RC4_SOURCE_127ED848="NOT_RECOVERED"`
    - Avaliação viva fail-closed da telemetria `AC-01..AC-16` (`usf.telemetry.ac-matrix.v1`)
    - Isolamento TCB (`agi_core.copilot` não carregado).
    """
    import sys

    if "agi_core.copilot" in sys.modules:
        raise RuntimeError(
            "[TCB_ISOLATION_VIOLATION] agi_core.copilot não pode ser carregado em compliance.py."
        )

    if usf_p7_provider is not None:
        if not isinstance(usf_p7_provider, UsfP7BundleProvider):
            raise TypeError(
                "FAIL_CLOSED: usf_p7_provider deve implementar o protocolo UsfP7BundleProvider."
            )
        evaluate_telemetry = usf_p7_provider.evaluate_ac_matrix_telemetry
        export_snapshot_fn = usf_p7_provider.export_snapshot
        verify_snapshot_fn = usf_p7_provider.verify_snapshot
        export_bundle_fn = usf_p7_provider.export_bundle
        compute_jcs_sha256_fn = usf_p7_provider.compute_bundle_jcs_sha256
        verify_bundle_jcs_fn = usf_p7_provider.verify_bundle_jcs
    else:
        try:
            from agi_core.usf_p7_studio import (
                compute_usf_bundle_jcs_sha256 as compute_jcs_sha256_fn,
            )
            from agi_core.usf_p7_studio import (
                evaluate_usf_ac_matrix_telemetry as evaluate_telemetry,
            )
            from agi_core.usf_p7_studio import (
                export_usf_p7_bundle as export_bundle_fn,
            )
            from agi_core.usf_p7_studio import (
                export_usf_p7_snapshot as export_snapshot_fn,
            )
            from agi_core.usf_p7_studio import (
                verify_usf_p7_bundle_jcs as verify_bundle_jcs_fn,
            )
            from agi_core.usf_p7_studio import (
                verify_usf_p7_snapshot as verify_snapshot_fn,
            )
        except ImportError as exc:
            raise RuntimeError(
                "FAIL_CLOSED: núcleo agi_core.usf_p7_studio indisponível para exportar bundle USF P7."
            ) from exc

    trail = export_independent_audit_trail(
        stage0_receipts=stage0_receipts,
        compliance_dir=compliance_dir,
    )
    telemetry_eval = evaluate_telemetry(
        ac_matrix_telemetry_source,
        now_utc=now_utc,
    )
    snapshot = export_snapshot_fn(
        resolved_finding_ids=resolved_finding_ids,
        ac_matrix_telemetry_source=ac_matrix_telemetry_source,
        now_utc=now_utc,
    )
    verified_snapshot = verify_snapshot_fn(snapshot.to_dict())
    if (
        verified_snapshot.freeze_authorized is not False
        or verified_snapshot.freeze_gate_status != USF_P7_FREEZE_GATE_STATUS
        or verified_snapshot.ui_security_authority != USF_P7_UI_SECURITY_AUTHORITY
        or verified_snapshot.policy_authority != USF_P7_POLICY_AUTHORITY
    ):
        raise ValueError(
            "FAIL_CLOSED: postura normativa USF P7 inválida ao vincular evidência de conformidade M6."
        )

    usf_bundle = export_bundle_fn(
        resolved_finding_ids=resolved_finding_ids,
        ac_matrix_telemetry_source=ac_matrix_telemetry_source,
        now_utc=now_utc,
    )

    if "agi_core.copilot" in sys.modules:
        raise RuntimeError(
            "[TCB_ISOLATION_VIOLATION] agi_core.copilot foi carregado indevidamente ao exportar bundle USF P7."
        )

    bundle: dict[str, Any] = {
        "schema_version": USF_P7_M6_BUNDLE_SCHEMA_VERSION,
        "canonicalization": USF_P7_BUNDLE_CANONICALIZATION,
        "m6_audit_trail": trail,
        "usf_p7_snapshot": verified_snapshot.to_dict(),
        "usf_p7_bundle": usf_bundle,
        "ac_matrix_telemetry": telemetry_eval.to_dict(),
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "ui_security_authority_label": USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
        "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
    }
    normalized_bundle = canonicalize_json_value(bundle)
    normalized_bundle["bundle_sha256"] = compute_jcs_sha256_fn(normalized_bundle)
    verify_bundle_jcs_fn(normalized_bundle)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            dumps_strict_json(normalized_bundle, indent=2, ensure_ascii=False, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
    return normalized_bundle
