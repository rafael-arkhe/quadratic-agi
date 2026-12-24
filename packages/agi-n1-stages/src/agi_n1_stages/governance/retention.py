"""Motor executável de retenção, anonimização e expurgo LGPD (Marco M6).

Carrega `docs/compliance/m6/registro-base-legal-finalidade.json`, avalia registros com
`created_at` expirado conforme `retention_days` e aplica:
- `anonymize`: sanitização determinística reutilizando `governance/pii_guard.py`;
- `purge`: remoção integral do registro expirado;
- `crypto_shred`: substituição determinística por tombstone sem PII com compromisso criptográfico.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from agi_n1_stages.compliance import (
    DEFAULT_COMPLIANCE_DIR,
    RetentionPolicy,
    RetentionSweepReport,
)
from agi_n1_stages.governance.pii_guard import (
    detect_raw_pii_markers,
    evaluate_pii_and_consent,
)
from agi_n1_stages.governance.schema import (
    ConsentScopeRecord,
    canonical_json_bytes,
    canonical_json_text,
    sha256_hex,
)

DEFAULT_SWEEP_BATCH_SIZE: int = 4096

ALLOWED_REGISTRY_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "milestone",
        "jurisdiction",
        "frameworks",
        "onchain_data_minimization",
        "processing_activities",
    }
)

ALLOWED_ONCHAIN_DATA_MINIMIZATION_KEYS: frozenset[str] = frozenset(
    {
        "raw_pii_allowed_onchain",
        "anchored_fields_only",
        "hash_algorithm",
    }
)

ALLOWED_PROCESSING_ACTIVITY_KEYS: frozenset[str] = frozenset(
    {
        "activity_id",
        "purpose",
        "legal_basis_lgpd",
        "decree_13135_category",
        "consent_scope_id",
        "allowed_actions",
        "retention_days",
        "disposal_action",
        "human_oversight_mandatory",
    }
)

FORBIDDEN_PLACEHOLDER_TOKENS: frozenset[str] = frozenset(
    {
        "TODO",
        "TBD",
        "FIXME",
        "XXX",
        "PLACEHOLDER",
    }
)

_UPPERCASE_PLACEHOLDER_RE = re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")

_PRESERVED_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "record_id",
        "activity_id",
        "created_at",
        "retention_status",
        "anonymized_at",
        "pii_commitment",
    }
)


@dataclass(frozen=True)
class RetentionSweepBatch:
    """Contrato de lote incremental emitido durante varredura LGPD em streaming."""

    batch_index: int
    records: list[dict[str, Any]]
    evaluated_count: int
    retained_count: int
    anonymized_count: int
    purged_count: int
    crypto_shredded_count: int
    cumulative_report: RetentionSweepReport


def _canonical_sha256_hex(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _parse_utc_timestamp(raw: Any, *, field_name: str = "created_at") -> datetime:
    """Converte timestamp ISO-8601, `datetime` ou epoch numérico para `datetime` UTC."""
    if isinstance(raw, bool) or raw is None:
        raise ValueError(f"{field_name} inválido: {raw!r}")
    if isinstance(raw, datetime):
        if raw.tzinfo is None:
            return raw.replace(tzinfo=UTC)
        return raw.astimezone(UTC)
    if isinstance(raw, (int, float)):
        if not math.isfinite(raw):
            raise ValueError(f"{field_name} numérico não finito: {raw!r}")
        return datetime.fromtimestamp(float(raw), tz=UTC)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError(f"{field_name} vazio")
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"{field_name} ISO-8601 inválido: {raw!r}") from exc
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    raise ValueError(f"Tipo não suportado para {field_name}: {type(raw).__name__}")


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Constante JSON não finita proibida em registro LGPD: {token!r}")


def _validate_non_placeholder_text(value: Any, *, field_path: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Campo {field_path!r} deve ser string, recebido {type(value).__name__}")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"Campo {field_path!r} não pode ser vazio no registro LGPD")
    if stripped.upper() in FORBIDDEN_PLACEHOLDER_TOKENS or _UPPERCASE_PLACEHOLDER_RE.search(
        stripped
    ):
        raise ValueError(
            f"Campo {field_path!r} contém placeholder proibido (TODO/TBD) no registro LGPD: {value!r}"
        )
    return value


def _validate_closed_registry_schema(registry: dict[str, Any]) -> None:
    """Valida semântica fechada do registro LGPD (chaves permitidas e ausência de placeholders)."""
    unknown_top = sorted(set(registry.keys()) - ALLOWED_REGISTRY_TOP_LEVEL_KEYS)
    if unknown_top:
        raise ValueError(
            "Chaves desconhecidas no objeto raiz de registro-base-legal-finalidade.json: "
            f"{unknown_top}"
        )

    for top_str_field in ("schema_version", "milestone", "jurisdiction"):
        if top_str_field in registry:
            _validate_non_placeholder_text(registry[top_str_field], field_path=top_str_field)

    if "frameworks" in registry:
        frameworks = registry["frameworks"]
        if not isinstance(frameworks, list) or not frameworks:
            raise ValueError("Campo 'frameworks' deve ser uma lista não vazia no registro LGPD")
        for idx, fw in enumerate(frameworks):
            _validate_non_placeholder_text(fw, field_path=f"frameworks[{idx}]")

    if "onchain_data_minimization" in registry:
        minimization = registry["onchain_data_minimization"]
        if not isinstance(minimization, dict):
            raise ValueError("Campo 'onchain_data_minimization' deve ser um objeto JSON")
        unknown_min = sorted(set(minimization.keys()) - ALLOWED_ONCHAIN_DATA_MINIMIZATION_KEYS)
        if unknown_min:
            raise ValueError(f"Chaves desconhecidas em 'onchain_data_minimization': {unknown_min}")
        if "hash_algorithm" in minimization:
            _validate_non_placeholder_text(
                minimization["hash_algorithm"],
                field_path="onchain_data_minimization.hash_algorithm",
            )
        if "anchored_fields_only" in minimization:
            anchored = minimization["anchored_fields_only"]
            if not isinstance(anchored, list) or not anchored:
                raise ValueError(
                    "Campo 'onchain_data_minimization.anchored_fields_only' deve ser lista não vazia"
                )
            for idx, item in enumerate(anchored):
                _validate_non_placeholder_text(
                    item,
                    field_path=f"onchain_data_minimization.anchored_fields_only[{idx}]",
                )


def load_retention_policies(
    registry_path: Path | None = None,
) -> tuple[dict[str, RetentionPolicy], str]:
    """Carrega e valida políticas de retenção de `registro-base-legal-finalidade.json` (semântica fechada)."""
    path = registry_path or (DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json")
    if not path.is_file():
        raise ValueError(f"Registro de base legal e finalidade ausente: {path}")

    registry = json.loads(
        path.read_text(encoding="utf-8"),
        parse_constant=_reject_non_finite_json_constant,
    )
    if not isinstance(registry, dict):
        raise ValueError("registro-base-legal-finalidade.json deve ser um objeto JSON")

    _validate_closed_registry_schema(registry)

    activities = registry.get("processing_activities")
    if not isinstance(activities, list) or not activities:
        raise ValueError("registro-base-legal-finalidade.json deve declarar ao menos uma atividade")

    policies: dict[str, RetentionPolicy] = {}
    for idx, act in enumerate(activities):
        if not isinstance(act, dict):
            raise ValueError("Atividade de tratamento inválida no registro LGPD")
        unknown_act = sorted(set(act.keys()) - ALLOWED_PROCESSING_ACTIVITY_KEYS)
        if unknown_act:
            raise ValueError(f"Chaves desconhecidas em processing_activities[{idx}]: {unknown_act}")
        for text_field in (
            "activity_id",
            "purpose",
            "legal_basis_lgpd",
            "decree_13135_category",
            "consent_scope_id",
            "disposal_action",
        ):
            if text_field in act:
                _validate_non_placeholder_text(
                    act[text_field],
                    field_path=f"processing_activities[{idx}].{text_field}",
                )
        if "allowed_actions" in act:
            allowed_actions = act["allowed_actions"]
            if not isinstance(allowed_actions, list) or not allowed_actions:
                raise ValueError(
                    f"processing_activities[{idx}].allowed_actions deve ser lista não vazia"
                )
            for action_idx, action in enumerate(allowed_actions):
                _validate_non_placeholder_text(
                    action,
                    field_path=f"processing_activities[{idx}].allowed_actions[{action_idx}]",
                )
        policy = RetentionPolicy(
            activity_id=act.get("activity_id"),  # type: ignore[arg-type]
            retention_days=act.get("retention_days"),  # type: ignore[arg-type]
            disposal_action=act.get("disposal_action"),  # type: ignore[arg-type]
            consent_scope_id=str(act.get("consent_scope_id", "")),
            legal_basis_lgpd=str(act.get("legal_basis_lgpd", "")),
        )
        if policy.activity_id in policies:
            raise ValueError(f"activity_id duplicado no registro LGPD: {policy.activity_id!r}")
        policies[policy.activity_id] = policy

    policy_sha256 = _canonical_sha256_hex(registry)
    return policies, policy_sha256


class RetentionEngine:
    """Motor determinístico de execução de retenção e descarte LGPD."""

    def __init__(
        self,
        policies: dict[str, RetentionPolicy],
        *,
        policy_sha256: str,
        anonymization_salt: str = "lgpd-m6-retention-v1",
    ) -> None:
        if not policies:
            raise ValueError("RetentionEngine requer ao menos uma RetentionPolicy")
        if not policy_sha256:
            raise ValueError("policy_sha256 obrigatório")
        if not anonymization_salt:
            raise ValueError("anonymization_salt obrigatório")
        self.policies: dict[str, RetentionPolicy] = dict(policies)
        self.policy_sha256: str = policy_sha256
        self._anonymization_salt: str = anonymization_salt

    @classmethod
    def from_registry(
        cls,
        registry_path: Path | None = None,
        *,
        anonymization_salt: str = "lgpd-m6-retention-v1",
    ) -> RetentionEngine:
        """Instancia o motor a partir de `registro-base-legal-finalidade.json`."""
        policies, policy_sha256 = load_retention_policies(registry_path=registry_path)
        return cls(
            policies=policies,
            policy_sha256=policy_sha256,
            anonymization_salt=anonymization_salt,
        )

    def _anonymize_value(
        self,
        value: Any,
        *,
        consent_record: ConsentScopeRecord,
        now_epoch: int,
    ) -> Any:
        if isinstance(value, str):
            guard_result = evaluate_pii_and_consent(
                value,
                consent_record=consent_record,
                now_epoch=now_epoch,
                salt=self._anonymization_salt,
                legal_review_completed=True,
            )
            if guard_result.approved:
                return guard_result.sanitized_text
            # Falha fechada: marcadores proibidos ou não sanitizáveis são integralmente redatados.
            return "[ANONIMIZADO_FAIL_CLOSED]"
        if isinstance(value, list):
            return [
                self._anonymize_value(
                    item,
                    consent_record=consent_record,
                    now_epoch=now_epoch,
                )
                for item in value
            ]
        if isinstance(value, dict):
            return {
                k: self._anonymize_value(
                    v,
                    consent_record=consent_record,
                    now_epoch=now_epoch,
                )
                for k, v in value.items()
            }
        return value

    def _anonymize_record(
        self,
        record: Mapping[str, Any],
        *,
        policy: RetentionPolicy,
        now_dt: datetime,
        swept_at_iso: str,
    ) -> dict[str, Any]:
        now_epoch = int(now_dt.timestamp())
        consent_record = ConsentScopeRecord(
            scope_id=policy.consent_scope_id or f"retention-{policy.activity_id}",
            legal_basis_lgpd=policy.legal_basis_lgpd or "LGPD_ART_16_ANONIMIZACAO",
            granted=True,
            revoked=False,
            expires_at_epoch=now_epoch + 3600,
            pii_prohibited=False,
        )
        out: dict[str, Any] = {}
        for key, value in record.items():
            if key in _PRESERVED_METADATA_KEYS:
                out[key] = copy.deepcopy(value)
            else:
                out[key] = self._anonymize_value(
                    value,
                    consent_record=consent_record,
                    now_epoch=now_epoch,
                )

        # Verificação residual fail-closed sobre todos os campos serializados (UTF-8 -> NFC -> JCS).
        residual_check = canonical_json_text(out)
        if detect_raw_pii_markers(residual_check):
            raise ValueError(
                f"Falha fechada: PII residual detectado após anonimização em {policy.activity_id!r}"
            )

        out["retention_status"] = "anonymized"
        out["anonymized_at"] = swept_at_iso
        out["pii_commitment"] = sha256_hex(
            canonical_json_bytes(
                {
                    "domain": "LGPD_M6_RETENTION_ANONYMIZED",
                    "activity_id": policy.activity_id,
                    "policy_sha256": self.policy_sha256,
                    "salt": self._anonymization_salt,
                    "anonymized_at": swept_at_iso,
                    "sanitized_sha256": sha256_hex(residual_check.encode("utf-8")),
                }
            )
        )
        return out

    def _crypto_shred_record(
        self,
        record: Mapping[str, Any],
        *,
        policy: RetentionPolicy,
        created_dt: datetime,
        swept_at_iso: str,
    ) -> dict[str, Any]:
        record_id = record.get("record_id")
        tombstone: dict[str, Any] = {
            "activity_id": policy.activity_id,
            "created_at": _format_utc_iso(created_dt),
            "retention_status": "crypto_shredded",
            "shredded_at": swept_at_iso,
            "shred_commitment": sha256_hex(
                canonical_json_bytes(
                    {
                        "domain": "LGPD_M6_CRYPTO_SHRED",
                        "activity_id": policy.activity_id,
                        "record_id": "" if record_id is None else str(record_id),
                        "shredded_at": swept_at_iso,
                        "policy_sha256": self.policy_sha256,
                    }
                )
            ),
        }
        if record_id is not None:
            tombstone["record_id"] = record_id
        return tombstone

    def _build_report(
        self,
        *,
        evaluated_count: int,
        retained_count: int,
        anonymized_count: int,
        purged_count: int,
        crypto_shredded_count: int,
        swept_at_iso: str,
    ) -> RetentionSweepReport:
        report_body: dict[str, Any] = {
            "evaluated_count": evaluated_count,
            "retained_count": retained_count,
            "anonymized_count": anonymized_count,
            "purged_count": purged_count,
            "crypto_shredded_count": crypto_shredded_count,
            "policy_sha256": self.policy_sha256,
            "swept_at": swept_at_iso,
        }
        return RetentionSweepReport(
            evaluated_count=evaluated_count,
            retained_count=retained_count,
            anonymized_count=anonymized_count,
            purged_count=purged_count,
            crypto_shredded_count=crypto_shredded_count,
            policy_sha256=self.policy_sha256,
            swept_at=swept_at_iso,
            report_sha256=_canonical_sha256_hex(report_body),
        )

    def _evaluate_record(
        self,
        record: Mapping[str, Any],
        *,
        now_dt: datetime,
        swept_at_iso: str,
    ) -> tuple[str, dict[str, Any] | None]:
        if not isinstance(record, Mapping):
            raise ValueError("Cada registro avaliado deve ser um mapeamento (dict)")
        activity_id = record.get("activity_id")
        if not isinstance(activity_id, str) or activity_id not in self.policies:
            raise ValueError(
                f"activity_id ausente ou não registrado na política LGPD: {activity_id!r}"
            )
        policy = self.policies[activity_id]
        created_dt = _parse_utc_timestamp(record.get("created_at"), field_name="created_at")
        expires_at = created_dt + timedelta(days=policy.retention_days)

        if now_dt < expires_at:
            return "retained", copy.deepcopy(dict(record))

        if policy.disposal_action == "anonymize":
            return (
                "anonymized",
                self._anonymize_record(
                    record,
                    policy=policy,
                    now_dt=now_dt,
                    swept_at_iso=swept_at_iso,
                ),
            )
        if policy.disposal_action == "purge":
            return "purged", None
        if policy.disposal_action == "crypto_shred":
            return (
                "crypto_shredded",
                self._crypto_shred_record(
                    record,
                    policy=policy,
                    created_dt=created_dt,
                    swept_at_iso=swept_at_iso,
                ),
            )
        raise ValueError(f"disposal_action não suportada: {policy.disposal_action!r}")

    def sweep(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        now: datetime | int | float | str | None = None,
    ) -> tuple[list[dict[str, Any]], RetentionSweepReport]:
        """Executa a varredura de retenção LGPD e emite recibo estruturado."""
        now_dt = datetime.now(UTC) if now is None else _parse_utc_timestamp(now, field_name="now")
        swept_at_iso = _format_utc_iso(now_dt)

        output_records: list[dict[str, Any]] = []
        last_report: RetentionSweepReport | None = None
        for batch in self.sweep_batches(records, batch_size=DEFAULT_SWEEP_BATCH_SIZE, now=now_dt):
            output_records.extend(batch.records)
            last_report = batch.cumulative_report

        if last_report is None:
            last_report = self._build_report(
                evaluated_count=0,
                retained_count=0,
                anonymized_count=0,
                purged_count=0,
                crypto_shredded_count=0,
                swept_at_iso=swept_at_iso,
            )
        return output_records, last_report

    def sweep_batches(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        batch_size: int = DEFAULT_SWEEP_BATCH_SIZE,
        now: datetime | int | float | str | None = None,
    ) -> Iterator[RetentionSweepBatch]:
        """Executa a varredura de retenção LGPD em streaming, emitindo lotes incrementais."""
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
            raise ValueError(f"batch_size deve ser inteiro >= 1, recebido: {batch_size!r}")

        now_dt = datetime.now(UTC) if now is None else _parse_utc_timestamp(now, field_name="now")
        swept_at_iso = _format_utc_iso(now_dt)

        total_evaluated = 0
        total_retained = 0
        total_anonymized = 0
        total_purged = 0
        total_crypto_shredded = 0

        batch_index = 0
        batch_records: list[dict[str, Any]] = []
        batch_evaluated = 0
        batch_retained = 0
        batch_anonymized = 0
        batch_purged = 0
        batch_crypto_shredded = 0

        for record in records:
            outcome, resulting = self._evaluate_record(
                record,
                now_dt=now_dt,
                swept_at_iso=swept_at_iso,
            )
            batch_evaluated += 1
            total_evaluated += 1

            if outcome == "retained":
                assert resulting is not None
                batch_records.append(resulting)
                batch_retained += 1
                total_retained += 1
            elif outcome == "anonymized":
                assert resulting is not None
                batch_records.append(resulting)
                batch_anonymized += 1
                total_anonymized += 1
            elif outcome == "purged":
                batch_purged += 1
                total_purged += 1
            elif outcome == "crypto_shredded":
                assert resulting is not None
                batch_records.append(resulting)
                batch_crypto_shredded += 1
                total_crypto_shredded += 1

            if batch_evaluated >= batch_size:
                yield RetentionSweepBatch(
                    batch_index=batch_index,
                    records=batch_records,
                    evaluated_count=batch_evaluated,
                    retained_count=batch_retained,
                    anonymized_count=batch_anonymized,
                    purged_count=batch_purged,
                    crypto_shredded_count=batch_crypto_shredded,
                    cumulative_report=self._build_report(
                        evaluated_count=total_evaluated,
                        retained_count=total_retained,
                        anonymized_count=total_anonymized,
                        purged_count=total_purged,
                        crypto_shredded_count=total_crypto_shredded,
                        swept_at_iso=swept_at_iso,
                    ),
                )
                batch_index += 1
                batch_records = []
                batch_evaluated = 0
                batch_retained = 0
                batch_anonymized = 0
                batch_purged = 0
                batch_crypto_shredded = 0

        if batch_evaluated > 0:
            yield RetentionSweepBatch(
                batch_index=batch_index,
                records=batch_records,
                evaluated_count=batch_evaluated,
                retained_count=batch_retained,
                anonymized_count=batch_anonymized,
                purged_count=batch_purged,
                crypto_shredded_count=batch_crypto_shredded,
                cumulative_report=self._build_report(
                    evaluated_count=total_evaluated,
                    retained_count=total_retained,
                    anonymized_count=total_anonymized,
                    purged_count=total_purged,
                    crypto_shredded_count=total_crypto_shredded,
                    swept_at_iso=swept_at_iso,
                ),
            )


def execute_retention_sweep(
    records: Iterable[Mapping[str, Any]],
    *,
    registry_path: Path | None = None,
    now: datetime | int | float | str | None = None,
    anonymization_salt: str = "lgpd-m6-retention-v1",
) -> tuple[list[dict[str, Any]], RetentionSweepReport]:
    """Carrega o registro LGPD canônico e executa a varredura de retenção."""
    engine = RetentionEngine.from_registry(
        registry_path=registry_path,
        anonymization_salt=anonymization_salt,
    )
    return engine.sweep(records, now=now)


def iter_retention_sweep_batches(
    records: Iterable[Mapping[str, Any]],
    *,
    batch_size: int = DEFAULT_SWEEP_BATCH_SIZE,
    registry_path: Path | None = None,
    now: datetime | int | float | str | None = None,
    anonymization_salt: str = "lgpd-m6-retention-v1",
) -> Iterator[RetentionSweepBatch]:
    """Carrega o registro LGPD canônico e itera lotes incrementais de varredura de retenção."""
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
        raise ValueError(f"batch_size deve ser inteiro >= 1, recebido: {batch_size!r}")
    engine = RetentionEngine.from_registry(
        registry_path=registry_path,
        anonymization_salt=anonymization_salt,
    )
    return engine.sweep_batches(records, batch_size=batch_size, now=now)
