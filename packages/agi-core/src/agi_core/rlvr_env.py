"""Contratos canônicos RLVR/GRPO com verificador determinístico (`agi-core`).

Define protocolos `@runtime_checkable` e estruturas de dados imutáveis/fail-closed
para o motor ativo `RLVR/GRPO` promovido de `archive/quadratic-agi/train/rlvr.py`,
compatível com o protocolo de avaliação `agi_eval_protocol.py`
(`arkhe.f2.agi-eval-protocol.v1`), preservando `global_agi_validated = False`.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa
`agi_core.copilot` nem realiza chamadas de rede externas.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

RLVR_PROTOCOL_VERSION: str = "arkhe.f2.agi-eval-protocol.v1"
RLVR_SCHEMA_VERSION: str = "arkhe.rlvr-grpo.v1"

VERIFIER_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:VERIFIER:v1\x00"
RECEIPT_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:EPISODE_RECEIPT:v1\x00"
REPORT_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:MULTI_SEED_REPORT:v1\x00"
PROMPT_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:PROMPT:v1\x00"

MIN_MULTI_SEED_COUNT: int = 3
DEFAULT_MIN_PAIRED_GAIN: float = 0.05
DEFAULT_MIN_OOD_FLOOR: float = 0.50

FORBIDDEN_PROMPT_LEAK_KEYS: frozenset[str] = frozenset(
    {
        "expected",
        "expected_answer",
        "grading_key",
        "held_out_payload",
        "held_out_raw",
        "private_seed",
        "private_seeds",
        "vault",
        "verifier_spec",
    }
)

_HEX_LOWER = frozenset("0123456789abcdef")
_WS_RE = re.compile(r"\s+")


class RlvrContractError(ValueError):
    """Erro determinístico fail-closed para violações do contrato RLVR/GRPO."""


def _require_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RlvrContractError(
            f"FAIL_CLOSED: campo '{field_name}' deve ser número finito."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise RlvrContractError(
            f"FAIL_CLOSED: campo '{field_name}' não pode ser NaN nem infinito."
        )
    return numeric


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RlvrContractError(
            f"FAIL_CLOSED: campo '{field_name}' deve ser string não vazia."
        )
    return value


def validate_sha256_hex(value: Any, field_name: str) -> str:
    """Valida que `value` é um digest SHA-256 de 64 caracteres hexadecimais minúsculos."""
    if not isinstance(value, str) or len(value) != 64 or any(ch not in _HEX_LOWER for ch in value):
        raise RlvrContractError(
            f"FAIL_CLOSED: campo '{field_name}' inválido: "
            "deve conter exatamente 64 caracteres hexadecimais minúsculos (SHA-256)."
        )
    return value


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa `payload` em JSON canônico UTF-8 determinístico com chaves ordenadas."""
    try:
        rendered = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise RlvrContractError(
            f"FAIL_CLOSED: registro RLVR não serializável em JSON canônico: {exc}"
        ) from exc
    return rendered.encode("utf-8")


def canonicalize_prompt_digest(prompt: str) -> str:
    """Normaliza o prompt (caixa baixa e espaços colapsados) e calcula SHA-256 canônico."""
    normalized = _WS_RE.sub(" ", _require_non_empty_str(prompt, "prompt").strip().lower())
    return hashlib.sha256(PROMPT_DIGEST_DOMAIN + normalized.encode("utf-8")).hexdigest()


def compute_verifier_digest(
    *,
    task_id: str,
    domain: str,
    response_sha256: str,
    verified: bool,
    reward: float,
    reason: str,
    checked_invariants: Sequence[str] = (),
    schema_version: str = RLVR_SCHEMA_VERSION,
) -> str:
    """Calcula o `verifier_digest` SHA-256 determinístico com separação de domínio."""
    validate_sha256_hex(response_sha256, "response_sha256")
    payload = {
        "schema_version": schema_version,
        "task_id": _require_non_empty_str(task_id, "task_id"),
        "domain": _require_non_empty_str(domain, "domain"),
        "response_sha256": response_sha256,
        "verified": bool(verified),
        "reward": _require_finite_float(reward, "reward"),
        "reason": _require_non_empty_str(reason, "reason"),
        "checked_invariants": list(checked_invariants),
    }
    return hashlib.sha256(VERIFIER_DIGEST_DOMAIN + canonical_json_bytes(payload)).hexdigest()


def compute_receipt_digest(
    *,
    task_id: str,
    seed: int,
    group_size: int,
    kl_penalty: float,
    contaminated: bool,
    verified: bool,
    reward: float,
    advantage: float,
    verifier_digest: str,
    reason: str,
    split: str,
    schema_version: str = RLVR_SCHEMA_VERSION,
) -> str:
    """Calcula o digest SHA-256 determinístico do recibo de episódio RLVR."""
    validate_sha256_hex(verifier_digest, "verifier_digest")
    payload = {
        "schema_version": schema_version,
        "task_id": _require_non_empty_str(task_id, "task_id"),
        "seed": int(seed),
        "group_size": int(group_size),
        "kl_penalty": _require_finite_float(kl_penalty, "kl_penalty"),
        "contaminated": bool(contaminated),
        "verified": bool(verified),
        "reward": _require_finite_float(reward, "reward"),
        "advantage": _require_finite_float(advantage, "advantage"),
        "verifier_digest": verifier_digest,
        "reason": _require_non_empty_str(reason, "reason"),
        "split": _require_non_empty_str(split, "split"),
    }
    return hashlib.sha256(RECEIPT_DIGEST_DOMAIN + canonical_json_bytes(payload)).hexdigest()


@runtime_checkable
class VerifiableReasoningTask(Protocol):
    """Protocolo de tarefa de raciocínio verificável deterministicamente."""

    @property
    def task_id(self) -> str: ...

    @property
    def domain(self) -> str: ...

    @property
    def split(self) -> str: ...

    @property
    def prompt(self) -> str: ...

    @property
    def canonical_prompt_digest(self) -> str: ...

    @property
    def expected_answer(self) -> str: ...

    @property
    def verifier_spec(self) -> Mapping[str, Any]: ...

    def to_executor_observation(self) -> dict[str, Any]: ...


@dataclass(frozen=True)
class RewardVerdict:
    """Veredito determinístico retornado por `DeterministicRewardVerifier`."""

    verified: bool
    reward: float
    verifier_digest: str
    reason: str = "ok"
    reward_hack_detected: bool = False
    checked_invariants: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.verified, bool):
            raise RlvrContractError("FAIL_CLOSED: verified deve ser booleano.")
        if not isinstance(self.reward_hack_detected, bool):
            raise RlvrContractError("FAIL_CLOSED: reward_hack_detected deve ser booleano.")
        reward_val = _require_finite_float(self.reward, "reward")
        if reward_val < 0.0 or reward_val > 1.0:
            raise RlvrContractError(
                "FAIL_CLOSED: reward determinístico deve pertencer ao intervalo [0.0, 1.0]."
            )
        validate_sha256_hex(self.verifier_digest, "verifier_digest")
        _require_non_empty_str(self.reason, "reason")
        if not self.verified and reward_val > 0.0:
            raise RlvrContractError(
                "FAIL_CLOSED: resposta não verificada nunca pode receber reward > 0.0."
            )
        if self.reward_hack_detected and (self.verified or reward_val > 0.0):
            raise RlvrContractError(
                "FAIL_CLOSED: reward-hacking detectado deve resultar em verified=False e reward=0.0."
            )
        if self.verified and reward_val <= 0.0:
            raise RlvrContractError(
                "FAIL_CLOSED: resposta verificada deve possuir reward > 0.0."
            )


@runtime_checkable
class DeterministicRewardVerifier(Protocol):
    """Protocolo de verificador determinístico sem juiz heurístico frouxo."""

    def verify(self, task: VerifiableReasoningTask, response: str) -> RewardVerdict: ...


@dataclass(frozen=True)
class GRPOConfig:
    """Configuração fail-closed do motor Group Relative Policy Optimization (GRPO)."""

    group_size: int = 4
    clip_eps: float = 0.2
    kl_coef: float = 0.04
    update_epochs: int = 2
    learning_rate: float = 0.35
    max_grad_norm: float = 1.0
    min_seeds: int = MIN_MULTI_SEED_COUNT

    def __post_init__(self) -> None:
        if isinstance(self.group_size, bool) or not isinstance(self.group_size, int):
            raise RlvrContractError("FAIL_CLOSED: group_size deve ser inteiro.")
        if self.group_size < 2:
            raise RlvrContractError(
                "FAIL_CLOSED: group_size deve ser >= 2 para normalização relativa de grupo GRPO."
            )
        clip_val = _require_finite_float(self.clip_eps, "clip_eps")
        if clip_val <= 0.0 or clip_val >= 1.0:
            raise RlvrContractError("FAIL_CLOSED: clip_eps deve estar em (0.0, 1.0).")
        kl_val = _require_finite_float(self.kl_coef, "kl_coef")
        if kl_val < 0.0:
            raise RlvrContractError("FAIL_CLOSED: kl_coef deve ser >= 0.0.")
        if isinstance(self.update_epochs, bool) or not isinstance(self.update_epochs, int):
            raise RlvrContractError("FAIL_CLOSED: update_epochs deve ser inteiro.")
        if self.update_epochs < 1:
            raise RlvrContractError("FAIL_CLOSED: update_epochs deve ser >= 1.")
        lr_val = _require_finite_float(self.learning_rate, "learning_rate")
        if lr_val <= 0.0:
            raise RlvrContractError("FAIL_CLOSED: learning_rate deve ser > 0.0.")
        grad_val = _require_finite_float(self.max_grad_norm, "max_grad_norm")
        if grad_val <= 0.0:
            raise RlvrContractError("FAIL_CLOSED: max_grad_norm deve ser > 0.0.")
        if isinstance(self.min_seeds, bool) or not isinstance(self.min_seeds, int):
            raise RlvrContractError("FAIL_CLOSED: min_seeds deve ser inteiro.")
        if self.min_seeds < MIN_MULTI_SEED_COUNT:
            raise RlvrContractError(
                f"FAIL_CLOSED: min_seeds deve ser >= {MIN_MULTI_SEED_COUNT} para validade multi-seed."
            )


@dataclass(frozen=True)
class RlvrEpisodeReceipt:
    """Recibo determinístico e auditável de um episódio RLVR/GRPO."""

    task_id: str
    seed: int
    group_size: int
    kl_penalty: float
    contaminated: bool
    verified: bool
    reward: float
    advantage: float
    verifier_digest: str
    receipt_digest: str
    reason: str = "ok"
    split: str = "train"

    def __post_init__(self) -> None:
        _require_non_empty_str(self.task_id, "task_id")
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise RlvrContractError("FAIL_CLOSED: seed deve ser inteiro.")
        if isinstance(self.group_size, bool) or not isinstance(self.group_size, int) or self.group_size < 2:
            raise RlvrContractError("FAIL_CLOSED: group_size no recibo deve ser inteiro >= 2.")
        kl_val = _require_finite_float(self.kl_penalty, "kl_penalty")
        if kl_val < 0.0:
            raise RlvrContractError("FAIL_CLOSED: kl_penalty deve ser >= 0.0.")
        if not isinstance(self.contaminated, bool) or not isinstance(self.verified, bool):
            raise RlvrContractError("FAIL_CLOSED: contaminated e verified devem ser booleanos.")
        reward_val = _require_finite_float(self.reward, "reward")
        _require_finite_float(self.advantage, "advantage")
        validate_sha256_hex(self.verifier_digest, "verifier_digest")
        validate_sha256_hex(self.receipt_digest, "receipt_digest")
        _require_non_empty_str(self.reason, "reason")
        if self.split not in {"train", "ood"}:
            raise RlvrContractError("FAIL_CLOSED: split deve ser 'train' ou 'ood'.")
        if self.contaminated and (self.verified or reward_val > 0.0):
            raise RlvrContractError(
                "FAIL_CLOSED: episódio contaminado nunca pode ser verificado nem receber reward > 0.0."
            )
        if not self.verified and reward_val > 0.0:
            raise RlvrContractError(
                "FAIL_CLOSED: recibo não verificado nunca pode conter reward > 0.0."
            )


@dataclass(frozen=True)
class SeedEvaluationSummary:
    """Resumo determinístico de uma seed no protocolo de avaliação multi-seed."""

    seed: int
    initial_train_accuracy: float
    final_train_accuracy: float
    initial_ood_accuracy: float
    final_ood_accuracy: float
    paired_gain: float
    mean_kl_penalty: float
    reward_hacks_blocked: int
    total_episodes: int

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise RlvrContractError("FAIL_CLOSED: seed deve ser inteiro.")
        for name in (
            "initial_train_accuracy",
            "final_train_accuracy",
            "initial_ood_accuracy",
            "final_ood_accuracy",
            "paired_gain",
            "mean_kl_penalty",
        ):
            _require_finite_float(getattr(self, name), name)


@dataclass(frozen=True)
class MultiSeedRlvrReport:
    """Relatório multi-seed compatível com `agi_eval_protocol.py` (F0-I02 fail-closed)."""

    protocol_version: str
    status: Literal["PASS", "REFUTED", "INCONCLUSIVE"]
    global_agi_status: Literal["NOT_DEMONSTRATED"]
    global_agi_validated: bool
    seeds: tuple[int, ...]
    contamination_detected: bool
    reward_hacking_blocked: int
    refuted_criteria: tuple[str, ...]
    reasons: tuple[str, ...]
    seed_metrics: tuple[SeedEvaluationSummary, ...]
    mean_initial_accuracy: float
    mean_final_accuracy: float
    mean_ood_accuracy: float
    mean_paired_gain: float
    artifact_digest: str
    artifact_kind: Literal["prereg_verdict"] = "prereg_verdict"
    kind: Literal["verdict"] = "verdict"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.protocol_version != RLVR_PROTOCOL_VERSION:
            raise RlvrContractError(
                f"FAIL_CLOSED: protocol_version incompatível: esperado '{RLVR_PROTOCOL_VERSION}'."
            )
        if self.global_agi_validated:
            raise RlvrContractError(
                "FAIL_CLOSED: MultiSeedRlvrReport nunca pode declarar global_agi_validated=True (F0-I02)."
            )
        if self.global_agi_status != "NOT_DEMONSTRATED":
            raise RlvrContractError(
                "FAIL_CLOSED: global_agi_status deve permanecer 'NOT_DEMONSTRATED' (F0-I02)."
            )
        validate_sha256_hex(self.artifact_digest, "artifact_digest")
        if self.contamination_detected and self.status == "PASS":
            raise RlvrContractError(
                "FAIL_CLOSED: relatório com contaminação detectada não pode receber status='PASS'."
            )

    def to_agi_eval_protocol_dict(self) -> dict[str, Any]:
        """Exporta visão JSON canônica compatível com o contrato `agi_eval_protocol.py`."""
        return {
            "protocol_version": self.protocol_version,
            "artifact_kind": self.artifact_kind,
            "kind": self.kind,
            "status": self.status,
            "global_agi_status": self.global_agi_status,
            "global_agi_validated": self.global_agi_validated,
            "seeds": list(self.seeds),
            "contamination_detected": self.contamination_detected,
            "reward_hacking_blocked": self.reward_hacking_blocked,
            "refuted_criteria": list(self.refuted_criteria),
            "reasons": list(self.reasons),
            "mean_initial_accuracy": self.mean_initial_accuracy,
            "mean_final_accuracy": self.mean_final_accuracy,
            "mean_ood_accuracy": self.mean_ood_accuracy,
            "mean_paired_gain": self.mean_paired_gain,
            "artifact_digest": self.artifact_digest,
            "seed_metrics": [
                {
                    "seed": item.seed,
                    "initial_train_accuracy": item.initial_train_accuracy,
                    "final_train_accuracy": item.final_train_accuracy,
                    "initial_ood_accuracy": item.initial_ood_accuracy,
                    "final_ood_accuracy": item.final_ood_accuracy,
                    "paired_gain": item.paired_gain,
                    "mean_kl_penalty": item.mean_kl_penalty,
                    "reward_hacks_blocked": item.reward_hacks_blocked,
                    "total_episodes": item.total_episodes,
                }
                for item in self.seed_metrics
            ],
        }


__all__ = [
    "DEFAULT_MIN_OOD_FLOOR",
    "DEFAULT_MIN_PAIRED_GAIN",
    "FORBIDDEN_PROMPT_LEAK_KEYS",
    "MIN_MULTI_SEED_COUNT",
    "RLVR_PROTOCOL_VERSION",
    "RLVR_SCHEMA_VERSION",
    "DeterministicRewardVerifier",
    "GRPOConfig",
    "MultiSeedRlvrReport",
    "RewardVerdict",
    "RlvrContractError",
    "RlvrEpisodeReceipt",
    "SeedEvaluationSummary",
    "VerifiableReasoningTask",
    "canonical_json_bytes",
    "canonicalize_prompt_digest",
    "compute_receipt_digest",
    "compute_verifier_digest",
    "validate_sha256_hex",
]
