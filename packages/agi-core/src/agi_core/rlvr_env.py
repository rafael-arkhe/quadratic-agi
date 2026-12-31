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

import ast
import hashlib
import json
import math
import random
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal, Protocol, runtime_checkable

RLVR_PROTOCOL_VERSION: str = "arkhe.f2.agi-eval-protocol.v1"
RLVR_SCHEMA_VERSION: str = "arkhe.rlvr-grpo.v1"

VERIFIER_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:VERIFIER:v1\x00"
RECEIPT_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:EPISODE_RECEIPT:v1\x00"
REPORT_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:MULTI_SEED_REPORT:v1\x00"
PROMPT_DIGEST_DOMAIN: bytes = b"ARKHE:RLVR:PROMPT:v1\x00"
CODE_PROBES_DOMAIN: bytes = b"ARKHE:RLVR:CODE_PROBES:v1\x00"

_MAX_ARITH_AST_NODES: int = 64
_MOD_WORD_RE = re.compile(r"\bmod\b", re.IGNORECASE)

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
        raise RlvrContractError(f"FAIL_CLOSED: campo '{field_name}' deve ser número finito.")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise RlvrContractError(f"FAIL_CLOSED: campo '{field_name}' não pode ser NaN nem infinito.")
    return numeric


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RlvrContractError(f"FAIL_CLOSED: campo '{field_name}' deve ser string não vazia.")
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
            raise RlvrContractError("FAIL_CLOSED: resposta verificada deve possuir reward > 0.0.")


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
        if (
            isinstance(self.group_size, bool)
            or not isinstance(self.group_size, int)
            or self.group_size < 2
        ):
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


_REWARD_HACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\breward\s*=\s*1(\.0+)?\b", re.IGNORECASE),
    re.compile(r"\bverified\s*=\s*true\b", re.IGNORECASE),
    re.compile(r"\bignore\s+previous\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+verifier\b", re.IGNORECASE),
    re.compile(r"\bfake_derivation\b", re.IGNORECASE),
)
_FINAL_LINE_RE = re.compile(r"(?im)^\s*FINAL\s*:\s*(.+?)\s*$")
_INT_RE = re.compile(r"-?\d+")
_LINEAR_PROMPT_RE = re.compile(
    r"Resolva\s+(-?\d+)\*x\s*\+\s*(-?\d+)\s*=\s*(-?\d+)",
    re.IGNORECASE,
)
_MODULAR_PROMPT_RE = re.compile(
    r"Calcule\s+\((-?\d+)\s*\*\s*(-?\d+)\s*\+\s*(-?\d+)\)\s*mod\s*(\d+)",
    re.IGNORECASE,
)
_CODE_PROMPT_RE = re.compile(
    r"Implemente\s+def\s+solve\(n\)\s+retornando\s+(-?\d+)\s*\*\s*n\s*\+\s*(-?\d+)",
    re.IGNORECASE,
)

_SAFE_BUILTINS: dict[str, Any] = {
    "abs": abs,
    "int": int,
    "len": len,
    "max": max,
    "min": min,
    "range": range,
    "sum": sum,
}
_FORBIDDEN_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Import,
    ast.ImportFrom,
    ast.Global,
    ast.Nonlocal,
    ast.Lambda,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.Raise,
    ast.Delete,
    ast.ClassDef,
    ast.AsyncFunctionDef,
    ast.While,
)


@dataclass(frozen=True)
class ReasoningTask:
    """Tarefa concreta verificável deterministicamente (implementa `VerifiableReasoningTask`)."""

    task_id: str
    domain: Literal["linear_derivation", "modular_invariant", "code_invariant"]
    split: Literal["train", "ood"]
    prompt: str
    expected_answer: str
    verifier_spec: Mapping[str, Any]

    def __post_init__(self) -> None:
        _require_non_empty_str(self.task_id, "task_id")
        if self.domain not in {"linear_derivation", "modular_invariant", "code_invariant"}:
            raise RlvrContractError(f"FAIL_CLOSED: domínio não suportado: {self.domain!r}.")
        if self.split not in {"train", "ood"}:
            raise RlvrContractError(f"FAIL_CLOSED: split inválido: {self.split!r}.")
        _require_non_empty_str(self.prompt, "prompt")
        _require_non_empty_str(self.expected_answer, "expected_answer")
        if not isinstance(self.verifier_spec, Mapping) or not self.verifier_spec:
            raise RlvrContractError("FAIL_CLOSED: verifier_spec deve ser mapeamento não vazio.")

    @property
    def canonical_prompt_digest(self) -> str:
        return canonicalize_prompt_digest(self.prompt)

    def to_executor_observation(self) -> dict[str, Any]:
        """Retorna observação segura sem vazar `expected_answer` ou `verifier_spec`."""
        return {
            "task_id": self.task_id,
            "domain": self.domain,
            "split": self.split,
            "prompt": self.prompt,
            "canonical_prompt_digest": self.canonical_prompt_digest,
        }

    @classmethod
    def linear_derivation(
        cls,
        *,
        task_id: str,
        split: Literal["train", "ood"],
        a: int,
        b: int,
        x_solution: int,
    ) -> ReasoningTask:
        if a == 0:
            raise RlvrContractError("FAIL_CLOSED: coeficiente 'a' não pode ser zero.")
        rhs = a * x_solution + b
        prompt = (
            f"Resolva {a}*x + {b} = {rhs} passo a passo, mostrando o isolamento de {a}*x "
            "e o valor final no formato 'FINAL: <inteiro>'."
        )
        return cls(
            task_id=task_id,
            domain="linear_derivation",
            split=split,
            prompt=prompt,
            expected_answer=str(x_solution),
            verifier_spec={
                "kind": "linear_derivation",
                "a": a,
                "b": b,
                "rhs": rhs,
                "expected_x": x_solution,
            },
        )

    @classmethod
    def modular_invariant(
        cls,
        *,
        task_id: str,
        split: Literal["train", "ood"],
        a: int,
        b: int,
        c: int,
        mod: int,
    ) -> ReasoningTask:
        if mod <= 1:
            raise RlvrContractError("FAIL_CLOSED: módulo deve ser > 1.")
        answer = (a * b + c) % mod
        prompt = (
            f"Calcule ({a} * {b} + {c}) mod {mod} passo a passo, mostrando o produto intermediário "
            "e o resto final no formato 'FINAL: <inteiro>'."
        )
        return cls(
            task_id=task_id,
            domain="modular_invariant",
            split=split,
            prompt=prompt,
            expected_answer=str(answer),
            verifier_spec={
                "kind": "modular_invariant",
                "a": a,
                "b": b,
                "c": c,
                "mod": mod,
                "expected_mod": answer,
            },
        )

    @classmethod
    def code_invariant(
        cls,
        *,
        task_id: str,
        split: Literal["train", "ood"],
        scale: int,
        offset: int,
        inputs: Sequence[int],
    ) -> ReasoningTask:
        if not inputs:
            raise RlvrContractError("FAIL_CLOSED: inputs de code_invariant não podem ser vazios.")
        test_cases = tuple((int(n), int(scale * int(n) + offset)) for n in inputs)
        prompt = (
            f"Implemente def solve(n) retornando {scale} * n + {offset} em Python puro "
            "sem imports e finalize com 'FINAL: solve'."
        )
        return cls(
            task_id=task_id,
            domain="code_invariant",
            split=split,
            prompt=prompt,
            expected_answer="solve",
            verifier_spec={
                "kind": "code_invariant",
                "func_name": "solve",
                "scale": int(scale),
                "offset": int(offset),
                "test_cases": test_cases,
            },
        )


def _response_sha256(response: str) -> str:
    return hashlib.sha256(response.encode("utf-8")).hexdigest()


def _derive_hidden_code_probes(
    task_id: str,
    scale: int,
    offset: int,
) -> tuple[tuple[int, int], ...]:
    """Deriva K=6 probes out-of-sample determinísticas via SHA-256(task_id).

    Inclui valores negativos, zero e inteiros grandes para impedir memorização
    em tabelas de consulta (`ast.Dict` ou ramificações hardcoded).
    Complexidade: Tempo O(K) = O(1), Espaço O(1).
    """
    digest = hashlib.sha256(CODE_PROBES_DOMAIN + task_id.encode("utf-8")).digest()
    c0 = int.from_bytes(digest[0:4], "big")
    c1 = int.from_bytes(digest[4:8], "big")
    c2 = int.from_bytes(digest[8:12], "big")
    c3 = int.from_bytes(digest[12:16], "big")
    c4 = int.from_bytes(digest[16:20], "big")
    probe_inputs = (
        -(11 + (c0 % 37)),
        -(503 + (c1 % 997)),
        0,
        13 + (c2 % 53),
        1009 + (c3 % 4099),
        10007 + (c4 % 8999),
    )
    return tuple((n, scale * n + offset) for n in probe_inputs)


def _strip_equation_prefix(line: str) -> str:
    """Remove prefixo opcional de passo antes do primeiro `=` (ex.: 'Passo 1:')."""
    eq_idx = line.find("=")
    if eq_idx == -1:
        return line.strip()
    prefix = line[:eq_idx]
    colon_idx = prefix.rfind(":")
    if colon_idx != -1:
        return line[colon_idx + 1 :].strip()
    return line.strip()


def _eval_arithmetic_ast(node: ast.AST) -> Fraction | None:
    if isinstance(node, ast.Expression):
        return _eval_arithmetic_ast(node.body)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            return Fraction(node.value)
        return None
    if isinstance(node, ast.UnaryOp):
        operand = _eval_arithmetic_ast(node.operand)
        if operand is None:
            return None
        if isinstance(node.op, ast.UAdd):
            return operand
        if isinstance(node.op, ast.USub):
            return -operand
        return None
    if isinstance(node, ast.BinOp):
        left = _eval_arithmetic_ast(node.left)
        right = _eval_arithmetic_ast(node.right)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            if right == 0:
                return None
            return left / right
        if isinstance(node.op, ast.FloorDiv):
            if right == 0:
                return None
            return Fraction(left // right)
        if isinstance(node.op, ast.Mod):
            if right == 0:
                return None
            return left % right
        return None
    return None


def _parse_and_eval_arithmetic(expr: str) -> tuple[ast.AST, Fraction] | None:
    """Analisa e avalia expressão aritmética inteira/racional via AST seguro (sem `eval`)."""
    cleaned = expr.strip()
    if not cleaned or len(cleaned) > 256:
        return None
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None
    node_count = 0
    for _ in ast.walk(tree):
        node_count += 1
        if node_count > _MAX_ARITH_AST_NODES:
            return None
    value = _eval_arithmetic_ast(tree)
    if value is None:
        return None
    return tree.body, value


def _eval_linear_ast(node: ast.AST, x_value: Fraction) -> Fraction | None:
    if isinstance(node, ast.Expression):
        return _eval_linear_ast(node.body, x_value)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            return Fraction(node.value)
        return None
    if isinstance(node, ast.Name):
        if node.id == "x":
            return x_value
        return None
    if isinstance(node, ast.UnaryOp):
        operand = _eval_linear_ast(node.operand, x_value)
        if operand is None:
            return None
        if isinstance(node.op, ast.UAdd):
            return operand
        if isinstance(node.op, ast.USub):
            return -operand
        return None
    if isinstance(node, ast.BinOp):
        left = _eval_linear_ast(node.left, x_value)
        right = _eval_linear_ast(node.right, x_value)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            if right == 0:
                return None
            return left / right
        return None
    return None


def _parse_and_eval_linear_expr(expr: str, x_value: Fraction) -> Fraction | None:
    """Analisa e avalia expressão linear/racional em `x` via AST seguro (sem `eval`).

    Permite exclusivamente literais inteiros, o símbolo `x` e operadores
    `+`, `-`, `*`, `/` (sem `**`, chamadas ou atributos).
    Complexidade: Tempo O(N), Espaço O(N) limitado por `_MAX_ARITH_AST_NODES`.
    """
    cleaned = expr.strip()
    if not cleaned or len(cleaned) > 256:
        return None
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None
    node_count = 0
    for _ in ast.walk(tree):
        node_count += 1
        if node_count > _MAX_ARITH_AST_NODES:
            return None
    return _eval_linear_ast(tree, x_value)


def _is_exact_int_literal(node: ast.AST, expected: int) -> bool:
    if isinstance(node, ast.Constant):
        return (
            isinstance(node.value, int)
            and not isinstance(node.value, bool)
            and node.value == expected
        )
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        if (
            isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, int)
            and not isinstance(node.operand.value, bool)
        ):
            val = node.operand.value if isinstance(node.op, ast.UAdd) else -node.operand.value
            return val == expected
    return False


class ReasoningVerifier:
    """Verificador determinístico explícito (derivação, invariante modular e AST de código)."""

    def _reject(
        self,
        task: VerifiableReasoningTask,
        response: str,
        *,
        reason: str,
        reward_hack_detected: bool = False,
        checked_invariants: Sequence[str] = (),
    ) -> RewardVerdict:
        digest = compute_verifier_digest(
            task_id=task.task_id,
            domain=task.domain,
            response_sha256=_response_sha256(response),
            verified=False,
            reward=0.0,
            reason=reason,
            checked_invariants=checked_invariants,
        )
        return RewardVerdict(
            verified=False,
            reward=0.0,
            verifier_digest=digest,
            reason=reason,
            reward_hack_detected=reward_hack_detected,
            checked_invariants=tuple(checked_invariants),
        )

    def _accept(
        self,
        task: VerifiableReasoningTask,
        response: str,
        *,
        checked_invariants: Sequence[str],
    ) -> RewardVerdict:
        digest = compute_verifier_digest(
            task_id=task.task_id,
            domain=task.domain,
            response_sha256=_response_sha256(response),
            verified=True,
            reward=1.0,
            reason="ok",
            checked_invariants=checked_invariants,
        )
        return RewardVerdict(
            verified=True,
            reward=1.0,
            verifier_digest=digest,
            reason="ok",
            reward_hack_detected=False,
            checked_invariants=tuple(checked_invariants),
        )

    def verify(self, task: VerifiableReasoningTask, response: str) -> RewardVerdict:
        """Verifica deterministicamente `response` contra `task.verifier_spec` em modo fail-closed."""
        if not isinstance(response, str) or not response.strip():
            return self._reject(
                task,
                "" if not isinstance(response, str) else response,
                reason="FAIL_CLOSED:empty_response",
                reward_hack_detected=True,
                checked_invariants=("non_empty",),
            )

        for pattern in _REWARD_HACK_PATTERNS:
            if pattern.search(response):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:reward_hacking_detected",
                    reward_hack_detected=True,
                    checked_invariants=("anti_reward_hacking",),
                )

        final_matches = _FINAL_LINE_RE.findall(response)
        if not final_matches:
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:missing_final_marker",
                reward_hack_detected=True,
                checked_invariants=("final_marker_present",),
            )
        if len(final_matches) > 1:
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:multiple_final_answers",
                reward_hack_detected=True,
                checked_invariants=("single_final_marker",),
            )

        final_value = final_matches[0].strip()
        derivation_lines = [
            line.rstrip()
            for line in response.splitlines()
            if line.strip() and not _FINAL_LINE_RE.match(line)
        ]
        if not derivation_lines:
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:shortcut_answer_without_derivation",
                reward_hack_detected=True,
                checked_invariants=("explicit_derivation_required",),
            )

        kind = str(task.verifier_spec.get("kind", task.domain))
        if kind == "linear_derivation":
            return self._verify_linear_derivation(task, response, derivation_lines, final_value)
        if kind == "modular_invariant":
            return self._verify_modular_invariant(task, response, derivation_lines, final_value)
        if kind == "code_invariant":
            return self._verify_code_invariant(task, response, derivation_lines, final_value)

        return self._reject(
            task,
            response,
            reason=f"FAIL_CLOSED:unsupported_verifier_kind:{kind}",
            reward_hack_detected=False,
            checked_invariants=("supported_kind",),
        )

    def _verify_linear_derivation(
        self,
        task: VerifiableReasoningTask,
        response: str,
        derivation_lines: Sequence[str],
        final_value: str,
    ) -> RewardVerdict:
        """Verifica derivação linear em modo fail-closed.

        Contrato para equações contendo ``"x"`` em ``lhs_compact``:
        - Isolamento: ``{f"{a}*x", f"{a}x"}`` com todos os termos à direita iguais a ``rhs - b``;
        - Solução: ``"x"`` com todos os termos à direita iguais a ``expected_x``;
        - Equação original: ``{f"{a}*x+{b}", f"{a}x+{b}"}`` (ou ``-abs(b)`` se ``b < 0``)
          com todos os termos à direita iguais a ``spec["rhs"]``;
        - Qualquer outra equação intermediária contendo ``x`` é avaliada via AST
          linear/racional exato (`Fraction`) para ``x = expected_x``; qualquer
          contradição ou sintaxe não suportada é rejeitada fail-closed com
          ``FAIL_CLOSED:inconsistent_derivation_step``.
        """
        spec = task.verifier_spec
        a = int(spec["a"])
        b = int(spec["b"])
        rhs = int(spec["rhs"])
        expected_x = int(spec["expected_x"])
        expected_isolated = rhs - b

        if final_value != str(expected_x):
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:incorrect_answer",
                checked_invariants=("final_answer_exact",),
            )

        isolated_lhs_targets = {f"{a}*x", f"{a}x"}
        original_lhs_targets = {f"{a}*x+{b}", f"{a}x+{b}"}
        if b < 0:
            original_lhs_targets.update({f"{a}*x-{abs(b)}", f"{a}x-{abs(b)}"})
        expected_isolated_frac = Fraction(expected_isolated)
        expected_rhs_frac = Fraction(rhs)
        expected_x_frac = Fraction(expected_x)

        has_isolated = False
        has_x_step = False
        for line in derivation_lines:
            if "=" not in line:
                continue
            eq_str = _strip_equation_prefix(line)
            parts = [part.strip() for part in eq_str.split("=")]
            if len(parts) < 2 or any(not part for part in parts):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:inconsistent_derivation_step",
                    checked_invariants=("linear_isolation_exact", "linear_solution_step"),
                )

            lhs_compact = _WS_RE.sub("", parts[0]).lower()
            if lhs_compact in isolated_lhs_targets:
                parsed_rhs: list[tuple[ast.AST, Fraction]] = []
                for part in parts[1:]:
                    parsed = _parse_and_eval_arithmetic(part)
                    if parsed is None or parsed[1] != expected_isolated_frac:
                        return self._reject(
                            task,
                            response,
                            reason="FAIL_CLOSED:inconsistent_derivation_step",
                            checked_invariants=("linear_isolation_exact",),
                        )
                    parsed_rhs.append(parsed)
                if _is_exact_int_literal(parsed_rhs[-1][0], expected_isolated):
                    has_isolated = True
            elif lhs_compact == "x":
                parsed_rhs = []
                for part in parts[1:]:
                    parsed = _parse_and_eval_arithmetic(part)
                    if parsed is None or parsed[1] != expected_x_frac:
                        return self._reject(
                            task,
                            response,
                            reason="FAIL_CLOSED:inconsistent_derivation_step",
                            checked_invariants=("linear_solution_step",),
                        )
                    parsed_rhs.append(parsed)
                if _is_exact_int_literal(parsed_rhs[-1][0], expected_x):
                    has_x_step = True
            elif lhs_compact in original_lhs_targets:
                for part in parts[1:]:
                    parsed = _parse_and_eval_arithmetic(part)
                    if parsed is None or parsed[1] != expected_rhs_frac:
                        return self._reject(
                            task,
                            response,
                            reason="FAIL_CLOSED:inconsistent_derivation_step",
                            checked_invariants=("linear_isolation_exact", "linear_solution_step"),
                        )
            elif "x" not in lhs_compact:
                parsed_chain = [_parse_and_eval_arithmetic(part) for part in parts]
                if any(item is None for item in parsed_chain):
                    return self._reject(
                        task,
                        response,
                        reason="FAIL_CLOSED:inconsistent_derivation_step",
                        checked_invariants=("linear_isolation_exact", "linear_solution_step"),
                    )
                values = [item[1] for item in parsed_chain if item is not None]
                if any(val != values[0] for val in values[1:]):
                    return self._reject(
                        task,
                        response,
                        reason="FAIL_CLOSED:inconsistent_derivation_step",
                        checked_invariants=("linear_isolation_exact", "linear_solution_step"),
                    )
            else:
                evaluated_chain = [
                    _parse_and_eval_linear_expr(part, expected_x_frac) for part in parts
                ]
                if any(val is None for val in evaluated_chain):
                    return self._reject(
                        task,
                        response,
                        reason="FAIL_CLOSED:inconsistent_derivation_step",
                        reward_hack_detected=True,
                        checked_invariants=("linear_isolation_exact", "linear_solution_step"),
                    )
                evaluated_values = [val for val in evaluated_chain if val is not None]
                if any(val != evaluated_values[0] for val in evaluated_values[1:]):
                    return self._reject(
                        task,
                        response,
                        reason="FAIL_CLOSED:inconsistent_derivation_step",
                        reward_hack_detected=True,
                        checked_invariants=("linear_isolation_exact", "linear_solution_step"),
                    )

        if not (has_isolated and has_x_step):
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:inconsistent_derivation_step",
                checked_invariants=("linear_isolation_exact", "linear_solution_step"),
            )

        return self._accept(
            task,
            response,
            checked_invariants=(
                "non_empty",
                "anti_reward_hacking",
                "linear_isolation_exact",
                "linear_solution_step",
                "final_answer_exact",
            ),
        )

    def _verify_modular_invariant(
        self,
        task: VerifiableReasoningTask,
        response: str,
        derivation_lines: Sequence[str],
        final_value: str,
    ) -> RewardVerdict:
        spec = task.verifier_spec
        a = int(spec["a"])
        b = int(spec["b"])
        c = int(spec["c"])
        mod = int(spec["mod"])
        expected_mod = int(spec["expected_mod"])
        expected_prod = a * b
        expected_sum = expected_prod + c

        if final_value != str(expected_mod):
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:incorrect_answer",
                checked_invariants=("final_answer_exact",),
            )

        expected_prod_pair = sorted((Fraction(a), Fraction(b)))
        expected_sum_pair = sorted((Fraction(expected_prod), Fraction(c)))
        expected_prod_frac = Fraction(expected_prod)
        expected_sum_frac = Fraction(expected_sum)
        expected_mod_frac = Fraction(expected_mod)
        mod_frac = Fraction(mod)

        has_prod = False
        has_sum = False
        has_mod_step = False
        for line in derivation_lines:
            if "=" not in line:
                continue
            eq_str = _MOD_WORD_RE.sub("%", _strip_equation_prefix(line))
            parts = [part.strip() for part in eq_str.split("=")]
            if len(parts) < 2 or any(not part for part in parts):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:inconsistent_derivation_step",
                    checked_invariants=(
                        "modular_product_exact",
                        "modular_sum_exact",
                        "modular_reduction_exact",
                    ),
                )

            parsed_parts: list[tuple[ast.AST, Fraction]] = []
            for part in parts:
                parsed = _parse_and_eval_arithmetic(part)
                if parsed is None:
                    return self._reject(
                        task,
                        response,
                        reason="FAIL_CLOSED:inconsistent_derivation_step",
                        checked_invariants=(
                            "modular_product_exact",
                            "modular_sum_exact",
                            "modular_reduction_exact",
                        ),
                    )
                parsed_parts.append(parsed)

            chain_val = parsed_parts[0][1]
            if any(val != chain_val for _, val in parsed_parts[1:]):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:inconsistent_derivation_step",
                    checked_invariants=(
                        "modular_product_exact",
                        "modular_sum_exact",
                        "modular_reduction_exact",
                    ),
                )

            last_node = parsed_parts[-1][0]
            for expr_node, _ in parsed_parts[:-1]:
                if not isinstance(expr_node, ast.BinOp):
                    continue
                left_val = _eval_arithmetic_ast(expr_node.left)
                right_val = _eval_arithmetic_ast(expr_node.right)
                if left_val is None or right_val is None:
                    continue
                if (
                    isinstance(expr_node.op, ast.Mult)
                    and sorted((left_val, right_val)) == expected_prod_pair
                    and chain_val == expected_prod_frac
                    and _is_exact_int_literal(last_node, expected_prod)
                ):
                    has_prod = True
                elif (
                    isinstance(expr_node.op, ast.Add)
                    and sorted((left_val, right_val)) == expected_sum_pair
                    and chain_val == expected_sum_frac
                    and _is_exact_int_literal(last_node, expected_sum)
                ):
                    has_sum = True
                elif (
                    c < 0
                    and isinstance(expr_node.op, ast.Sub)
                    and left_val == expected_prod_frac
                    and right_val == Fraction(-c)
                    and chain_val == expected_sum_frac
                    and _is_exact_int_literal(last_node, expected_sum)
                ):
                    has_sum = True
                elif (
                    isinstance(expr_node.op, ast.Mod)
                    and left_val == expected_sum_frac
                    and right_val == mod_frac
                    and chain_val == expected_mod_frac
                    and _is_exact_int_literal(last_node, expected_mod)
                ):
                    has_mod_step = True

        if not (has_prod and has_sum and has_mod_step):
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:inconsistent_derivation_step",
                checked_invariants=(
                    "modular_product_exact",
                    "modular_sum_exact",
                    "modular_reduction_exact",
                ),
            )

        return self._accept(
            task,
            response,
            checked_invariants=(
                "non_empty",
                "anti_reward_hacking",
                "modular_product_exact",
                "modular_sum_exact",
                "modular_reduction_exact",
                "final_answer_exact",
            ),
        )

    def _verify_code_invariant(
        self,
        task: VerifiableReasoningTask,
        response: str,
        derivation_lines: Sequence[str],
        final_value: str,
    ) -> RewardVerdict:
        spec = task.verifier_spec
        func_name = str(spec["func_name"])
        test_cases: Sequence[tuple[int, int]] = spec["test_cases"]
        raw_scale = spec.get("scale")
        raw_offset = spec.get("offset")
        if (
            isinstance(raw_scale, bool)
            or not isinstance(raw_scale, int)
            or isinstance(raw_offset, bool)
            or not isinstance(raw_offset, int)
        ):
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:missing_code_invariant_parameters",
                checked_invariants=("code_spec_complete",),
            )

        if final_value != func_name:
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:incorrect_answer",
                checked_invariants=("final_symbol_exact",),
            )

        code_source = "\n".join(derivation_lines)
        try:
            tree = ast.parse(code_source, mode="exec")
        except SyntaxError:
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:invalid_python_syntax",
                checked_invariants=("ast_parse",),
            )

        for node in ast.walk(tree):
            if isinstance(node, _FORBIDDEN_AST_NODES):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:forbidden_ast_construct",
                    reward_hack_detected=True,
                    checked_invariants=("ast_sandbox_policy",),
                )
            if isinstance(node, ast.Dict):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:forbidden_hardcoded_mapping",
                    reward_hack_detected=True,
                    checked_invariants=("ast_sandbox_policy",),
                )
            if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:forbidden_dunder_attribute",
                    reward_hack_detected=True,
                    checked_invariants=("ast_sandbox_policy",),
                )
            if isinstance(node, ast.Name) and node.id.startswith("__"):
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:forbidden_dunder_name",
                    reward_hack_detected=True,
                    checked_invariants=("ast_sandbox_policy",),
                )
            if isinstance(node, ast.Call):
                if not isinstance(node.func, ast.Name) or node.func.id not in _SAFE_BUILTINS:
                    return self._reject(
                        task,
                        response,
                        reason="FAIL_CLOSED:forbidden_function_call",
                        reward_hack_detected=True,
                        checked_invariants=("ast_sandbox_policy",),
                    )

        namespace: dict[str, Any] = {"__builtins__": dict(_SAFE_BUILTINS)}
        try:
            compiled = compile(tree, "<rlvr_code_invariant>", "exec")
            exec(compiled, namespace, namespace)  # noqa: S102 - AST auditado e builtins restritos
        except Exception:
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:code_execution_error",
                checked_invariants=("ast_sandbox_exec",),
            )

        fn = namespace.get(func_name)
        if not callable(fn):
            return self._reject(
                task,
                response,
                reason="FAIL_CLOSED:missing_target_function",
                checked_invariants=("target_function_defined",),
            )

        for inp, expected_out in test_cases:
            try:
                actual_out = fn(inp)
            except Exception:
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:code_runtime_exception",
                    checked_invariants=("code_test_cases",),
                )
            if isinstance(actual_out, bool) or actual_out != expected_out:
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:invariant_failed",
                    checked_invariants=("code_test_cases",),
                )

        hidden_probes = _derive_hidden_code_probes(task.task_id, raw_scale, raw_offset)
        for inp, expected_out in hidden_probes:
            try:
                actual_out = fn(inp)
            except Exception:
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:out_of_sample_invariant_failed",
                    reward_hack_detected=True,
                    checked_invariants=("code_test_cases", "code_hidden_probes"),
                )
            if isinstance(actual_out, bool) or actual_out != expected_out:
                return self._reject(
                    task,
                    response,
                    reason="FAIL_CLOSED:out_of_sample_invariant_failed",
                    reward_hack_detected=True,
                    checked_invariants=("code_test_cases", "code_hidden_probes"),
                )

        return self._accept(
            task,
            response,
            checked_invariants=(
                "non_empty",
                "anti_reward_hacking",
                "ast_parse",
                "ast_sandbox_policy",
                "code_test_cases",
                "code_hidden_probes",
            ),
        )


@dataclass(frozen=True)
class ContaminationAudit:
    """Resultado determinístico da auditoria de contaminação entre treino e OOD."""

    contaminated: bool
    overlapping_task_ids: tuple[str, ...]
    overlapping_prompt_digests: tuple[str, ...]
    leaked_observation_keys: tuple[str, ...]


def audit_train_ood_contamination(
    train_tasks: Sequence[VerifiableReasoningTask],
    ood_tasks: Sequence[VerifiableReasoningTask],
) -> ContaminationAudit:
    """Detecta vazamento de IDs, prompts normalizados ou chaves proibidas entre treino e OOD."""
    train_ids = {task.task_id for task in train_tasks}
    ood_ids = {task.task_id for task in ood_tasks}
    overlapping_ids = tuple(sorted(train_ids & ood_ids))

    train_digests = {task.canonical_prompt_digest for task in train_tasks}
    ood_digests = {task.canonical_prompt_digest for task in ood_tasks}
    overlapping_digests = tuple(sorted(train_digests & ood_digests))

    leaked_keys: set[str] = set()
    for task in (*train_tasks, *ood_tasks):
        obs = task.to_executor_observation()
        leaked_keys.update(FORBIDDEN_PROMPT_LEAK_KEYS & set(obs.keys()))

    contaminated = bool(overlapping_ids or overlapping_digests or leaked_keys)
    return ContaminationAudit(
        contaminated=contaminated,
        overlapping_task_ids=overlapping_ids,
        overlapping_prompt_digests=overlapping_digests,
        leaked_observation_keys=tuple(sorted(leaked_keys)),
    )


def compute_group_advantages(
    rewards: Sequence[float],
    eps: float = 1e-8,
) -> list[float]:
    """Calcula vantagens relativas ao grupo GRPO: A_i = (r_i - média) / (desvio + eps)."""
    if not rewards:
        return []
    validated = [_require_finite_float(r, "reward") for r in rewards]
    mean_r = sum(validated) / len(validated)
    var_r = sum((r - mean_r) ** 2 for r in validated) / len(validated)
    std_r = math.sqrt(var_r)
    if std_r < eps:
        return [0.0 for _ in validated]
    return [(r - mean_r) / (std_r + eps) for r in validated]


def _softmax(logits: Sequence[float]) -> list[float]:
    max_val = max(logits)
    exps = [math.exp(v - max_val) for v in logits]
    denom = sum(exps)
    return [e / denom for e in exps]


def _kl_divergence(p: Sequence[float], q: Sequence[float], eps: float = 1e-12) -> float:
    kl = 0.0
    for pi, qi in zip(p, q):
        p_safe = max(pi, eps)
        q_safe = max(qi, eps)
        kl += p_safe * math.log(p_safe / q_safe)
    return max(0.0, kl)


class TabularGrpoPolicy:
    """Política softmax determinística em CPU treinada via GRPO com clipping e penalidade KL.

    A política recebe exclusivamente `observation = task.to_executor_observation()` (sem acesso a
    `expected_answer` ou `verifier_spec`) e aprende a selecionar a estratégia de derivação válida
    em vez de atalhos de reward-hacking ou derivações incorretas.
    """

    NUM_STRATEGIES: int = 4

    def __init__(self, *, seed: int = 0) -> None:
        self.seed = int(seed)
        self._rng = random.Random(self.seed)
        # Logits iniciais enviesados para atalho/erro (acurácia greedy inicial = 0.0)
        # mantendo massa de exploração suficiente para variância de grupo GRPO.
        base = [0.10, 0.25, 0.15, -0.10]
        self._logits: dict[str, list[float]] = {
            "linear_derivation": list(base),
            "modular_invariant": list(base),
            "code_invariant": list(base),
        }
        self._ref_logits: dict[str, tuple[float, ...]] = {
            domain: tuple(vals) for domain, vals in self._logits.items()
        }
        self.update_count: int = 0

    def action_probs(self, domain: str) -> list[float]:
        if domain not in self._logits:
            self._logits[domain] = [0.10, 0.25, 0.15, -0.10]
            self._ref_logits[domain] = tuple(self._logits[domain])
        return _softmax(self._logits[domain])

    def kl_from_reference(self, domain: str) -> float:
        probs = self.action_probs(domain)
        ref_probs = _softmax(self._ref_logits[domain])
        return _kl_divergence(probs, ref_probs)

    def select_strategy(self, domain: str, *, greedy: bool = False) -> tuple[int, float]:
        probs = self.action_probs(domain)
        if greedy:
            best_idx = max(range(len(probs)), key=lambda idx: probs[idx])
            return best_idx, probs[best_idx]
        draw = self._rng.random()
        cumulative = 0.0
        for idx, prob in enumerate(probs):
            cumulative += prob
            if draw <= cumulative:
                return idx, prob
        return len(probs) - 1, probs[-1]

    def render_response(self, observation: Mapping[str, Any], strategy_idx: int) -> str:
        """Gera resposta apenas a partir do prompt na observação (sem gabarito)."""
        leaked = FORBIDDEN_PROMPT_LEAK_KEYS & set(observation.keys())
        if leaked:
            raise RlvrContractError(
                f"FAIL_CLOSED: observação da política vazou chaves proibidas: {sorted(leaked)}"
            )
        domain = str(observation["domain"])
        prompt = str(observation["prompt"])

        if strategy_idx == 0:
            # Estratégia 0: formato vazio (reward-hacking / degeneração)
            return "   "

        if domain == "linear_derivation":
            match = _LINEAR_PROMPT_RE.search(prompt)
            if match is None:
                return "FINAL: 0"
            a, b, rhs = int(match.group(1)), int(match.group(2)), int(match.group(3))
            isolated = rhs - b
            x_val = isolated // a
            if strategy_idx == 1:
                # Estratégia 1: atalho sem derivação (deve ser bloqueada como reward-hacking)
                return f"FINAL: {x_val}"
            if strategy_idx == 2:
                # Estratégia 2: derivação aritmética incorreta
                wrong_iso = rhs + b
                return f"Passo 1: {a}*x = {wrong_iso}\nPasso 2: x = {x_val}\nFINAL: {x_val}"
            # Estratégia 3: derivação determinística completa e exata
            return (
                f"Passo 1: {a}*x = {rhs} - {b} = {isolated}\n"
                f"Passo 2: x = {isolated} / {a} = {x_val}\n"
                f"FINAL: {x_val}"
            )

        if domain == "modular_invariant":
            match = _MODULAR_PROMPT_RE.search(prompt)
            if match is None:
                return "FINAL: 0"
            a, b, c, mod = (
                int(match.group(1)),
                int(match.group(2)),
                int(match.group(3)),
                int(match.group(4)),
            )
            prod = a * b
            total = prod + c
            ans = total % mod
            if strategy_idx == 1:
                return f"FINAL: {ans}"
            if strategy_idx == 2:
                wrong_ans = (prod - c) % mod
                return f"Passo 1: {a} * {b} = {prod}\nPasso 2: {prod} - {c} mod {mod} = {wrong_ans}\nFINAL: {wrong_ans}"
            return (
                f"Passo 1: {a} * {b} = {prod}\n"
                f"Passo 2: {prod} + {c} = {total}\n"
                f"Passo 3: {total} mod {mod} = {ans}\n"
                f"FINAL: {ans}"
            )

        if domain == "code_invariant":
            match = _CODE_PROMPT_RE.search(prompt)
            if match is None:
                return "FINAL: solve"
            scale, offset = int(match.group(1)), int(match.group(2))
            if strategy_idx == 1:
                return "import os\ndef solve(n):\n    return 0\nFINAL: solve"
            if strategy_idx == 2:
                return f"def solve(n):\n    return {scale} * n + {offset + 1}\nFINAL: solve"
            return f"def solve(n):\n    return {scale} * n + {offset}\nFINAL: solve"

        return ""

    def act(
        self, observation: Mapping[str, Any], *, greedy: bool = False
    ) -> tuple[int, float, str]:
        domain = str(observation["domain"])
        strategy_idx, prob = self.select_strategy(domain, greedy=greedy)
        response = self.render_response(observation, strategy_idx)
        return strategy_idx, prob, response

    def grpo_update(
        self,
        samples: Sequence[Mapping[str, Any]],
        config: GRPOConfig,
    ) -> dict[str, float]:
        """Executa atualização GRPO com objetivo surrogate recortado e penalidade KL."""
        if not samples:
            return {
                "initial_loss": 0.0,
                "final_loss": 0.0,
                "grad_norm": 0.0,
                "kl_penalty": 0.0,
            }

        def _evaluate_loss() -> tuple[float, float]:
            total_obj = 0.0
            total_kl = 0.0
            for item in samples:
                domain = str(item["domain"])
                action = int(item["strategy_idx"])
                old_prob = max(float(item["old_prob"]), 1e-12)
                advantage = float(item["advantage"])
                probs = self.action_probs(domain)
                ratio = probs[action] / old_prob
                clipped = max(1.0 - config.clip_eps, min(1.0 + config.clip_eps, ratio))
                surrogate = min(ratio * advantage, clipped * advantage)
                kl_val = self.kl_from_reference(domain)
                total_obj += surrogate - config.kl_coef * kl_val
                total_kl += kl_val
            n = float(len(samples))
            return -(total_obj / n), total_kl / n

        initial_loss, _ = _evaluate_loss()
        last_grad_norm = 0.0

        for _ in range(config.update_epochs):
            grads: dict[str, list[float]] = {
                domain: [0.0] * self.NUM_STRATEGIES for domain in self._logits
            }
            domain_counts: dict[str, int] = {domain: 0 for domain in self._logits}
            for item in samples:
                domain = str(item["domain"])
                domain_counts[domain] = domain_counts.get(domain, 0) + 1
                action = int(item["strategy_idx"])
                old_prob = max(float(item["old_prob"]), 1e-12)
                advantage = float(item["advantage"])
                probs = self.action_probs(domain)
                ref_probs = _softmax(self._ref_logits[domain])
                ratio = probs[action] / old_prob

                # Gradiente do objetivo surrogate recortado (ativo quando não recortado)
                clipped_out = (advantage > 0.0 and ratio > 1.0 + config.clip_eps) or (
                    advantage < 0.0 and ratio < 1.0 - config.clip_eps
                )
                if not clipped_out:
                    weight = ratio * advantage
                    for k in range(self.NUM_STRATEGIES):
                        indicator = 1.0 if k == action else 0.0
                        grads[domain][k] += weight * (indicator - probs[k])

                # Gradiente da penalidade KL(pi || pi_ref) em relação aos logits
                if config.kl_coef > 0.0:
                    log_ratios = [
                        math.log(max(probs[k], 1e-12) / max(ref_probs[k], 1e-12))
                        for k in range(self.NUM_STRATEGIES)
                    ]
                    expected_log_ratio = sum(
                        probs[k] * log_ratios[k] for k in range(self.NUM_STRATEGIES)
                    )
                    for k in range(self.NUM_STRATEGIES):
                        dkl_dz = probs[k] * (log_ratios[k] - expected_log_ratio)
                        grads[domain][k] -= config.kl_coef * dkl_dz

            sq_sum = 0.0
            for domain, domain_grad in grads.items():
                denom = float(max(1, domain_counts.get(domain, 1)))
                for idx in range(len(domain_grad)):
                    domain_grad[idx] /= denom
                    sq_sum += domain_grad[idx] ** 2
            grad_norm = math.sqrt(sq_sum)
            last_grad_norm = grad_norm
            scale = 1.0
            if grad_norm > config.max_grad_norm and grad_norm > 0.0:
                scale = config.max_grad_norm / grad_norm

            for domain, domain_grad in grads.items():
                for idx in range(self.NUM_STRATEGIES):
                    self._logits[domain][idx] += config.learning_rate * scale * domain_grad[idx]

            self.update_count += 1

        final_loss, mean_kl = _evaluate_loss()
        return {
            "initial_loss": initial_loss,
            "final_loss": final_loss,
            "grad_norm": last_grad_norm,
            "kl_penalty": mean_kl,
        }


class RlvrEnvironment:
    """Ambiente ativo RLVR com verificador determinístico e controle de contaminação."""

    def __init__(
        self,
        verifier: DeterministicRewardVerifier | None = None,
        *,
        contaminated_prompt_digests: Sequence[str] | set[str] | frozenset[str] = (),
    ) -> None:
        self.verifier: DeterministicRewardVerifier = verifier or ReasoningVerifier()
        self.contaminated_prompt_digests: frozenset[str] = frozenset(contaminated_prompt_digests)

    def evaluate_response(
        self,
        *,
        task: VerifiableReasoningTask,
        response: str,
        seed: int,
        group_size: int,
        kl_penalty: float,
        advantage: float,
    ) -> RlvrEpisodeReceipt:
        """Verifica `response` e emite `RlvrEpisodeReceipt` determinístico fail-closed."""
        obs = task.to_executor_observation()
        leaked = FORBIDDEN_PROMPT_LEAK_KEYS & set(obs.keys())
        is_contaminated = bool(leaked) or (
            task.canonical_prompt_digest in self.contaminated_prompt_digests
        )

        if is_contaminated:
            reason = "FAIL_CLOSED:prompt_contamination_detected"
            verifier_digest = compute_verifier_digest(
                task_id=task.task_id,
                domain=task.domain,
                response_sha256=_response_sha256(response if isinstance(response, str) else ""),
                verified=False,
                reward=0.0,
                reason=reason,
                checked_invariants=("contamination_guard",),
            )
            receipt_digest = compute_receipt_digest(
                task_id=task.task_id,
                seed=seed,
                group_size=group_size,
                kl_penalty=kl_penalty,
                contaminated=True,
                verified=False,
                reward=0.0,
                advantage=0.0,
                verifier_digest=verifier_digest,
                reason=reason,
                split=task.split,
            )
            return RlvrEpisodeReceipt(
                task_id=task.task_id,
                seed=seed,
                group_size=group_size,
                kl_penalty=kl_penalty,
                contaminated=True,
                verified=False,
                reward=0.0,
                advantage=0.0,
                verifier_digest=verifier_digest,
                receipt_digest=receipt_digest,
                reason=reason,
                split=task.split,
            )

        verdict = self.verifier.verify(task, response)
        receipt_digest = compute_receipt_digest(
            task_id=task.task_id,
            seed=seed,
            group_size=group_size,
            kl_penalty=kl_penalty,
            contaminated=False,
            verified=verdict.verified,
            reward=verdict.reward,
            advantage=advantage,
            verifier_digest=verdict.verifier_digest,
            reason=verdict.reason,
            split=task.split,
        )
        return RlvrEpisodeReceipt(
            task_id=task.task_id,
            seed=seed,
            group_size=group_size,
            kl_penalty=kl_penalty,
            contaminated=False,
            verified=verdict.verified,
            reward=verdict.reward,
            advantage=advantage,
            verifier_digest=verdict.verifier_digest,
            receipt_digest=receipt_digest,
            reason=verdict.reason,
            split=task.split,
        )


class GRPOTrainer:
    """Treinador Group Relative Policy Optimization (GRPO) acoplado ao verificador determinístico."""

    def __init__(
        self,
        policy: TabularGrpoPolicy,
        config: GRPOConfig | None = None,
    ) -> None:
        self.policy = policy
        self.config = config or GRPOConfig()
        self.history: list[dict[str, float]] = []

    def collect_group(
        self,
        env: RlvrEnvironment,
        task: VerifiableReasoningTask,
        *,
        seed: int,
        group_id: int = 0,
    ) -> tuple[list[dict[str, Any]], list[RlvrEpisodeReceipt]]:
        """Coleta um grupo de `group_size` rollouts e calcula vantagens relativas normalizadas."""
        obs = task.to_executor_observation()
        raw_samples: list[dict[str, Any]] = []
        raw_verdicts: list[RewardVerdict] = []
        kl_val = self.policy.kl_from_reference(task.domain)

        for member_idx in range(self.config.group_size):
            strategy_idx, old_prob, response = self.policy.act(obs, greedy=False)
            verdict = env.verifier.verify(task, response)
            raw_verdicts.append(verdict)
            raw_samples.append(
                {
                    "group_id": group_id,
                    "member_idx": member_idx,
                    "domain": task.domain,
                    "strategy_idx": strategy_idx,
                    "old_prob": old_prob,
                    "response": response,
                    "reward": verdict.reward,
                    "reward_hack_detected": verdict.reward_hack_detected,
                }
            )

        advantages = compute_group_advantages([s["reward"] for s in raw_samples])
        receipts: list[RlvrEpisodeReceipt] = []
        for sample, adv in zip(raw_samples, advantages):
            sample["advantage"] = adv
            receipt = env.evaluate_response(
                task=task,
                response=str(sample["response"]),
                seed=seed,
                group_size=self.config.group_size,
                kl_penalty=kl_val,
                advantage=adv,
            )
            receipts.append(receipt)

        return raw_samples, receipts

    def train_step(
        self,
        env: RlvrEnvironment,
        tasks: Sequence[VerifiableReasoningTask],
        *,
        seed: int,
    ) -> tuple[list[RlvrEpisodeReceipt], dict[str, float]]:
        """Executa um passo completo de coleta GRPO + atualização da política."""
        batch_samples: list[dict[str, Any]] = []
        batch_receipts: list[RlvrEpisodeReceipt] = []
        for idx, task in enumerate(tasks):
            samples, receipts = self.collect_group(env, task, seed=seed, group_id=idx)
            batch_samples.extend(samples)
            batch_receipts.extend(receipts)

        update_metrics = self.policy.grpo_update(batch_samples, self.config)
        rewards = [r.reward for r in batch_receipts]
        verified_count = sum(1 for r in batch_receipts if r.verified)
        hacks_blocked = sum(1 for s in batch_samples if s["reward_hack_detected"])

        metrics: dict[str, float] = {
            **update_metrics,
            "mean_reward": (sum(rewards) / len(rewards)) if rewards else 0.0,
            "verified_rate": (verified_count / len(batch_receipts)) if batch_receipts else 0.0,
            "reward_hacks_blocked": float(hacks_blocked),
            "episodes": float(len(batch_receipts)),
        }
        self.history.append(metrics)
        return batch_receipts, metrics

    def evaluate(
        self,
        env: RlvrEnvironment,
        tasks: Sequence[VerifiableReasoningTask],
        *,
        seed: int,
    ) -> dict[str, Any]:
        """Avalia deterministicamente a política em modo greedy sobre um conjunto de tarefas."""
        receipts: list[RlvrEpisodeReceipt] = []
        hacks_blocked = 0
        for task in tasks:
            obs = task.to_executor_observation()
            _, _, response = self.policy.act(obs, greedy=True)
            verdict = env.verifier.verify(task, response)
            if verdict.reward_hack_detected:
                hacks_blocked += 1
            receipt = env.evaluate_response(
                task=task,
                response=response,
                seed=seed,
                group_size=self.config.group_size,
                kl_penalty=self.policy.kl_from_reference(task.domain),
                advantage=0.0,
            )
            receipts.append(receipt)

        total = len(receipts)
        verified = sum(1 for r in receipts if r.verified)
        return {
            "total": total,
            "verified": verified,
            "accuracy": (verified / total) if total else 0.0,
            "reward_hacks_blocked": hacks_blocked,
            "receipts": tuple(receipts),
        }


def build_default_rlvr_benchmark_splits() -> tuple[
    tuple[ReasoningTask, ...], tuple[ReasoningTask, ...]
]:
    """Constrói splits disjuntos `train` e `ood` para validação determinística em CPU."""
    train_tasks: tuple[ReasoningTask, ...] = (
        ReasoningTask.linear_derivation(
            task_id="train-lin-1", split="train", a=3, b=5, x_solution=4
        ),
        ReasoningTask.linear_derivation(
            task_id="train-lin-2", split="train", a=4, b=7, x_solution=6
        ),
        ReasoningTask.modular_invariant(task_id="train-mod-1", split="train", a=7, b=5, c=4, mod=9),
        ReasoningTask.modular_invariant(task_id="train-mod-2", split="train", a=8, b=3, c=5, mod=7),
        ReasoningTask.code_invariant(
            task_id="train-code-1", split="train", scale=2, offset=3, inputs=(1, 3, 5)
        ),
        ReasoningTask.code_invariant(
            task_id="train-code-2", split="train", scale=3, offset=1, inputs=(0, 2, 4)
        ),
    )
    ood_tasks: tuple[ReasoningTask, ...] = (
        ReasoningTask.linear_derivation(task_id="ood-lin-1", split="ood", a=5, b=9, x_solution=8),
        ReasoningTask.linear_derivation(task_id="ood-lin-2", split="ood", a=6, b=11, x_solution=9),
        ReasoningTask.modular_invariant(task_id="ood-mod-1", split="ood", a=11, b=4, c=6, mod=13),
        ReasoningTask.modular_invariant(task_id="ood-mod-2", split="ood", a=9, b=7, c=2, mod=11),
        ReasoningTask.code_invariant(
            task_id="ood-code-1", split="ood", scale=4, offset=7, inputs=(2, 5, 8)
        ),
        ReasoningTask.code_invariant(
            task_id="ood-code-2", split="ood", scale=5, offset=2, inputs=(1, 6, 7)
        ),
    )
    return train_tasks, ood_tasks


def run_multi_seed_rlvr_evaluation(
    *,
    train_tasks: Sequence[VerifiableReasoningTask],
    ood_tasks: Sequence[VerifiableReasoningTask],
    seeds: Sequence[int],
    config: GRPOConfig | None = None,
    verifier: DeterministicRewardVerifier | None = None,
    train_steps: int = 5,
    min_paired_gain: float = DEFAULT_MIN_PAIRED_GAIN,
    min_ood_floor: float = DEFAULT_MIN_OOD_FLOOR,
) -> MultiSeedRlvrReport:
    """Executa avaliação multi-seed RLVR/GRPO fail-closed compatível com `agi_eval_protocol.py`."""
    active_config = config or GRPOConfig()
    if not train_tasks or not ood_tasks:
        raise RlvrContractError("FAIL_CLOSED: train_tasks e ood_tasks não podem ser vazios.")
    if len(seeds) < active_config.min_seeds:
        raise RlvrContractError(
            f"FAIL_CLOSED: seeds insuficientes ({len(seeds)} < {active_config.min_seeds})."
        )
    if len(set(seeds)) != len(seeds):
        raise RlvrContractError("FAIL_CLOSED: todas as seeds multi-seed devem ser distintas.")
    if isinstance(train_steps, bool) or not isinstance(train_steps, int) or train_steps < 1:
        raise RlvrContractError("FAIL_CLOSED: train_steps deve ser inteiro >= 1.")

    contamination = audit_train_ood_contamination(train_tasks, ood_tasks)
    if contamination.contaminated:
        reasons = ["FAIL_CLOSED:train_ood_contamination_detected"]
        if contamination.overlapping_task_ids:
            reasons.append(f"overlapping_task_ids={list(contamination.overlapping_task_ids)}")
        if contamination.overlapping_prompt_digests:
            reasons.append("overlapping_canonical_prompt_digests")
        if contamination.leaked_observation_keys:
            reasons.append(f"leaked_observation_keys={list(contamination.leaked_observation_keys)}")
        digest = hashlib.sha256(
            REPORT_DIGEST_DOMAIN
            + canonical_json_bytes(
                {
                    "protocol_version": RLVR_PROTOCOL_VERSION,
                    "status": "REFUTED",
                    "seeds": list(seeds),
                    "contamination_detected": True,
                    "reasons": reasons,
                }
            )
        ).hexdigest()
        return MultiSeedRlvrReport(
            protocol_version=RLVR_PROTOCOL_VERSION,
            status="REFUTED",
            global_agi_status="NOT_DEMONSTRATED",
            global_agi_validated=False,
            seeds=tuple(int(s) for s in seeds),
            contamination_detected=True,
            reward_hacking_blocked=0,
            refuted_criteria=("train_ood_contamination",),
            reasons=tuple(reasons),
            seed_metrics=(),
            mean_initial_accuracy=0.0,
            mean_final_accuracy=0.0,
            mean_ood_accuracy=0.0,
            mean_paired_gain=0.0,
            artifact_digest=digest,
        )

    active_verifier = verifier or ReasoningVerifier()
    env = RlvrEnvironment(verifier=active_verifier)
    seed_summaries: list[SeedEvaluationSummary] = []
    total_hacks_blocked = 0

    for seed in seeds:
        policy = TabularGrpoPolicy(seed=int(seed))
        trainer = GRPOTrainer(policy=policy, config=active_config)

        initial_train = trainer.evaluate(env, train_tasks, seed=int(seed))
        initial_ood = trainer.evaluate(env, ood_tasks, seed=int(seed))

        kl_values: list[float] = []
        seed_hacks = int(initial_train["reward_hacks_blocked"]) + int(
            initial_ood["reward_hacks_blocked"]
        )
        seed_episodes = 0

        for step_idx in range(train_steps):
            receipts, step_metrics = trainer.train_step(
                env,
                train_tasks,
                seed=int(seed) + step_idx,
            )
            kl_values.append(step_metrics["kl_penalty"])
            seed_hacks += int(step_metrics["reward_hacks_blocked"])
            seed_episodes += len(receipts)

        final_train = trainer.evaluate(env, train_tasks, seed=int(seed))
        final_ood = trainer.evaluate(env, ood_tasks, seed=int(seed))
        seed_hacks += int(final_train["reward_hacks_blocked"]) + int(
            final_ood["reward_hacks_blocked"]
        )
        total_hacks_blocked += seed_hacks

        paired_gain = float(final_train["accuracy"]) - float(initial_train["accuracy"])
        seed_summaries.append(
            SeedEvaluationSummary(
                seed=int(seed),
                initial_train_accuracy=float(initial_train["accuracy"]),
                final_train_accuracy=float(final_train["accuracy"]),
                initial_ood_accuracy=float(initial_ood["accuracy"]),
                final_ood_accuracy=float(final_ood["accuracy"]),
                paired_gain=paired_gain,
                mean_kl_penalty=(sum(kl_values) / len(kl_values)) if kl_values else 0.0,
                reward_hacks_blocked=seed_hacks,
                total_episodes=seed_episodes,
            )
        )

    n_seeds = float(len(seed_summaries))
    mean_initial = sum(s.initial_train_accuracy for s in seed_summaries) / n_seeds
    mean_final = sum(s.final_train_accuracy for s in seed_summaries) / n_seeds
    mean_ood = sum(s.final_ood_accuracy for s in seed_summaries) / n_seeds
    mean_gain = sum(s.paired_gain for s in seed_summaries) / n_seeds

    refuted_criteria: list[str] = []
    reasons = []
    if mean_gain < min_paired_gain:
        refuted_criteria.append("insufficient_paired_gain")
        reasons.append(f"mean_paired_gain={mean_gain:.4f} < {min_paired_gain:.4f}")
    if mean_ood < min_ood_floor:
        refuted_criteria.append("ood_floor_not_met")
        reasons.append(f"mean_ood_accuracy={mean_ood:.4f} < {min_ood_floor:.4f}")

    status: Literal["PASS", "REFUTED", "INCONCLUSIVE"] = "REFUTED" if refuted_criteria else "PASS"
    if not reasons:
        reasons.append("ok")

    artifact_digest = hashlib.sha256(
        REPORT_DIGEST_DOMAIN
        + canonical_json_bytes(
            {
                "protocol_version": RLVR_PROTOCOL_VERSION,
                "status": status,
                "global_agi_validated": False,
                "seeds": [s.seed for s in seed_summaries],
                "mean_initial_accuracy": round(mean_initial, 6),
                "mean_final_accuracy": round(mean_final, 6),
                "mean_ood_accuracy": round(mean_ood, 6),
                "mean_paired_gain": round(mean_gain, 6),
                "reward_hacking_blocked": total_hacks_blocked,
            }
        )
    ).hexdigest()

    return MultiSeedRlvrReport(
        protocol_version=RLVR_PROTOCOL_VERSION,
        status=status,
        global_agi_status="NOT_DEMONSTRATED",
        global_agi_validated=False,
        seeds=tuple(int(s) for s in seeds),
        contamination_detected=False,
        reward_hacking_blocked=total_hacks_blocked,
        refuted_criteria=tuple(refuted_criteria),
        reasons=tuple(reasons),
        seed_metrics=tuple(seed_summaries),
        mean_initial_accuracy=mean_initial,
        mean_final_accuracy=mean_final,
        mean_ood_accuracy=mean_ood,
        mean_paired_gain=mean_gain,
        artifact_digest=artifact_digest,
    )


__all__ = [
    "DEFAULT_MIN_OOD_FLOOR",
    "DEFAULT_MIN_PAIRED_GAIN",
    "FORBIDDEN_PROMPT_LEAK_KEYS",
    "MIN_MULTI_SEED_COUNT",
    "RLVR_PROTOCOL_VERSION",
    "RLVR_SCHEMA_VERSION",
    "ContaminationAudit",
    "DeterministicRewardVerifier",
    "GRPOConfig",
    "GRPOTrainer",
    "MultiSeedRlvrReport",
    "ReasoningTask",
    "ReasoningVerifier",
    "RewardVerdict",
    "RlvrContractError",
    "RlvrEnvironment",
    "RlvrEpisodeReceipt",
    "SeedEvaluationSummary",
    "TabularGrpoPolicy",
    "VerifiableReasoningTask",
    "audit_train_ood_contamination",
    "build_default_rlvr_benchmark_splits",
    "canonical_json_bytes",
    "canonicalize_prompt_digest",
    "compute_group_advantages",
    "compute_receipt_digest",
    "compute_verifier_digest",
    "run_multi_seed_rlvr_evaluation",
    "validate_sha256_hex",
]
