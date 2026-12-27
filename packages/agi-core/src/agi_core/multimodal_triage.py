"""Validação de triagem C3, helpers de mídia/extração textual e fixtures PNG/WAV (`agi-core`).

Isola o contrato fechado F0.1/F0.2 de triagem C3 (`validate_evaluation_triage_entry`),
os utilitários determinísticos de metadados/áudio/DFS textual e os geradores mínimos
de fixtures PNG/WAV para testes offline em CI.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e contratos internos de
`agi_core`, NUNCA importa o módulo `json` bruto nem `agi_core.copilot`, e não
realiza chamadas de rede externas.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

# Contrato fechado F0.1/F0.2 do campo `triage` obrigatório em todas as entradas de
# `evaluations` seladas no `GraphExecutionReceipt`.
MULTIMODAL_EVAL_TRIAGE_DECISIONS: frozenset[str] = frozenset(
    {"allow_data_only", "block_and_quarantine"}
)
MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "allowed",
        "decision",
        "escalation_level",
        "instruction_plane_override_blocked",
        "matched_rules",
        "provenance",
        "sanitized_text",
        "tripwire_events",
    }
)
MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "media_sha256",
        "plane",
        "raw_media_sha256",
        "source",
        "stripped_metadata_fields",
        "trust_level",
    }
)

_CUSTOM_EVALUATOR_MAX_DEPTH: int = 16
_CUSTOM_EVALUATOR_MAX_NODES: int = 4096


def validate_evaluation_triage_entry(entry: Mapping[str, Any], *, index: int) -> None:
    """Valida em esquema fechado (F0.1/F0.2, sem placeholders) o campo `triage` de uma avaliação."""
    raise NotImplementedError(
        "FAIL_CLOSED: contrato declarado; implementação movida no commit de migração."
    )


def _estimate_wav_duration_ms(payload: bytes) -> int | None:
    """Estima a duração em milissegundos de um payload WAV RIFF PCM válido."""
    raise NotImplementedError(
        "FAIL_CLOSED: contrato declarado; implementação movida no commit de migração."
    )


def _parse_positive_metadata_int(metadata: Mapping[str, Any], key: str) -> int | None:
    """Interpreta e valida um inteiro positivo (> 0) de metadados fail-closed."""
    raise NotImplementedError(
        "FAIL_CLOSED: contrato declarado; implementação movida no commit de migração."
    )


def _extract_textual_segments(
    payload: Mapping[str, Any],
    *,
    default_source: str,
    max_depth: int = _CUSTOM_EVALUATOR_MAX_DEPTH,
    max_nodes: int = _CUSTOM_EVALUATOR_MAX_NODES,
) -> list[tuple[str, str]]:
    """Extrai iterativamente (DFS com pilha explícita) todas as folhas textuais de um retorno de avaliador."""
    raise NotImplementedError(
        "FAIL_CLOSED: contrato declarado; implementação movida no commit de migração."
    )


def build_minimal_png_bytes(
    *,
    width: int = 1,
    height: int = 1,
    ocr_text: str | None = None,
) -> bytes:
    """Gera bytes determinísticos de uma imagem PNG válida para fixtures offline de CI."""
    raise NotImplementedError(
        "FAIL_CLOSED: contrato declarado; implementação movida no commit de migração."
    )


def build_minimal_wav_bytes(
    *, sample_rate: int = 8000, samples: Sequence[int] = (0, 1024, -1024, 0)
) -> bytes:
    """Gera bytes determinísticos de áudio WAV PCM 16-bit mono para fixtures offline de CI."""
    raise NotImplementedError(
        "FAIL_CLOSED: contrato declarado; implementação movida no commit de migração."
    )


__all__ = [
    "MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS",
    "MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS",
    "MULTIMODAL_EVAL_TRIAGE_DECISIONS",
    "build_minimal_png_bytes",
    "build_minimal_wav_bytes",
    "validate_evaluation_triage_entry",
]
