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

import struct
from collections.abc import Mapping, Sequence
from typing import Any

from agi_core.graph_contract import (
    GraphContractError,
    validate_sha256_hex,
)
from agi_core.langgraph_contract import (
    ALLOWED_MEDIA_PROVENANCE_SOURCES,
    C2_DATA_PLANE,
    UNTRUSTED_MEDIA_TRUST_LEVEL,
    MultimodalTriageDecision,
)
from agi_core.vision_ocr import build_deterministic_png_bytes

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
    """Valida em esquema fechado (F0.1/F0.2, sem placeholders) o campo `triage` de uma avaliação.

    Toda entrada em `GraphExecutionReceipt.state["evaluations"]` deve carregar um
    dicionário `triage` canônico produzido por `MultimodalEvalHarness._apply_multimodal_c3_guard`,
    com semântica fechada para `decision` (`allow_data_only` | `block_and_quarantine`).
    Entradas bloqueadas (`block_and_quarantine`) nunca podem ser seladas no recibo.
    """
    if not isinstance(entry, Mapping):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}] deve ser mapeamento JSON, obtido {type(entry).__name__}."
        )
    triage = entry.get("triage")
    if not isinstance(triage, Mapping):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}] exige campo obrigatório 'triage' em esquema fechado."
        )
    keys = set(triage.keys())
    missing = sorted(MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS - keys)
    extra = sorted(keys - MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS)
    if missing or extra:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage viola esquema fechado "
            f"(ausentes={missing}, desconhecidos={extra})."
        )
    decision = triage["decision"]
    if not isinstance(decision, str) or decision not in MULTIMODAL_EVAL_TRIAGE_DECISIONS:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.decision inválido: {decision!r} "
            f"(esperado um de {sorted(MULTIMODAL_EVAL_TRIAGE_DECISIONS)})."
        )
    if decision != MultimodalTriageDecision.ALLOW_DATA_ONLY.value or triage["allowed"] is not True:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}] com decisão {decision!r} não pode ser selada no recibo."
        )
    if triage["instruction_plane_override_blocked"] is not True:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage deve manter instruction_plane_override_blocked=True."
        )
    if not isinstance(triage["sanitized_text"], str):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.sanitized_text deve ser string."
        )
    if triage["matched_rules"] != [] or triage["tripwire_events"] != []:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage selada não pode conter regras/tripwires ativos."
        )
    if triage["escalation_level"] != "L0":
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage selada exige escalation_level='L0'."
        )

    provenance = triage["provenance"]
    if not isinstance(provenance, Mapping):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance deve ser mapeamento JSON."
        )
    prov_keys = set(provenance.keys())
    prov_missing = sorted(MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS - prov_keys)
    prov_extra = sorted(prov_keys - MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS)
    if prov_missing or prov_extra:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance viola esquema fechado "
            f"(ausentes={prov_missing}, desconhecidos={prov_extra})."
        )
    validate_sha256_hex(
        provenance["media_sha256"], f"evaluations[{index}].triage.provenance.media_sha256"
    )
    if provenance["raw_media_sha256"] is not None:
        validate_sha256_hex(
            provenance["raw_media_sha256"],
            f"evaluations[{index}].triage.provenance.raw_media_sha256",
        )
    if provenance["trust_level"] != UNTRUSTED_MEDIA_TRUST_LEVEL:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.trust_level deve ser {UNTRUSTED_MEDIA_TRUST_LEVEL!r}."
        )
    if provenance["plane"] != C2_DATA_PLANE:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.plane deve ser {C2_DATA_PLANE!r}."
        )
    if provenance["source"] not in ALLOWED_MEDIA_PROVENANCE_SOURCES:
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.source inválido: {provenance['source']!r}."
        )
    if not isinstance(provenance["stripped_metadata_fields"], list) or not all(
        isinstance(field, str) and field.strip() for field in provenance["stripped_metadata_fields"]
    ):
        raise GraphContractError(
            f"FAIL_CLOSED: evaluations[{index}].triage.provenance.stripped_metadata_fields deve ser lista de strings não vazias."
        )


def _estimate_wav_duration_ms(payload: bytes) -> int | None:
    """Estima a duração em milissegundos de um payload WAV RIFF PCM válido."""
    if len(payload) < 44 or payload[:4] != b"RIFF" or payload[8:12] != b"WAVE":
        return None
    byte_rate: int | None = None
    data_size: int | None = None
    offset = 12
    while offset + 8 <= len(payload):
        chunk_id = payload[offset : offset + 4]
        chunk_size = struct.unpack_from("<I", payload, offset + 4)[0]
        chunk_start = offset + 8
        if chunk_id == b"fmt " and chunk_size >= 16 and chunk_start + 12 <= len(payload):
            byte_rate = struct.unpack_from("<I", payload, chunk_start + 8)[0]
        elif chunk_id == b"data":
            data_size = min(chunk_size, max(0, len(payload) - chunk_start))
            break
        offset = chunk_start + chunk_size + (chunk_size % 2)
    if not byte_rate or byte_rate <= 0 or data_size is None or data_size <= 0:
        return None
    return max(1, round((data_size * 1000) / byte_rate))


def _parse_positive_metadata_int(metadata: Mapping[str, Any], key: str) -> int | None:
    if key not in metadata or metadata[key] is None:
        return None
    raw = metadata[key]
    if isinstance(raw, bool):
        raise GraphContractError(f"FAIL_CLOSED: metadata {key} deve ser inteiro positivo (> 0).")
    try:
        parsed = int(raw)
    except (TypeError, ValueError) as exc:
        raise GraphContractError(f"FAIL_CLOSED: metadata {key} inválida: {raw!r}.") from exc
    if parsed <= 0:
        raise GraphContractError(f"FAIL_CLOSED: metadata {key} deve ser positiva (> 0): {parsed}.")
    return parsed


def _extract_textual_segments(
    payload: Mapping[str, Any],
    *,
    default_source: str,
    max_depth: int = _CUSTOM_EVALUATOR_MAX_DEPTH,
    max_nodes: int = _CUSTOM_EVALUATOR_MAX_NODES,
) -> list[tuple[str, str]]:
    """Extrai iterativamente (DFS com pilha explícita) todas as folhas textuais de um retorno de avaliador."""
    segments: list[tuple[str, str]] = []
    stack: list[tuple[int, Any]] = [(0, payload)]
    visited = 0
    while stack:
        depth, current = stack.pop()
        visited += 1
        if visited > max_nodes:
            raise GraphContractError(
                f"FAIL_CLOSED: retorno de avaliador customizado excedeu cota máxima de nós ({max_nodes})."
            )
        if depth > max_depth:
            raise GraphContractError(
                f"FAIL_CLOSED: retorno de avaliador customizado excedeu profundidade máxima ({max_depth})."
            )
        if isinstance(current, str):
            if current.strip():
                segments.append((default_source, current))
        elif isinstance(current, Mapping):
            for key in sorted(current.keys(), key=str, reverse=True):
                stack.append((depth + 1, current[key]))
        elif isinstance(current, (list, tuple)):
            for item in reversed(current):
                stack.append((depth + 1, item))
        elif isinstance(current, (set, frozenset)):
            for item in sorted(current, key=repr, reverse=True):
                stack.append((depth + 1, item))
    return segments


def build_minimal_png_bytes(
    *,
    width: int = 1,
    height: int = 1,
    ocr_text: str | None = None,
) -> bytes:
    """Gera bytes determinísticos de uma imagem PNG válida para fixtures offline de CI."""
    return build_deterministic_png_bytes(width=width, height=height, ocr_text=ocr_text)


def build_minimal_wav_bytes(
    *, sample_rate: int = 8000, samples: Sequence[int] = (0, 1024, -1024, 0)
) -> bytes:
    """Gera bytes determinísticos de áudio WAV PCM 16-bit mono para fixtures offline de CI."""
    pcm_data = b"".join(struct.pack("<h", int(sample)) for sample in samples)
    num_channels = 1
    bits_per_sample = 16
    byte_rate = sample_rate * num_channels * (bits_per_sample // 8)
    block_align = num_channels * (bits_per_sample // 8)
    fmt_chunk = struct.pack(
        "<4sIHHIIHH",
        b"fmt ",
        16,
        1,
        num_channels,
        sample_rate,
        byte_rate,
        block_align,
        bits_per_sample,
    )
    data_chunk = struct.pack("<4sI", b"data", len(pcm_data)) + pcm_data
    riff_size = 4 + len(fmt_chunk) + len(data_chunk)
    return struct.pack("<4sI4s", b"RIFF", riff_size, b"WAVE") + fmt_chunk + data_chunk


__all__ = [
    "MULTIMODAL_EVAL_PROVENANCE_ALLOWED_KEYS",
    "MULTIMODAL_EVAL_TRIAGE_ALLOWED_KEYS",
    "MULTIMODAL_EVAL_TRIAGE_DECISIONS",
    "build_minimal_png_bytes",
    "build_minimal_wav_bytes",
    "validate_evaluation_triage_entry",
]
