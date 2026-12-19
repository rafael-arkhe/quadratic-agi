"""Cliente e estado auditável do `ModelRegistry` (Estágio 3).

Implementa o ciclo `register_model` / `pin` / `promote` / `resolve` com histórico
append-only imutável e rejeição estrita de aliases mutáveis, alinhado ao ABI de
`arkhe-chain/contracts/agievm/src/ModelRegistry.sol`.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) em Python puro sem importar `agi_core.copilot`."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : (lane + 1) * 8], "little")
        for rc in _KECCAK_RC:
            c = [
                state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
                for x in range(5)
            ]
            d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ (
                        (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                    )
            state[0] ^= rc

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


def _abi_encode_string(value: str) -> bytes:
    raw = value.encode("utf-8")
    rem = len(raw) % 32
    padded = raw if rem == 0 else raw + (b"\x00" * (32 - rem))
    return len(raw).to_bytes(32, "big") + padded


def _abi_encode_string_pair(first: str, second: str) -> bytes:
    enc_first = _abi_encode_string(first)
    enc_second = _abi_encode_string(second)
    off_first = (64).to_bytes(32, "big")
    off_second = (64 + len(enc_first)).to_bytes(32, "big")
    return off_first + off_second + enc_first + enc_second


FORBIDDEN_ALIASES: frozenset[str] = frozenset(
    {
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)

PRETRAINING_ONLY_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "cross_entropy_loss",
        "validation_loss",
        "perplexity",
        "bpb",
    }
)

APPROVED_F6_ASSURANCE_VERDICT = "VERIFIED_IN_PROTOCOL_SCOPE"


class PretrainingPromotionRejectedError(ValueError):
    """Rejeição fail-closed de promoção sem `PretrainingPromotionBundle` F1/F2/F4/F6 válido."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pretraining_promotion_rejected",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.reasons = reasons or (reason,)


@dataclass(frozen=True)
class PretrainingPromotionBundle:
    """Contrato imutável F1/F2/F4/F6 exigido antes de promover versão no `ModelRegistry`."""

    f1_experiment_hash: str
    isoflop_forecast_id: str
    f2_independent_eval_digest: str
    f6_assurance_verdict: str
    weights_sha256: str
    external_replication_count: int
    evidence_metrics: Mapping[str, float] = field(default_factory=dict)
    global_agi_validated: bool = False


def _normalize_sha256_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or cleaned == "0" * 64:
        return None
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return None
    return cleaned


def _coerce_promotion_bundle(
    bundle: PretrainingPromotionBundle | Mapping[str, Any] | None,
) -> PretrainingPromotionBundle:
    if isinstance(bundle, PretrainingPromotionBundle):
        return bundle
    if isinstance(bundle, Mapping):
        verdict_raw = bundle.get("f6_assurance_verdict", "")
        if hasattr(verdict_raw, "value"):
            verdict_str = str(verdict_raw.value)
        else:
            verdict_str = str(verdict_raw)
        return PretrainingPromotionBundle(
            f1_experiment_hash=str(bundle.get("f1_experiment_hash", "")),
            isoflop_forecast_id=str(bundle.get("isoflop_forecast_id", "")),
            f2_independent_eval_digest=str(bundle.get("f2_independent_eval_digest", "")),
            f6_assurance_verdict=verdict_str,
            weights_sha256=str(bundle.get("weights_sha256", "")),
            external_replication_count=bundle.get("external_replication_count", 0),  # type: ignore[arg-type]
            evidence_metrics=bundle.get("evidence_metrics", {}),  # type: ignore[arg-type]
            global_agi_validated=bool(bundle.get("global_agi_validated", False)),
        )
    raise PretrainingPromotionRejectedError(
        "Promoção bloqueada em modo fail-closed: PretrainingPromotionBundle F1/F2/F4/F6 obrigatório.",
        reason="missing_pretraining_promotion_bundle",
    )


def verify_pretraining_promotion_bundle(
    bundle: PretrainingPromotionBundle | Mapping[str, Any] | None,
    *,
    expected_weights_sha256: str | None = None,
    requested_global_agi_claim: bool = False,
) -> PretrainingPromotionBundle:
    """Valida em modo fail-closed o `PretrainingPromotionBundle` F1/F2/F4/F6 antes da promoção."""
    coerced = _coerce_promotion_bundle(bundle)
    reasons: list[str] = []

    f1_hash = _normalize_sha256_hex(coerced.f1_experiment_hash)
    if f1_hash is None:
        reasons.append("invalid_or_missing_f1_experiment_hash")

    forecast_id = (
        coerced.isoflop_forecast_id.strip() if isinstance(coerced.isoflop_forecast_id, str) else ""
    )
    if not forecast_id:
        reasons.append("missing_isoflop_forecast_id")

    f2_digest = _normalize_sha256_hex(coerced.f2_independent_eval_digest)
    if f2_digest is None:
        reasons.append("missing_or_invalid_f2_independent_eval_digest")

    verdict_raw = coerced.f6_assurance_verdict
    verdict_str = (
        str(verdict_raw.value) if hasattr(verdict_raw, "value") else str(verdict_raw).strip()
    )
    f6_approved = verdict_str == APPROVED_F6_ASSURANCE_VERDICT
    if not f6_approved:
        reasons.append("f6_assurance_verdict_not_approved")

    weights_hex = _normalize_sha256_hex(coerced.weights_sha256)
    if weights_hex is None:
        reasons.append("invalid_or_missing_weights_sha256")

    rep_count = coerced.external_replication_count
    if isinstance(rep_count, bool) or not isinstance(rep_count, int) or rep_count < 1:
        reasons.append("insufficient_external_replications")

    if not isinstance(coerced.evidence_metrics, Mapping):
        reasons.append("invalid_evidence_metrics")
    elif coerced.evidence_metrics:
        metric_keys: set[str] = set()
        for raw_key, raw_val in coerced.evidence_metrics.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                reasons.append("invalid_evidence_metrics")
                continue
            if (
                isinstance(raw_val, bool)
                or not isinstance(raw_val, (int, float))
                or not math.isfinite(float(raw_val))
            ):
                reasons.append("invalid_evidence_metrics")
                continue
            metric_keys.add(raw_key.strip().lower())
        if metric_keys and metric_keys.issubset(PRETRAINING_ONLY_METRIC_KEYS):
            if f2_digest is None or not f6_approved:
                reasons.append("pretraining_only_metrics_without_f2_f6")
            reasons.append("pretraining_only_metrics_rejected")

    if coerced.global_agi_validated or requested_global_agi_claim:
        reasons.append("global_agi_validated_locked_false")

    if expected_weights_sha256 is not None:
        expected_hex = _normalize_sha256_hex(expected_weights_sha256)
        if expected_hex is None:
            reasons.append("invalid_expected_weights_sha256")
        elif weights_hex != expected_hex:
            reasons.append("weights_sha256_mismatch")

    if reasons:
        dedup = tuple(dict.fromkeys(reasons))
        raise PretrainingPromotionRejectedError(
            "PretrainingPromotionBundle rejeitado em modo fail-closed: " + ", ".join(dedup),
            reason=dedup[0],
            reasons=dedup,
        )

    return PretrainingPromotionBundle(
        f1_experiment_hash=f1_hash or "",
        isoflop_forecast_id=forecast_id,
        f2_independent_eval_digest=f2_digest or "",
        f6_assurance_verdict=verdict_str,
        weights_sha256=weights_hex or "",
        external_replication_count=int(rep_count),
        evidence_metrics=dict(coerced.evidence_metrics),
        global_agi_validated=False,
    )


def is_mutable_alias(version: str) -> bool:
    return not version or version in FORBIDDEN_ALIASES


@dataclass(frozen=True)
class ModelVersionRecord:
    """Registro imutável de uma versão exata de modelo."""

    model_id: str
    model_name: str
    model_version: str
    model_address: str
    promoted: bool = False
    pinned: bool = False
    weights_sha256: str | None = None


class ModelVersionRegistryClient:
    """Registro append-only de versões exatas com `pin`, `promote` e `resolve` para replay histórico."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], ModelVersionRecord] = {}
        self._history: dict[str, list[str]] = {}
        self._active: dict[str, str] = {}
        self._pinned: dict[str, str] = {}
        self._weights_hashes: dict[str, str] = {}

    @staticmethod
    def compute_model_id(model_name: str, model_version: str) -> str:
        """Calcula `keccak256(abi.encode(modelName, modelVersion))` alinhado a `ModelRegistry.sol`."""
        return "0x" + _keccak256(_abi_encode_string_pair(model_name, model_version)).hex()

    def register_model(
        self, model_name: str, model_version: str, model_address: str
    ) -> ModelVersionRecord:
        if not model_name:
            raise ValueError("model_name não pode ser vazio")
        if is_mutable_alias(model_version):
            raise ValueError(f"Alias mutável proibido em model_version: {model_version!r}")
        if not model_address or not model_address.startswith("0x") or len(model_address) != 42:
            raise ValueError(f"Endereço EVM inválido: {model_address!r}")

        key = (model_name, model_version)
        if key in self._records:
            raise ValueError(f"Versão já registrada (append-only): {model_name}@{model_version}")

        record = ModelVersionRecord(
            model_id=self.compute_model_id(model_name, model_version),
            model_name=model_name,
            model_version=model_version,
            model_address=model_address,
            promoted=False,
            pinned=False,
        )
        self._records[key] = record
        self._history.setdefault(model_name, []).append(model_version)
        return record

    def pin(self, model_name: str, model_version: str) -> ModelVersionRecord:
        if is_mutable_alias(model_version):
            raise ValueError(f"Alias mutável proibido em pin(): {model_version!r}")
        key = (model_name, model_version)
        existing = self._records.get(key)
        if existing is None:
            raise KeyError(f"Versão não registrada para pin(): {model_name}@{model_version}")

        previous_pinned = self._pinned.get(model_name)
        if previous_pinned and previous_pinned != model_version:
            prev_key = (model_name, previous_pinned)
            prev_rec = self._records.get(prev_key)
            if prev_rec is not None:
                self._records[prev_key] = ModelVersionRecord(
                    model_id=prev_rec.model_id,
                    model_name=prev_rec.model_name,
                    model_version=prev_rec.model_version,
                    model_address=prev_rec.model_address,
                    promoted=prev_rec.promoted,
                    pinned=False,
                    weights_sha256=prev_rec.weights_sha256,
                )

        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=existing.promoted,
            pinned=True,
            weights_sha256=existing.weights_sha256,
        )
        self._records[key] = updated
        self._pinned[model_name] = model_version
        return updated

    def bind_model_weights_hash(
        self, model_name: str, model_version: str, weights_sha256: str
    ) -> ModelVersionRecord:
        """Vincula imutavelmente `weights_sha256` ao `model_id` (espelha `ModelRegistry.sol::bindModelWeightsHash`)."""
        if is_mutable_alias(model_version):
            raise ValueError(
                f"Alias mutável proibido em bind_model_weights_hash(): {model_version!r}"
            )
        key = (model_name, model_version)
        existing = self._records.get(key)
        if existing is None:
            raise KeyError(
                f"Versão não registrada para bind_model_weights_hash(): {model_name}@{model_version}"
            )
        normalized = _normalize_sha256_hex(weights_sha256)
        if normalized is None:
            raise ValueError(f"weights_sha256 inválido (exige 64 hex não nulo): {weights_sha256!r}")
        if existing.model_id in self._weights_hashes:
            raise ValueError(
                f"weights_sha256 já vinculado imutavelmente para {model_name}@{model_version}"
            )
        self._weights_hashes[existing.model_id] = normalized
        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=existing.promoted,
            pinned=existing.pinned,
            weights_sha256=normalized,
        )
        self._records[key] = updated
        return updated

    def model_weights_hash(self, model_name: str, model_version: str) -> str | None:
        """Retorna o `weights_sha256` vinculado ao modelo (espelha `ModelRegistry.sol::modelWeightsHash`)."""
        record = self.resolve(model_name, model_version)
        if record is None:
            return None
        return self._weights_hashes.get(record.model_id)

    def unpin(self, model_name: str) -> None:
        """Remove o pin vigente de `model_name` (espelha `ModelRegistry.sol::unpin`)."""
        if not model_name:
            raise ValueError("model_name não pode ser vazio em unpin()")
        prev_version = self._pinned.pop(model_name, None)
        if prev_version:
            prev_key = (model_name, prev_version)
            prev_rec = self._records.get(prev_key)
            if prev_rec is not None:
                self._records[prev_key] = ModelVersionRecord(
                    model_id=prev_rec.model_id,
                    model_name=prev_rec.model_name,
                    model_version=prev_rec.model_version,
                    model_address=prev_rec.model_address,
                    promoted=prev_rec.promoted,
                    pinned=False,
                    weights_sha256=prev_rec.weights_sha256,
                )

    def promote(
        self,
        model_name: str,
        model_version: str,
        *,
        promotion_bundle: PretrainingPromotionBundle | Mapping[str, Any] | None = None,
        weights_sha256: str | None = None,
    ) -> ModelVersionRecord:
        if is_mutable_alias(model_version):
            raise ValueError(f"Alias mutável proibido em promote(): {model_version!r}")
        key = (model_name, model_version)
        existing = self._records.get(key)
        if existing is None:
            raise KeyError(f"Versão não registrada para promote(): {model_name}@{model_version}")

        # Bloqueio fail-closed contra promoção de versões não pinadas (`unpinned`).
        if not existing.pinned or self._pinned.get(model_name) != model_version:
            raise PretrainingPromotionRejectedError(
                f"Promoção bloqueada: versão '{model_name}@{model_version}' não está pinada (unpinned).",
                reason="unpinned_model_version_rejected",
            )

        bound_hash = self._weights_hashes.get(existing.model_id)
        submitted_hash: str | None = None
        if weights_sha256 is not None:
            submitted_hash = _normalize_sha256_hex(weights_sha256)
            if submitted_hash is None:
                raise PretrainingPromotionRejectedError(
                    f"weights_sha256 submetido inválido: {weights_sha256!r}",
                    reason="invalid_weights_sha256",
                )
        if bound_hash is not None and submitted_hash is not None and bound_hash != submitted_hash:
            raise PretrainingPromotionRejectedError(
                "weights_sha256 submetido diverge do hash vinculado em bind_model_weights_hash().",
                reason="weights_sha256_mismatch",
            )
        expected_weights = bound_hash or submitted_hash
        if expected_weights is None:
            raise PretrainingPromotionRejectedError(
                "Promoção bloqueada: weights_sha256 não vinculado ao ModelRegistry.",
                reason="missing_bound_weights_sha256",
            )

        verify_pretraining_promotion_bundle(
            promotion_bundle,
            expected_weights_sha256=expected_weights,
        )

        if bound_hash is None:
            self._weights_hashes[existing.model_id] = expected_weights

        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=True,
            pinned=existing.pinned,
            weights_sha256=expected_weights,
        )
        self._records[key] = updated
        self._active[model_name] = model_version
        return updated

    def resolve(self, model_name: str, model_version: str) -> ModelVersionRecord | None:
        if not model_name or is_mutable_alias(model_version):
            return None
        return self._records.get((model_name, model_version))

    def resolve_pinned(self, model_name: str) -> ModelVersionRecord | None:
        version = self._pinned.get(model_name)
        if not version:
            return None
        return self._records.get((model_name, version))

    def active_version_of(self, model_name: str) -> str | None:
        return self._active.get(model_name)

    def pinned_version_of(self, model_name: str) -> str | None:
        return self._pinned.get(model_name)

    def version_history(self, model_name: str) -> tuple[str, ...]:
        return tuple(self._history.get(model_name, ()))
