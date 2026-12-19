"""Cliente e estado auditável do `ModelRegistry` (Estágio 3).

Implementa o ciclo `register_model` / `pin` / `promote` / `resolve` com histórico
append-only imutável e rejeição estrita de aliases mutáveis, alinhado ao ABI de
`arkhe-chain/contracts/agievm/src/ModelRegistry.sol`.
"""

from __future__ import annotations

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


def verify_pretraining_promotion_bundle(
    bundle: PretrainingPromotionBundle | Mapping[str, Any] | None,
    *,
    expected_weights_sha256: str | None = None,
    requested_global_agi_claim: bool = False,
) -> PretrainingPromotionBundle:
    """Assinatura fail-closed do guard de promoção F1/F2/F4/F6 em `model_registry.py`."""
    raise NotImplementedError("Implementação fail-closed fornecida no Commit 2.")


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

        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=existing.promoted,
            pinned=True,
        )
        self._records[key] = updated
        self._pinned[model_name] = model_version
        return updated

    def bind_model_weights_hash(
        self, model_name: str, model_version: str, weights_sha256: str
    ) -> ModelVersionRecord:
        """Vincula imutavelmente `weights_sha256` ao `model_id` (espelha `ModelRegistry.sol::bindModelWeightsHash`)."""
        raise NotImplementedError("Implementação fail-closed fornecida no Commit 2.")

    def model_weights_hash(self, model_name: str, model_version: str) -> str | None:
        """Retorna o `weights_sha256` vinculado ao modelo (espelha `ModelRegistry.sol::modelWeightsHash`)."""
        record = self.resolve(model_name, model_version)
        if record is None:
            return None
        return self._weights_hashes.get(record.model_id)

    def unpin(self, model_name: str) -> None:
        """Remove o pin vigente de `model_name` (espelha `ModelRegistry.sol::unpin`)."""
        raise NotImplementedError("Implementação fail-closed fornecida no Commit 2.")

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
        if promotion_bundle is not None or weights_sha256 is not None:
            raise NotImplementedError("Guard fail-closed de promoção fornecido no Commit 2.")

        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=True,
            pinned=existing.pinned,
            weights_sha256=existing.weights_sha256,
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
