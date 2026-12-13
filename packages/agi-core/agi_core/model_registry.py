"""Cliente e estado auditável do `ModelVersionRegistry` (Estágio 3).

Implementa o ciclo `register_model` / `pin` / `promote` / `resolve` com histórico
append-only imutável e rejeição estrita de aliases mutáveis, alinhado ao ABI de
`arkhe-chain/contracts/agi-n1/ModelVersionRegistry.sol`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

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


class ModelVersionRegistryClient:
    """Registro append-only de versões exatas com `pin`, `promote` e `resolve` para replay histórico."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], ModelVersionRecord] = {}
        self._history: dict[str, list[str]] = {}
        self._active: dict[str, str] = {}
        self._pinned: dict[str, str] = {}

    @staticmethod
    def compute_model_id(model_name: str, model_version: str) -> str:
        return (
            "0x" + hashlib.sha256(f"{model_name}:{model_version}".encode()).hexdigest()
        )

    def register_model(
        self, model_name: str, model_version: str, model_address: str
    ) -> ModelVersionRecord:
        if not model_name:
            raise ValueError("model_name não pode ser vazio")
        if is_mutable_alias(model_version):
            raise ValueError(
                f"Alias mutável proibido em model_version: {model_version!r}"
            )
        if (
            not model_address
            or not model_address.startswith("0x")
            or len(model_address) != 42
        ):
            raise ValueError(f"Endereço EVM inválido: {model_address!r}")

        key = (model_name, model_version)
        if key in self._records:
            raise ValueError(
                f"Versão já registrada (append-only): {model_name}@{model_version}"
            )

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
            raise KeyError(
                f"Versão não registrada para pin(): {model_name}@{model_version}"
            )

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

    def promote(self, model_name: str, model_version: str) -> ModelVersionRecord:
        if is_mutable_alias(model_version):
            raise ValueError(f"Alias mutável proibido em promote(): {model_version!r}")
        key = (model_name, model_version)
        existing = self._records.get(key)
        if existing is None:
            raise KeyError(
                f"Versão não registrada para promote(): {model_name}@{model_version}"
            )

        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=True,
            pinned=existing.pinned,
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
