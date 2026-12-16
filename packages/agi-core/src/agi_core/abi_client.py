"""Carregador e validador dos ABIs publicados de `arkhe-chain/contracts/agi-n1/`.

Garante que `quadratic-agi` consome apenas os ABIs canônicos publicados sem
duplicação de contratos Solidity e verifica a integridade SHA-256 de cada ABI.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_ABI_DIR = Path(__file__).resolve().parent / "abi"

CANONICAL_CONTRACTS: tuple[str, ...] = (
    "AgiN1GateFacade",
    "ModelRegistry",
    "N1EpisodeAnchor",
    "SafetyPlane",
)

REQUIRED_CONTRACTS: tuple[str, ...] = CANONICAL_CONTRACTS


@dataclass(frozen=True)
class PublishedContractABI:
    """Representação imutável de um ABI publicado e verificado por SHA-256."""

    name: str
    source: str
    sha256: str
    abi: tuple[dict[str, Any], ...]

    @property
    def function_names(self) -> frozenset[str]:
        return frozenset(
            str(item["name"])
            for item in self.abi
            if item.get("type") == "function" and "name" in item
        )

    @property
    def event_names(self) -> frozenset[str]:
        return frozenset(
            str(item["name"]) for item in self.abi if item.get("type") == "event" and "name" in item
        )

    def require_functions(self, *names: str) -> None:
        missing = [name for name in names if name not in self.function_names]
        if missing:
            raise ValueError(f"ABI '{self.name}' não expõe funções obrigatórias: {missing}")

    def require_events(self, *names: str) -> None:
        missing = [name for name in names if name not in self.event_names]
        if missing:
            raise ValueError(f"ABI '{self.name}' não expõe eventos obrigatórios: {missing}")


class AgiN1ABIRegistry:
    """Registro somente leitura dos ABIs canônicos publicados pelo `arkhe-chain`."""

    def __init__(self, abi_dir: Path | None = None) -> None:
        self.abi_dir = abi_dir or DEFAULT_ABI_DIR
        self._manifest: dict[str, Any] = {}
        self._contracts: dict[str, PublishedContractABI] = {}
        self._load_and_verify()

    def _load_and_verify(self) -> None:
        manifest_path = self.abi_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Manifesto de ABI ausente: {manifest_path}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("source_repo") != "rafael-arkhe/arkhe-chain":
            raise ValueError("Manifesto de ABI deve referenciar rafael-arkhe/arkhe-chain")
        if manifest.get("schema_version") != "agi-n1-abi-v1":
            raise ValueError(
                f"schema_version inesperado no manifesto de ABI: {manifest.get('schema_version')!r}"
            )

        contracts_meta = manifest.get("contracts")
        if not isinstance(contracts_meta, dict):
            raise TypeError("Campo 'contracts' ausente ou inválido em manifest.json")

        for name in REQUIRED_CONTRACTS:
            if name not in contracts_meta:
                raise ValueError(f"Contrato obrigatório ausente no manifesto de ABI: {name}")

        for name, meta in contracts_meta.items():
            abi_file_key = meta.get("file") or meta.get("abi_file")
            if not abi_file_key:
                raise ValueError(f"Campo 'file' ausente no manifesto de ABI para {name}")
            abi_file = (self.abi_dir / str(abi_file_key)).resolve()
            if not abi_file.is_file():
                raise FileNotFoundError(f"Arquivo ABI ausente para {name}: {abi_file}")
            raw_bytes = abi_file.read_bytes()
            raw_payload = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(raw_payload, dict) and isinstance(raw_payload.get("abi"), list):
                raw_abi = raw_payload["abi"]
            elif isinstance(raw_payload, list):
                raw_abi = raw_payload
            else:
                raise TypeError(f"Formato ABI inválido para {name}: {abi_file}")
            canonical = json.dumps(raw_abi, separators=(",", ":"), sort_keys=True)
            actual_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            expected_sha256 = str(meta.get("abi_sha256") or meta.get("sha256") or "")
            if not expected_sha256 or actual_sha256 != expected_sha256:
                raise ValueError(
                    f"Divergência abi_sha256 no ABI '{name}': esperado={expected_sha256}, obtido={actual_sha256}"
                )
            expected_file_sha256 = meta.get("file_sha256")
            if expected_file_sha256 is not None:
                actual_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                if actual_file_sha256 != str(expected_file_sha256):
                    raise ValueError(
                        f"Divergência file_sha256 no ABI '{name}': "
                        f"esperado={expected_file_sha256}, obtido={actual_file_sha256}"
                    )
            self._contracts[name] = PublishedContractABI(
                name=name,
                source=str(meta["source"]),
                sha256=actual_sha256,
                abi=tuple(raw_abi),
            )

        self._manifest = manifest

    @property
    def manifest(self) -> dict[str, Any]:
        return dict(self._manifest)

    def get(self, contract_name: str) -> PublishedContractABI:
        if contract_name not in self._contracts:
            raise KeyError(f"ABI não publicado para contrato: {contract_name}")
        return self._contracts[contract_name]

    def verify_stage_contracts(self) -> dict[str, str]:
        """Valida que todos os ABIs exigidos pelos Estágios 0 a 3 expõem as funções e eventos canônicos."""
        facade = self.get("AgiN1GateFacade")
        facade.require_functions(
            "evaluateProposal",
            "evaluateProposalWithCompliance",
            "computeSigningDigest",
        )
        facade.require_events("AgiN1ReceiptSealed")

        self.get("SafetyPlane").require_functions(
            "evaluateAction",
            "evaluateCompliance",
            "registerConsentScope",
            "revokeConsentScope",
            "containsRawPiiPattern",
        )
        self.get("ModelRegistry").require_functions(
            "registerModel",
            "pinModelVersion",
            "promote",
            "resolve",
            "resolvePinned",
            "versionHistoryCount",
            "versionHistoryAt",
        )
        self.get("N1EpisodeAnchor").require_functions(
            "anchorN1Episode",
            "computeHumanDecisionDigest",
            "isEpisodeFinalized",
            "verifyFinalizedEpisode",
            "getFinalizedEpisode",
            "getFinalizedEpisodeByReceipt",
        )
        return {name: contract.sha256 for name, contract in sorted(self._contracts.items())}
