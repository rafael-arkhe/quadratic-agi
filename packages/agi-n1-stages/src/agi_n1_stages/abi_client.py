"""Carregador e validador dos ABIs publicados de `arkhe-chain/contracts/agi-n1/`.

Garante que `quadratic-agi` consome apenas os ABIs canônicos publicados sem
duplicação de contratos Solidity e verifica a integridade SHA-256 de cada ABI.
"""

from __future__ import annotations

import hashlib
import pickletools
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agi_n1_stages.governance.schema import (
    dumps_strict_json,
    loads_strict_json,
    loads_strict_json_object,
)

_FORBIDDEN_PICKLE_SUFFIXES: frozenset[str] = frozenset({".pkl", ".pickle", ".dill", ".joblib"})
_PICKLE_PROTO_2_5: tuple[bytes, ...] = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")


def _assert_not_pickle_artifact(raw_bytes: bytes, source_path: Path) -> None:
    if any(s.lower() in _FORBIDDEN_PICKLE_SUFFIXES for s in source_path.suffixes):
        raise ValueError(f"FAIL_CLOSED: extensão pickle proibida rejeitada em ABI: {source_path}")
    if len(raw_bytes) >= 2 and raw_bytes[:2] in _PICKLE_PROTO_2_5:
        raise ValueError(
            f"FAIL_CLOSED: magic bytes de pickle detectados no artefato ABI: {source_path}"
        )
    if len(raw_bytes) >= 2 and raw_bytes[-1] == 0x2E:
        try:
            ops = [op.name for op, _arg, _pos in pickletools.genops(raw_bytes)]
            if len(ops) >= 2 and ops[-1] == "STOP":
                raise ValueError(
                    f"FAIL_CLOSED: stream de opcodes pickle detectado no artefato ABI: {source_path}"
                )
        except (ValueError, KeyError, IndexError, EOFError) as exc:
            if isinstance(exc, ValueError) and str(exc).startswith("FAIL_CLOSED:"):
                raise


DEFAULT_ABI_DIR = Path(__file__).resolve().parent / "abi"
EXPECTED_SCHEMA_VERSION = "agi-n1-abi-v1"
_ADAPTER_DEPRECATION_STAGE = "agi-n1-facade-compat-v1"
_ADAPTER_SUNSET_RELEASE = "0.2.0"
_ADAPTER_REMOVAL_DEADLINE = "2027-03-31"

CANONICAL_CONTRACTS: tuple[str, ...] = (
    "AgiN1GateFacade",
    "ModelRegistry",
    "N1EpisodeAnchor",
    "SafetyPlane",
)

REQUIRED_CONTRACTS: tuple[str, ...] = CANONICAL_CONTRACTS

LEGACY_CONTRACT_ALIASES: dict[str, str] = {
    "AgiN1ActionGate": "AgiN1GateFacade",
    "AgiN1SafetyPlane": "SafetyPlane",
    "AgiN1Stage3SafetyPlane": "SafetyPlane",
    "ModelVersionRegistry": "ModelRegistry",
}


@dataclass(frozen=True)
class PublishedContractABI:
    """Representação imutável de um ABI publicado e verificado por SHA-256."""

    name: str
    source: str
    sha256: str
    abi: tuple[dict[str, Any], ...]
    file_sha256: str = ""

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

        manifest_bytes = manifest_path.read_bytes()
        _assert_not_pickle_artifact(manifest_bytes, manifest_path)
        manifest = loads_strict_json_object(
            manifest_bytes.decode("utf-8"),
            context="manifest.json",
        )
        if manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
            raise ValueError(
                f"schema_version inesperado em manifest.json: {manifest.get('schema_version')!r}"
            )
        if manifest.get("source_repo") != "rafael-arkhe/arkhe-chain":
            raise ValueError("Manifesto de ABI deve referenciar rafael-arkhe/arkhe-chain")

        contracts_meta = manifest.get("contracts")
        if not isinstance(contracts_meta, dict):
            raise TypeError("Campo 'contracts' ausente ou inválido em manifest.json")

        for name in REQUIRED_CONTRACTS:
            if name not in contracts_meta:
                raise ValueError(f"Contrato obrigatório ausente no manifesto de ABI: {name}")

        unexpected = sorted(set(contracts_meta.keys()) - set(REQUIRED_CONTRACTS))
        if unexpected:
            raise ValueError(f"Contratos não canônicos presentes no manifesto de ABI: {unexpected}")

        for name, meta in contracts_meta.items():
            file_name = str(meta["file"])
            abi_file = (self.abi_dir / file_name).resolve()
            if not abi_file.is_file():
                raise FileNotFoundError(f"Arquivo ABI ausente para {name}: {abi_file}")
            raw_bytes = abi_file.read_bytes()
            _assert_not_pickle_artifact(raw_bytes, abi_file)
            actual_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            expected_file_sha256 = str(meta["file_sha256"])
            if actual_file_sha256 != expected_file_sha256:
                raise ValueError(
                    f"Divergência file_sha256 no ABI '{name}': esperado={expected_file_sha256}, obtido={actual_file_sha256}"
                )

            parsed = loads_strict_json(raw_bytes.decode("utf-8"))
            if isinstance(parsed, dict) and isinstance(parsed.get("abi"), list):
                if parsed.get("schema_version") != EXPECTED_SCHEMA_VERSION:
                    raise ValueError(
                        f"schema_version inesperado em {file_name}: {parsed.get('schema_version')!r}"
                    )
                raw_abi = parsed["abi"]
            else:
                raise TypeError(f"Formato ABI inválido para {name}: {abi_file}")

            canonical = dumps_strict_json(
                raw_abi,
                separators=(",", ":"),
                sort_keys=True,
                ensure_ascii=True,
            )
            actual_abi_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            expected_abi_sha256 = str(meta["abi_sha256"])
            if actual_abi_sha256 != expected_abi_sha256:
                raise ValueError(
                    f"Divergência abi_sha256 no ABI '{name}': esperado={expected_abi_sha256}, obtido={actual_abi_sha256}"
                )
            if parsed.get("abi_sha256") != actual_abi_sha256:
                raise ValueError(
                    f"Divergência abi_sha256 interno em {file_name}: "
                    f"declarado={parsed.get('abi_sha256')}, obtido={actual_abi_sha256}"
                )
            self._contracts[name] = PublishedContractABI(
                name=name,
                source=str(meta["source"]),
                sha256=actual_abi_sha256,
                abi=tuple(raw_abi),
                file_sha256=actual_file_sha256,
            )

        self._manifest = manifest

    @property
    def manifest(self) -> dict[str, Any]:
        return dict(self._manifest)

    def get(self, contract_name: str) -> PublishedContractABI:
        resolved_name = contract_name
        if contract_name not in self._contracts and contract_name in LEGACY_CONTRACT_ALIASES:
            resolved_name = LEGACY_CONTRACT_ALIASES[contract_name]
            warnings.warn(
                (
                    f"Adaptador temporário ({_ADAPTER_DEPRECATION_STAGE}): '{contract_name}' está "
                    f"depreciado em favor de '{resolved_name}' e será removido na release "
                    f"{_ADAPTER_SUNSET_RELEASE} (prazo máximo: {_ADAPTER_REMOVAL_DEADLINE})."
                ),
                DeprecationWarning,
                stacklevel=2,
            )
        if resolved_name not in self._contracts:
            raise KeyError(f"ABI não publicado para contrato: {contract_name}")
        return self._contracts[resolved_name]

    def verify_stage_contracts(self) -> dict[str, str]:
        """Valida que todos os ABIs canônicos exigidos pelos Estágios 0 a 3 expõem as funções e eventos esperados."""
        facade = self.get("AgiN1GateFacade")
        facade.require_functions(
            "computeSigningDigest",
            "evaluateProposalWithCompliance",
            "evaluateAndAnchorWithCompliance",
            "isReceiptSealed",
            "getSealedReceipt",
        )
        facade.require_events("AgiN1ReceiptSealed")

        self.get("SafetyPlane").require_functions(
            "isActionAllowed",
            "evaluateAction",
            "evaluateCompliance",
            "registerConsentScope",
            "revokeConsentScope",
            "containsRawPiiPattern",
            "recordSignedSafetyVeto",
        )
        self.get("ModelRegistry").require_functions(
            "computeModelId",
            "registerModel",
            "registerModelVersion",
            "pinModelVersion",
            "promote",
            "resolve",
            "resolveVersion",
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
