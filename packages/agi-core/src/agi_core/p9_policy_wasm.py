"""Consumidor *fail-closed* da política P9 e recibos `SPT-Txn` via WASM (`wasmi`) em `agi-core`.

Empacota e valida por SHA-256 o mesmo artefato zero-import `arkhe_policy_p9_spt_txn.wasm`
compilado em `rafael-arkhe/arkhe-chain` (`verification/crates/arkhe-policy-verify-wasm`),
executando-o via runner host `wasmi` (`arkhe-p9-wasmi`) para garantir paridade
cross-language bit a bit com `arkhe-kernel`.

INVARIANTE CONSTITUCIONAL:
- Nunca importa `agi_core.copilot`.
- Nunca faz fallback permissivo quando o binário `wasmi` ou o artefato `.wasm` estão
  ausentes ou adulterados (rejeição estrita com prefixo `FAIL_CLOSED:`).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

PINNED_P9_POLICY_WASM_SHA256: str = (
    "7dafe836e057f9b8d12e34c2e5f11ee64b7a0a4c8a799b4a63778ee26d97391a"
)
EXPECTED_P9_WASM_ABI_VERSION: int = 1
P9_TXN_REQUEST_SCHEMA: str = "arkhe.p9.spt-txn.v1"
SPT_TXN_RECEIPT_SCHEMA: str = "arkhe.p9.spt-txn-receipt.v1"
SPT_TXN_RECEIPT_TYPE: str = "SPT-Txn"
P9_POLICY_VERSION: str = "P9"
P9_WASMI_BIN_ENV: str = "ARKHE_P9_WASMI_BIN"
DEFAULT_WASMI_TIMEOUT_SECS: float = 5.0

EXPECTED_SPT_TXN_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "receipt_type",
        "policy_version",
        "policy_id",
        "verdict",
        "tau_level",
        "operation_id",
        "spt_token_id",
        "principal_id",
        "counterparty_id",
        "currency",
        "amount_cents",
        "capability_scope",
        "nonce",
        "evaluated_at",
        "human_approval_digest",
        "policy_digest",
        "request_digest",
        "receipt_digest",
    }
)

EXPECTED_OUTCOME_KEYS: frozenset[str] = frozenset(
    {
        "policy_version",
        "verdict",
        "rejection_code",
        "policy_digest",
        "request_digest",
        "receipt",
    }
)

REQUIRED_P9_WASM_EXPORTS: tuple[str, ...] = (
    "memory",
    "arkhe_policy_p9_abi_version",
    "arkhe_policy_alloc",
    "arkhe_policy_free",
    "arkhe_policy_p9_policy_digest",
    "arkhe_policy_p9_eval_spt_txn",
    "arkhe_policy_p9_verify_spt_txn",
)

_PACKAGE_WASM_DIR: Path = Path(__file__).resolve().parent / "wasm"
DEFAULT_P9_WASM_PATH: Path = _PACKAGE_WASM_DIR / "arkhe_policy_p9_spt_txn.wasm"
DEFAULT_P9_WASM_MANIFEST_PATH: Path = _PACKAGE_WASM_DIR / "arkhe_policy_p9_spt_txn.sha256.json"


class P9PolicyWasmError(ValueError):
    """Erro determinístico *fail-closed* do consumidor WASM (`wasmi`) da política P9."""


class P9WasmiUnavailableError(P9PolicyWasmError):
    """Erro *fail-closed* quando o binário host `arkhe-p9-wasmi` não está disponível."""


def _strict_json_dumps(obj: Any) -> str:
    try:
        return json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise P9PolicyWasmError(
            f"FAIL_CLOSED: payload P9 não serializável em JSON estrito: {exc}"
        ) from exc


def _reject_non_finite(token: str) -> None:
    raise P9PolicyWasmError(
        f"FAIL_CLOSED: constante JSON não-finita proibida na resposta P9: {token!r}"
    )


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise P9PolicyWasmError(
                "FAIL_CLOSED: ERR_P9_JSON_DUPLICATE_KEY: chave JSON duplicada proibida "
                f"na resposta P9: {key!r}"
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise P9PolicyWasmError(
                "FAIL_CLOSED: ERR_P9_JSON_DUPLICATE_KEY: colisão NFC de chaves JSON "
                f"na resposta P9: {seen_nfc[nfc_key]!r} vs {key!r}"
            )
        seen_nfc[nfc_key] = key
        result[key] = value
    return result


def _strict_json_loads(raw: str) -> Any:
    try:
        return json.loads(
            raw,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_reject_non_finite,
        )
    except P9PolicyWasmError:
        raise
    except (TypeError, ValueError) as exc:
        raise P9PolicyWasmError(f"FAIL_CLOSED: JSON inválido na resposta P9: {exc}") from exc


def _require_strict_str(data: Mapping[str, Any], field: str, context: str) -> str:
    if field not in data:
        raise P9PolicyWasmError(f"FAIL_CLOSED: campo obrigatório ausente em {context}: {field!r}")
    value = data[field]
    if not isinstance(value, str):
        raise P9PolicyWasmError(
            f"FAIL_CLOSED: campo {field!r} em {context} deve ser str, "
            f"recebido {type(value).__name__}."
        )
    return value


def _optional_strict_str(data: Mapping[str, Any], field: str, context: str) -> str | None:
    value = data.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise P9PolicyWasmError(
            f"FAIL_CLOSED: campo opcional {field!r} em {context} deve ser str ou None, "
            f"recebido {type(value).__name__}."
        )
    return value


def _require_strict_int(data: Mapping[str, Any], field: str, context: str) -> int:
    if field not in data:
        raise P9PolicyWasmError(f"FAIL_CLOSED: campo obrigatório ausente em {context}: {field!r}")
    value = data[field]
    if not isinstance(value, int) or isinstance(value, bool):
        raise P9PolicyWasmError(
            f"FAIL_CLOSED: campo {field!r} em {context} deve ser int estrito (não bool), "
            f"recebido {type(value).__name__}."
        )
    return value


def _is_strict_lower_hex_64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


@dataclass(frozen=True)
class P9WasmArtifactInfo:
    """Metadados verificados do artefato WASM P9 pinado."""

    wasm_path: Path
    manifest_path: Path
    sha256: str
    abi_version: int
    size_bytes: int
    exports: tuple[str, ...]


def verify_pinned_p9_wasm_artifact(
    *,
    wasm_path: Path | None = None,
    manifest_path: Path | None = None,
    expected_sha256: str = PINNED_P9_POLICY_WASM_SHA256,
) -> P9WasmArtifactInfo:
    """Valida *fail-closed* o artefato `.wasm` P9 e seu manifesto `.sha256.json`."""
    target_wasm = wasm_path or DEFAULT_P9_WASM_PATH
    target_manifest = manifest_path or DEFAULT_P9_WASM_MANIFEST_PATH

    if not _is_strict_lower_hex_64(expected_sha256):
        raise P9PolicyWasmError(
            "FAIL_CLOSED: expected_sha256 inválido; esperado hex minúsculo de 64 caracteres."
        )
    if not target_wasm.is_file():
        raise P9PolicyWasmError(f"FAIL_CLOSED: artefato WASM P9 ausente em {target_wasm}.")
    if not target_manifest.is_file():
        raise P9PolicyWasmError(
            f"FAIL_CLOSED: manifesto SHA-256 do WASM P9 ausente em {target_manifest}."
        )

    wasm_bytes = target_wasm.read_bytes()
    if len(wasm_bytes) < 8 or wasm_bytes[:4] != b"\x00asm":
        raise P9PolicyWasmError(f"FAIL_CLOSED: cabeçalho mágico WASM inválido em {target_wasm}.")
    actual_sha256 = hashlib.sha256(wasm_bytes).hexdigest()
    if actual_sha256 != expected_sha256:
        raise P9PolicyWasmError(
            "FAIL_CLOSED: divergência de SHA-256 do artefato WASM P9: "
            f"esperado {expected_sha256}, obtido {actual_sha256}."
        )

    manifest = _strict_json_loads(target_manifest.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise P9PolicyWasmError("FAIL_CLOSED: manifesto WASM P9 deve ser um objeto JSON.")
    if manifest.get("sha256") != expected_sha256:
        raise P9PolicyWasmError(
            "FAIL_CLOSED: manifesto WASM P9 diverge do SHA-256 pinado: "
            f"esperado {expected_sha256}, obtido {manifest.get('sha256')!r}."
        )
    if manifest.get("abi_version") != EXPECTED_P9_WASM_ABI_VERSION:
        raise P9PolicyWasmError(
            "FAIL_CLOSED: abi_version divergente no manifesto WASM P9: "
            f"esperado {EXPECTED_P9_WASM_ABI_VERSION}, obtido {manifest.get('abi_version')!r}."
        )
    if manifest.get("imports_allowed") != []:
        raise P9PolicyWasmError(
            "FAIL_CLOSED: manifesto WASM P9 deve proibir imports de host (imports_allowed=[])."
        )
    exports_raw = manifest.get("exports")
    if not isinstance(exports_raw, list) or not all(isinstance(x, str) for x in exports_raw):
        raise P9PolicyWasmError("FAIL_CLOSED: campo 'exports' inválido no manifesto WASM P9.")
    missing = [name for name in REQUIRED_P9_WASM_EXPORTS if name not in exports_raw]
    if missing:
        raise P9PolicyWasmError(
            f"FAIL_CLOSED: manifesto WASM P9 omite exports obrigatórios: {missing!r}."
        )

    return P9WasmArtifactInfo(
        wasm_path=target_wasm,
        manifest_path=target_manifest,
        sha256=actual_sha256,
        abi_version=EXPECTED_P9_WASM_ABI_VERSION,
        size_bytes=len(wasm_bytes),
        exports=tuple(exports_raw),
    )


@dataclass(frozen=True)
class P9Policy:
    """Política transacional P9 controlada exclusivamente pelo host."""

    policy_id: str
    max_amount_cents: int
    period_budget_cents: int
    human_approval_threshold_cents: int
    max_ttl_secs: int
    max_nesting_depth: int
    require_human_approval: bool
    allowed_currencies: tuple[str, ...]
    allowed_counterparties: tuple[str, ...]
    allowed_capabilities: tuple[str, ...]
    allowed_principals: tuple[str, ...]

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "max_amount_cents": self.max_amount_cents,
            "period_budget_cents": self.period_budget_cents,
            "human_approval_threshold_cents": self.human_approval_threshold_cents,
            "max_ttl_secs": self.max_ttl_secs,
            "max_nesting_depth": self.max_nesting_depth,
            "require_human_approval": self.require_human_approval,
            "allowed_currencies": sorted(set(self.allowed_currencies)),
            "allowed_counterparties": sorted(set(self.allowed_counterparties)),
            "allowed_capabilities": sorted(set(self.allowed_capabilities)),
            "allowed_principals": sorted(set(self.allowed_principals)),
        }


@dataclass(frozen=True)
class P9TxnRequest:
    """Requisição transacional P9 vinculada a um token `SPT`."""

    operation_id: str
    spt_token_id: str
    principal_id: str
    counterparty_id: str
    currency: str
    amount_cents: int
    token_ceiling_cents: int
    capability_scope: str
    policy_digest: str
    not_before: int
    expires_at: int
    nonce: str
    schema_version: str = P9_TXN_REQUEST_SCHEMA
    human_approval_digest: str | None = None
    metadata_digest: str | None = None

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "operation_id": self.operation_id,
            "spt_token_id": self.spt_token_id,
            "principal_id": self.principal_id,
            "counterparty_id": self.counterparty_id,
            "currency": self.currency,
            "amount_cents": self.amount_cents,
            "token_ceiling_cents": self.token_ceiling_cents,
            "capability_scope": self.capability_scope,
            "policy_digest": self.policy_digest,
            "not_before": self.not_before,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "human_approval_digest": self.human_approval_digest,
            "metadata_digest": self.metadata_digest,
        }


@dataclass(frozen=True)
class P9TrustedContext:
    """Contexto confiável fornecido pelo host para avaliação P9."""

    policy: P9Policy
    host_now: int
    cumulative_spent_cents: int

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "policy": self.policy.to_wire_dict(),
            "host_now": self.host_now,
            "cumulative_spent_cents": self.cumulative_spent_cents,
        }


@dataclass(frozen=True)
class SptTxnReceipt:
    """Recibo determinístico `SPT-Txn` emitido pela política P9 via WASM (`wasmi`)."""

    schema_version: str
    receipt_type: str
    policy_version: str
    policy_id: str
    verdict: str
    tau_level: str
    operation_id: str
    spt_token_id: str
    principal_id: str
    counterparty_id: str
    currency: str
    amount_cents: int
    capability_scope: str
    nonce: str
    evaluated_at: int
    human_approval_digest: str | None
    policy_digest: str
    request_digest: str
    receipt_digest: str

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "receipt_type": self.receipt_type,
            "policy_version": self.policy_version,
            "policy_id": self.policy_id,
            "verdict": self.verdict,
            "tau_level": self.tau_level,
            "operation_id": self.operation_id,
            "spt_token_id": self.spt_token_id,
            "principal_id": self.principal_id,
            "counterparty_id": self.counterparty_id,
            "currency": self.currency,
            "amount_cents": self.amount_cents,
            "capability_scope": self.capability_scope,
            "nonce": self.nonce,
            "evaluated_at": self.evaluated_at,
            "human_approval_digest": self.human_approval_digest,
            "policy_digest": self.policy_digest,
            "request_digest": self.request_digest,
            "receipt_digest": self.receipt_digest,
        }

    @classmethod
    def from_wire_dict(cls, data: Mapping[str, Any]) -> SptTxnReceipt:
        if not isinstance(data, Mapping):
            raise P9PolicyWasmError("FAIL_CLOSED: recibo SPT-Txn deve ser um objeto JSON.")
        unknown_keys = set(data.keys()) - EXPECTED_SPT_TXN_KEYS
        if unknown_keys:
            raise P9PolicyWasmError(
                "FAIL_CLOSED: campos desconhecidos no recibo SPT-Txn: "
                f"{sorted(map(str, unknown_keys))!r}"
            )

        ctx = "SptTxnReceipt"
        receipt = cls(
            schema_version=_require_strict_str(data, "schema_version", ctx),
            receipt_type=_require_strict_str(data, "receipt_type", ctx),
            policy_version=_require_strict_str(data, "policy_version", ctx),
            policy_id=_require_strict_str(data, "policy_id", ctx),
            verdict=_require_strict_str(data, "verdict", ctx),
            tau_level=_require_strict_str(data, "tau_level", ctx),
            operation_id=_require_strict_str(data, "operation_id", ctx),
            spt_token_id=_require_strict_str(data, "spt_token_id", ctx),
            principal_id=_require_strict_str(data, "principal_id", ctx),
            counterparty_id=_require_strict_str(data, "counterparty_id", ctx),
            currency=_require_strict_str(data, "currency", ctx),
            amount_cents=_require_strict_int(data, "amount_cents", ctx),
            capability_scope=_require_strict_str(data, "capability_scope", ctx),
            nonce=_require_strict_str(data, "nonce", ctx),
            evaluated_at=_require_strict_int(data, "evaluated_at", ctx),
            human_approval_digest=_optional_strict_str(data, "human_approval_digest", ctx),
            policy_digest=_require_strict_str(data, "policy_digest", ctx),
            request_digest=_require_strict_str(data, "request_digest", ctx),
            receipt_digest=_require_strict_str(data, "receipt_digest", ctx),
        )

        if receipt.schema_version != SPT_TXN_RECEIPT_SCHEMA:
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: schema_version inválido no recibo SPT-Txn: {receipt.schema_version!r}"
            )
        if receipt.receipt_type != SPT_TXN_RECEIPT_TYPE:
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: receipt_type inválido no recibo SPT-Txn: {receipt.receipt_type!r}"
            )
        if receipt.policy_version != P9_POLICY_VERSION:
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: policy_version inválido no recibo SPT-Txn: {receipt.policy_version!r}"
            )
        if receipt.verdict != "ALLOW":
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: veredito inválido em recibo SPT-Txn emitido: {receipt.verdict!r}"
            )
        if receipt.tau_level != "PROPOSAL":
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: tau_level inválido em recibo SPT-Txn emitido: {receipt.tau_level!r}"
            )
        if not (
            _is_strict_lower_hex_64(receipt.policy_digest)
            and _is_strict_lower_hex_64(receipt.request_digest)
            and _is_strict_lower_hex_64(receipt.receipt_digest)
        ):
            raise P9PolicyWasmError("FAIL_CLOSED: digests SHA-256 inválidos no recibo SPT-Txn.")
        return receipt


@dataclass(frozen=True)
class P9EvaluationOutcome:
    """Resultado determinístico da avaliação P9 retornada pelo módulo WASM."""

    policy_version: str
    verdict: str
    rejection_code: str | None
    policy_digest: str | None
    request_digest: str | None
    receipt: SptTxnReceipt | None

    @classmethod
    def from_wire_dict(cls, data: Mapping[str, Any]) -> P9EvaluationOutcome:
        if not isinstance(data, Mapping):
            raise P9PolicyWasmError("FAIL_CLOSED: P9EvaluationOutcome deve ser um objeto JSON.")
        unknown_keys = set(data.keys()) - EXPECTED_OUTCOME_KEYS
        if unknown_keys:
            raise P9PolicyWasmError(
                "FAIL_CLOSED: campos desconhecidos em P9EvaluationOutcome: "
                f"{sorted(map(str, unknown_keys))!r}"
            )

        ctx = "P9EvaluationOutcome"
        policy_version = _require_strict_str(data, "policy_version", ctx)
        if policy_version != P9_POLICY_VERSION:
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: policy_version inválido em P9EvaluationOutcome: {policy_version!r}"
            )

        verdict = data.get("verdict")
        if not isinstance(verdict, str) or verdict not in ("ALLOW", "DENY"):
            raise P9PolicyWasmError(f"FAIL_CLOSED: veredito P9 desconhecido: {verdict!r}")

        rejection_code = _optional_strict_str(data, "rejection_code", ctx)
        if verdict == "ALLOW" and rejection_code is not None:
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: veredito ALLOW não pode conter rejection_code: {rejection_code!r}"
            )
        if verdict == "DENY" and (rejection_code is None or not rejection_code.strip()):
            raise P9PolicyWasmError(
                "FAIL_CLOSED: veredito DENY exige rejection_code string não-vazia."
            )

        policy_digest = _optional_strict_str(data, "policy_digest", ctx)
        request_digest = _optional_strict_str(data, "request_digest", ctx)

        raw_receipt = data.get("receipt")
        receipt = None if raw_receipt is None else SptTxnReceipt.from_wire_dict(raw_receipt)
        if verdict == "ALLOW" and receipt is None:
            raise P9PolicyWasmError("FAIL_CLOSED: veredito ALLOW sem recibo SPT-Txn.")
        if verdict == "DENY" and receipt is not None:
            raise P9PolicyWasmError("FAIL_CLOSED: veredito DENY não pode emitir recibo SPT-Txn.")
        return cls(
            policy_version=policy_version,
            verdict=verdict,
            rejection_code=rejection_code,
            policy_digest=policy_digest,
            request_digest=request_digest,
            receipt=receipt,
        )


@runtime_checkable
class WasmiP9Runner(Protocol):
    """Protocolo de execução do módulo WASM P9 sobre o runtime `wasmi`."""

    def invoke(
        self,
        command: Mapping[str, Any],
        *,
        artifact: P9WasmArtifactInfo,
    ) -> Mapping[str, Any]: ...


class SubprocessWasmiP9Runner:
    """Executor *fail-closed* que invoca o binário Rust `arkhe-p9-wasmi` (`wasmi`)."""

    def __init__(
        self,
        binary_path: str | Path | None = None,
        *,
        timeout_secs: float = DEFAULT_WASMI_TIMEOUT_SECS,
    ) -> None:
        self._explicit_binary = Path(binary_path) if binary_path is not None else None
        if timeout_secs <= 0:
            raise P9PolicyWasmError("FAIL_CLOSED: timeout_secs deve ser estritamente positivo.")
        self._timeout_secs = float(timeout_secs)

    def resolve_binary(self) -> Path:
        candidate = self._explicit_binary
        if candidate is None:
            env_val = os.environ.get(P9_WASMI_BIN_ENV, "").strip()
            if env_val:
                candidate = Path(env_val)
        if candidate is None:
            raise P9WasmiUnavailableError(
                f"FAIL_CLOSED: binário host wasmi não configurado; defina {P9_WASMI_BIN_ENV} "
                "apontando para arkhe-p9-wasmi compilado de arkhe-kernel."
            )
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise P9WasmiUnavailableError(
                f"FAIL_CLOSED: binário host wasmi ausente ou não executável em {candidate}."
            )
        return candidate

    def invoke(
        self,
        command: Mapping[str, Any],
        *,
        artifact: P9WasmArtifactInfo,
    ) -> Mapping[str, Any]:
        binary = self.resolve_binary()
        stdin_payload = _strict_json_dumps(dict(command))
        argv: Sequence[str] = (
            str(binary),
            "--wasm",
            str(artifact.wasm_path),
            "--expected-sha256",
            artifact.sha256,
        )
        try:
            proc = subprocess.run(
                argv,
                input=stdin_payload,
                text=True,
                capture_output=True,
                timeout=self._timeout_secs,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: timeout ({self._timeout_secs}s) executando arkhe-p9-wasmi."
            ) from exc
        except OSError as exc:
            raise P9WasmiUnavailableError(
                f"FAIL_CLOSED: falha ao iniciar binário arkhe-p9-wasmi: {exc}"
            ) from exc

        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit={proc.returncode}"
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: arkhe-p9-wasmi falhou (código {proc.returncode}): {detail}"
            )

        parsed = _strict_json_loads(proc.stdout.strip())
        if not isinstance(parsed, dict) or parsed.get("ok") is not True:
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: resposta inválida do runner wasmi P9: {parsed!r}"
            )
        if parsed.get("wasm_sha256") != artifact.sha256:
            raise P9PolicyWasmError(
                "FAIL_CLOSED: runner wasmi reportou SHA-256 divergente do artefato pinado."
            )
        return parsed


class P9PolicyWasmClient:
    """Cliente de alto nível para avaliação da política P9 e recibos `SPT-Txn` via `wasmi`."""

    def __init__(
        self,
        *,
        runner: WasmiP9Runner | None = None,
        wasm_path: Path | None = None,
        manifest_path: Path | None = None,
        expected_sha256: str = PINNED_P9_POLICY_WASM_SHA256,
    ) -> None:
        self._artifact = verify_pinned_p9_wasm_artifact(
            wasm_path=wasm_path,
            manifest_path=manifest_path,
            expected_sha256=expected_sha256,
        )
        self._runner: WasmiP9Runner = runner or SubprocessWasmiP9Runner()

    @property
    def artifact(self) -> P9WasmArtifactInfo:
        return self._artifact

    def compute_policy_digest(self, policy: P9Policy) -> str:
        policy_json = _strict_json_dumps(policy.to_wire_dict())
        resp = self._runner.invoke(
            {"op": "policy_digest", "policy_json": policy_json},
            artifact=self._artifact,
        )
        digest = resp.get("policy_digest")
        if not _is_strict_lower_hex_64(digest):
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: policy_digest inválido retornado pelo wasmi: {digest!r}"
            )
        assert isinstance(digest, str)
        return digest

    def evaluate_and_issue_spt_txn(
        self,
        request: P9TxnRequest,
        context: P9TrustedContext,
    ) -> P9EvaluationOutcome:
        request_json = _strict_json_dumps(request.to_wire_dict())
        context_json = _strict_json_dumps(context.to_wire_dict())
        resp = self._runner.invoke(
            {
                "op": "evaluate",
                "request_json": request_json,
                "context_json": context_json,
            },
            artifact=self._artifact,
        )
        raw_outcome = resp.get("outcome_json")
        if not isinstance(raw_outcome, str):
            raise P9PolicyWasmError(
                "FAIL_CLOSED: runner wasmi não retornou campo 'outcome_json' string."
            )
        parsed_outcome = _strict_json_loads(raw_outcome)
        return P9EvaluationOutcome.from_wire_dict(parsed_outcome)

    def verify_spt_txn_receipt(
        self,
        receipt: SptTxnReceipt,
        request: P9TxnRequest,
        context: P9TrustedContext,
    ) -> bool:
        receipt_json = _strict_json_dumps(receipt.to_wire_dict())
        request_json = _strict_json_dumps(request.to_wire_dict())
        context_json = _strict_json_dumps(context.to_wire_dict())
        resp = self._runner.invoke(
            {
                "op": "verify",
                "receipt_json": receipt_json,
                "request_json": request_json,
                "context_json": context_json,
            },
            artifact=self._artifact,
        )
        valid = resp.get("valid")
        if not isinstance(valid, bool):
            raise P9PolicyWasmError(
                f"FAIL_CLOSED: campo 'valid' inválido retornado pelo wasmi: {valid!r}"
            )
        return valid


__all__ = [
    "DEFAULT_P9_WASM_MANIFEST_PATH",
    "DEFAULT_P9_WASM_PATH",
    "DEFAULT_WASMI_TIMEOUT_SECS",
    "EXPECTED_OUTCOME_KEYS",
    "EXPECTED_P9_WASM_ABI_VERSION",
    "EXPECTED_SPT_TXN_KEYS",
    "P9_POLICY_VERSION",
    "P9_TXN_REQUEST_SCHEMA",
    "P9_WASMI_BIN_ENV",
    "PINNED_P9_POLICY_WASM_SHA256",
    "REQUIRED_P9_WASM_EXPORTS",
    "SPT_TXN_RECEIPT_SCHEMA",
    "SPT_TXN_RECEIPT_TYPE",
    "P9EvaluationOutcome",
    "P9Policy",
    "P9PolicyWasmClient",
    "P9PolicyWasmError",
    "P9TrustedContext",
    "P9TxnRequest",
    "P9WasmArtifactInfo",
    "P9WasmiUnavailableError",
    "SptTxnReceipt",
    "SubprocessWasmiP9Runner",
    "WasmiP9Runner",
    "verify_pinned_p9_wasm_artifact",
]
