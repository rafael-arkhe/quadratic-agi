"""Verificador externo S3 canônico e unificado para recibos AGIEVM (zero-`arkhe`, zero-`web3`).

Suporta 4 modos via `--mode`:
- `stage0` (padrão): `ActionGate` Stage 0 (`ReceiptAnchored` 8 campos + `IChatModel.replay()`).
- `stage1`: `WormGraphReceiptAnchor` (`ReceiptAnchored` 6 campos + cadeia `parentHash` + MMR Keccak-256 + `replay()`).
- `stage3`: `ActionGate` Stage 3 (`executeAction` skill-bound 10 campos, `executeTypedAction` 11 campos ou V2 15 campos + `replay()`).
- `offline-mmr`: verificação offline de bundle de recibo `ActionGate` + prova de inclusão AKG-MMR-v2 (BLAKE3-256).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, NoReturn

from agievm_verifier.abi import (
    ActionReceiptAnchoredEvent,
    ActionReceiptV2AnchoredEvent,
    bytes_to_hex,
    decode_answer,
    encode_replay,
    hex_to_bytes,
    load_abi_manifest,
)
from agievm_verifier.agi_n1_receipt_canon import (
    TrustedBaseManifest,
    TrustedBaseManifestError,
)
from agievm_verifier.client import (
    ReceiptReconciliationRecord,
    ReceiptVerificationError,
    ReconciliationState,
    compute_reconciliation_idempotency_key,
    is_rpc_timeout_error,
    verify_offline_mmr_bundle,
    verify_stage0_receipt,
    verify_stage1_receipts,
    verify_stage3_receipt,
)
from agievm_verifier.replay_oracle import (
    ReplayOracleError,
    load_canonical_replay_suite,
    verify_canonical_replay_vector,
)
from agievm_verifier.rpc import JsonRpcClient, JsonRpcError, resolve_rpc_url


class ExitCodes:
    """Códigos de saída determinísticos compartilhados com `agievm-client`."""

    OK: int = 0
    USAGE_ERROR: int = 2
    VERIFICATION_ERROR: int = 3
    RPC_ERROR: int = 4


class VerifierErrorCode(StrEnum):
    """Códigos de erro determinísticos para automação de CI em `agievm-verify`."""

    CLI_USAGE_ERROR = "CLI_USAGE_ERROR"
    INVALID_RECEIPT_JSON = "INVALID_RECEIPT_JSON"
    VERIFICATION_MISMATCH = "VERIFICATION_MISMATCH"
    RECEIPT_NOT_FOUND = "RECEIPT_NOT_FOUND"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    TX_REVERTED = "TX_REVERTED"
    MMR_PROOF_INVALID = "MMR_PROOF_INVALID"
    REPLAY_TRANSCRIPT_MISMATCH = "REPLAY_TRANSCRIPT_MISMATCH"
    TRUSTED_BASE_MISMATCH = "TRUSTED_BASE_MISMATCH"
    RPC_TRANSPORT_ERROR = "RPC_TRANSPORT_ERROR"
    RPC_PROTOCOL_ERROR = "RPC_PROTOCOL_ERROR"


class ErrorCodes:
    """Códigos de erro estruturados sincronizados com `agievm_client.errors`."""

    CLI_USAGE_ERROR: str = VerifierErrorCode.CLI_USAGE_ERROR.value
    INVALID_RECEIPT_JSON: str = VerifierErrorCode.INVALID_RECEIPT_JSON.value
    VERIFICATION_MISMATCH: str = VerifierErrorCode.VERIFICATION_MISMATCH.value
    RECEIPT_NOT_FOUND: str = VerifierErrorCode.RECEIPT_NOT_FOUND.value
    RECONCILIATION_REQUIRED: str = VerifierErrorCode.RECONCILIATION_REQUIRED.value
    TX_REVERTED: str = VerifierErrorCode.TX_REVERTED.value
    MMR_PROOF_INVALID: str = VerifierErrorCode.MMR_PROOF_INVALID.value
    REPLAY_TRANSCRIPT_MISMATCH: str = VerifierErrorCode.REPLAY_TRANSCRIPT_MISMATCH.value
    TRUSTED_BASE_MISMATCH: str = VerifierErrorCode.TRUSTED_BASE_MISMATCH.value
    RPC_TRANSPORT_ERROR: str = VerifierErrorCode.RPC_TRANSPORT_ERROR.value
    RPC_PROTOCOL_ERROR: str = VerifierErrorCode.RPC_PROTOCOL_ERROR.value


EXIT_OK: int = ExitCodes.OK
EXIT_CLI_USAGE: int = ExitCodes.USAGE_ERROR
EXIT_USAGE_ERROR: int = ExitCodes.USAGE_ERROR
EXIT_VERIFICATION_FAILED: int = ExitCodes.VERIFICATION_ERROR
EXIT_VERIFICATION_ERROR: int = ExitCodes.VERIFICATION_ERROR
EXIT_RPC_ERROR: int = ExitCodes.RPC_ERROR

ERROR_CLI_USAGE: str = ErrorCodes.CLI_USAGE_ERROR
ERROR_INVALID_RECEIPT_JSON: str = ErrorCodes.INVALID_RECEIPT_JSON
ERROR_VERIFICATION_MISMATCH: str = ErrorCodes.VERIFICATION_MISMATCH
ERROR_RECONCILIATION_REQUIRED: str = ErrorCodes.RECONCILIATION_REQUIRED
ERROR_REPLAY_TRANSCRIPT_MISMATCH: str = ErrorCodes.REPLAY_TRANSCRIPT_MISMATCH
ERROR_TRUSTED_BASE_MISMATCH: str = ErrorCodes.TRUSTED_BASE_MISMATCH
ERROR_RPC_TRANSPORT: str = ErrorCodes.RPC_TRANSPORT_ERROR
ERROR_RPC_PROTOCOL: str = ErrorCodes.RPC_PROTOCOL_ERROR

_VALID_MODES: tuple[str, ...] = ("stage0", "stage1", "stage3", "offline-mmr", "replay-oracle")
_VERIFIER_DECLARED_SCOPE: str = "agievm-verifier:s3:stage0+stage1+stage3+offline-mmr+replay-oracle"
_VERIFIER_RESIDUAL_RISKS: tuple[str, ...] = (
    "Verificador S3 depende da integridade do endpoint JSON-RPC informado em modos online "
    "(stage0/stage1/stage3).",
    "Provas off-chain e ABIs fixadas exigem paridade periódica com o manifesto canônico de "
    "rafael-arkhe/arkhe-chain.",
)


def _sha256_canonical_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def build_agievm_verifier_trusted_base_manifest() -> TrustedBaseManifest:
    """Deriva o `TrustedBaseManifest` canônico do verificador independente `agievm_verifier`."""
    pkg_dir = Path(__file__).resolve().parent
    abi_manifest = load_abi_manifest()

    verifier_modules = {
        py_file.name: hashlib.sha256(py_file.read_bytes()).hexdigest()
        for py_file in sorted(pkg_dir.glob("*.py"))
    }
    seams = abi_manifest.get("seams", {})
    source_hash = _sha256_canonical_json(
        {
            "seams_sources": seams.get("sources", {}),
            "verifier_modules": verifier_modules,
        }
    )
    binary_hash = _sha256_canonical_json(
        {
            "abi_schema_version": abi_manifest.get("schema_version", ""),
            "contracts": abi_manifest.get("contracts", {}),
        }
    )
    vectors_dir = pkg_dir / "vectors"
    vector_digests = (
        {
            vec_file.name: hashlib.sha256(vec_file.read_bytes()).hexdigest()
            for vec_file in sorted(vectors_dir.glob("*.json"))
        }
        if vectors_dir.is_dir()
        else {}
    )
    proof_hash = _sha256_canonical_json(
        {
            "seams_sha256": seams.get("seams_sha256", ""),
            "vectors": vector_digests,
        }
    )
    solc_version = str(abi_manifest.get("solc_version", "")).strip()
    evm_version = str(abi_manifest.get("evm_version", "")).strip()
    compiler_version = (
        f"solc-{solc_version}+evm-{evm_version}" if solc_version and evm_version else ""
    )
    axioms_manifest_hash = _sha256_canonical_json(
        {
            "action_gate_steps": seams.get("action_gate_steps", []),
            "reason_codes": seams.get("reason_codes", []),
            "safety_plane_checks": seams.get("safety_plane_checks", []),
            "seams_sha256": seams.get("seams_sha256", ""),
        }
    )
    return TrustedBaseManifest(
        source_hash=source_hash,
        binary_hash=binary_hash,
        proof_hash=proof_hash,
        compiler_version=compiler_version,
        axioms_manifest_hash=axioms_manifest_hash,
        declared_scope=_VERIFIER_DECLARED_SCOPE,
        residual_risks=_VERIFIER_RESIDUAL_RISKS,
    )


class VerificationError(RuntimeError):
    """Erro classificado levantado quando a verificação S3 de um recibo AGIEVM falha."""

    def __init__(
        self,
        message: str,
        *,
        error_code: VerifierErrorCode | str = VerifierErrorCode.VERIFICATION_MISMATCH,
        exit_code: int = EXIT_VERIFICATION_FAILED,
        reconciliation_state: ReconciliationState | None = None,
        idempotency_key: str | None = None,
        reconciliation_record: ReceiptReconciliationRecord | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code: str = (
            error_code.value if isinstance(error_code, VerifierErrorCode) else str(error_code)
        )
        self.exit_code: int = int(exit_code)
        self.reconciliation_state: ReconciliationState | None = reconciliation_state
        self.idempotency_key: str | None = idempotency_key
        self.reconciliation_record: ReceiptReconciliationRecord | None = reconciliation_record


class _JsonArgumentParser(argparse.ArgumentParser):
    """Parser de argumentos que propaga erros de uso como `VerificationError` estruturado."""

    def error(self, message: str) -> NoReturn:
        raise VerificationError(
            message,
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )


def _extract_mode_from_argv(argv: Sequence[str] | None) -> str:
    tokens = list(sys.argv[1:] if argv is None else argv)
    for idx, token in enumerate(tokens):
        if token == "--mode" and idx + 1 < len(tokens):
            return tokens[idx + 1]
        if token.startswith("--mode="):
            return token.split("=", 1)[1]
    return "stage0"


def _classify_rpc_error(
    exc: JsonRpcError,
    *,
    mode: str = "stage0",
    tx_hash: str | None = None,
    idempotency_key: str | None = None,
    gate_address: str | None = None,
) -> VerificationError:
    if is_rpc_timeout_error(exc):
        record = (
            ReceiptReconciliationRecord(
                idempotency_key=idempotency_key,
                tx_hash=tx_hash or "",
                mode=mode,
                state=ReconciliationState.RECONCILIATION_REQUIRED,
                error_code=VerifierErrorCode.RECONCILIATION_REQUIRED.value,
                detail=str(exc),
                gate_address=gate_address.lower() if gate_address else None,
            )
            if idempotency_key is not None
            else None
        )
        return VerificationError(
            str(exc),
            error_code=VerifierErrorCode.RECONCILIATION_REQUIRED,
            exit_code=EXIT_RPC_ERROR,
            reconciliation_state=ReconciliationState.RECONCILIATION_REQUIRED,
            idempotency_key=idempotency_key,
            reconciliation_record=record,
        )

    is_transport = exc.is_transport or isinstance(exc.__cause__, (urllib.error.URLError, OSError))
    error_code = (
        VerifierErrorCode.RPC_TRANSPORT_ERROR
        if is_transport
        else VerifierErrorCode.RPC_PROTOCOL_ERROR
    )
    return VerificationError(
        str(exc),
        error_code=error_code,
        exit_code=EXIT_RPC_ERROR,
        reconciliation_state=ReconciliationState.TERMINAL_FAILURE,
        idempotency_key=idempotency_key,
    )


def _classify_receipt_error(exc: ReceiptVerificationError) -> VerificationError:
    code = exc.error_code or VerifierErrorCode.VERIFICATION_MISMATCH
    return VerificationError(str(exc), error_code=code, exit_code=EXIT_VERIFICATION_FAILED)


def _load_json_object(path: Path, *, flag_name: str) -> dict[str, Any]:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VerificationError(
            f"Não foi possível ler {flag_name} ({path}): {exc}",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        ) from exc

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise VerificationError(
            f"JSON inválido em {flag_name} ({path}): {exc}",
            error_code=VerifierErrorCode.INVALID_RECEIPT_JSON,
            exit_code=EXIT_CLI_USAGE,
        ) from exc

    if not isinstance(parsed, dict):
        raise VerificationError(
            f"Arquivo {flag_name} deve conter um objeto JSON",
            error_code=VerifierErrorCode.INVALID_RECEIPT_JSON,
            exit_code=EXIT_CLI_USAGE,
        )
    return parsed


def verify_receipt(
    *,
    rpc_url: str,
    tx_hash: str,
    prompt: bytes,
    gate_address: str | None = None,
    model_registry: str | None = None,
    model_address: str | None = None,
    nonce: int | None = None,
    expected_chat_seed: str | bytes | None = None,
    expected_model_id: str | bytes | None = None,
    expected_receipt_hash: str | bytes | None = None,
    block: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Compatibilidade Stage 0: rederiva `chat_seed`/`model_id` e valida `replay()`."""
    try:
        rpc_client = JsonRpcClient(rpc_url, timeout=timeout)
    except ValueError as exc:
        raise VerificationError(
            str(exc),
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        ) from exc

    idempotency_key = compute_reconciliation_idempotency_key(
        mode="stage0",
        tx_hash=tx_hash,
        prompt=prompt,
        gate_address=gate_address,
        nonce=nonce,
    )

    try:
        res = verify_stage0_receipt(
            rpc_client,
            tx_hash=tx_hash,
            prompt=prompt,
            gate_address=gate_address,
            model_registry_address=model_registry,
            model_address=model_address,
            nonce=nonce,
            expected_chat_seed=expected_chat_seed,
            expected_model_id=expected_model_id,
            expected_receipt_hash=expected_receipt_hash,
            block=block,
        )
    except ReceiptVerificationError as exc:
        raise _classify_receipt_error(exc) from exc
    except JsonRpcError as exc:
        raise _classify_rpc_error(
            exc,
            mode="stage0",
            tx_hash=tx_hash,
            idempotency_key=idempotency_key,
            gate_address=gate_address,
        ) from exc
    except ValueError as exc:
        raise VerificationError(
            str(exc),
            error_code=VerifierErrorCode.VERIFICATION_MISMATCH,
            exit_code=EXIT_VERIFICATION_FAILED,
        ) from exc

    return {
        "ok": True,
        "command": "verify",
        "verified": True,
        "mode": "stage0",
        "reconciliation_state": ReconciliationState.CONFIRMED.value,
        "idempotency_key": idempotency_key,
        "tx_hash": res.tx_hash,
        "block": block or "latest",
        "gate_address": res.gate_address,
        "model_address": res.model_address,
        "model_id": bytes_to_hex(res.event.model_id),
        "chat_seed": bytes_to_hex(res.event.chat_seed),
        "receipt_hash": bytes_to_hex(res.event.receipt_hash),
        "proposal_hash": bytes_to_hex(res.event.proposal_hash),
        "reply_hash": bytes_to_hex(res.event.reply_hash),
        "gate_version": bytes_to_hex(res.event.gate_version),
        "policy_id": bytes_to_hex(res.event.policy_id),
        "signature_scheme": bytes_to_hex(res.event.signature_scheme),
        "replay_reply_hex": bytes_to_hex(res.replay_answer.reply),
        "replay_transcript_hash": (
            bytes_to_hex(res.replay_transcript_hash)
            if res.replay_transcript_hash is not None
            else None
        ),
        "receipt_hash_rederived": res.computed_receipt_hash is not None,
    }


def _load_prompt(args: argparse.Namespace, receipt_data: dict[str, Any]) -> bytes:
    try:
        if args.prompt_hex is not None:
            return hex_to_bytes(args.prompt_hex)
        if args.prompt is not None:
            return args.prompt.encode("utf-8")
        if "prompt_hex" in receipt_data and receipt_data["prompt_hex"] is not None:
            return hex_to_bytes(str(receipt_data["prompt_hex"]))
        if "prompt" in receipt_data and receipt_data["prompt"] is not None:
            return str(receipt_data["prompt"]).encode("utf-8")
    except ValueError as exc:
        raise VerificationError(
            f"Prompt hexadecimal inválido: {exc}",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        ) from exc
    raise VerificationError(
        "Prompt obrigatório via --prompt, --prompt-hex ou arquivo --receipt",
        error_code=VerifierErrorCode.CLI_USAGE_ERROR,
        exit_code=EXIT_CLI_USAGE,
    )


def _load_optional_prompt(args: argparse.Namespace, receipt_data: dict[str, Any]) -> bytes | None:
    try:
        if args.prompt_hex is not None:
            return hex_to_bytes(args.prompt_hex)
        if args.prompt is not None:
            return args.prompt.encode("utf-8")
        if "prompt_hex" in receipt_data and receipt_data["prompt_hex"] is not None:
            return hex_to_bytes(str(receipt_data["prompt_hex"]))
        if "prompt" in receipt_data and receipt_data["prompt"] is not None:
            return str(receipt_data["prompt"]).encode("utf-8")
    except ValueError as exc:
        raise VerificationError(
            f"Prompt hexadecimal inválido: {exc}",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        ) from exc
    return None


def _run_stage0(args: argparse.Namespace, receipt_data: dict[str, Any]) -> dict[str, Any]:
    rpc_url = resolve_rpc_url(args.rpc_url)
    if not rpc_url:
        raise VerificationError(
            "--rpc-url é obrigatório no modo stage0 (ou defina AGIEVM_RPC_URL / ETH_RPC_URL)",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )
    tx_hash = args.tx_hash or receipt_data.get("tx_hash")
    if not tx_hash:
        raise VerificationError(
            "Informe --tx-hash ou forneça 'tx_hash' em --receipt",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )
    prompt_bytes = _load_prompt(args, receipt_data)
    nonce = args.nonce if args.nonce is not None else receipt_data.get("nonce")
    return verify_receipt(
        rpc_url=rpc_url,
        tx_hash=str(tx_hash),
        prompt=prompt_bytes,
        gate_address=args.gate_address or receipt_data.get("gate_address"),
        model_registry=args.model_registry or receipt_data.get("model_registry"),
        model_address=args.model_address or receipt_data.get("model_address"),
        nonce=int(nonce) if nonce is not None else None,
        expected_chat_seed=receipt_data.get("chat_seed") or receipt_data.get("expected_chat_seed"),
        expected_model_id=receipt_data.get("model_id") or receipt_data.get("expected_model_id"),
        expected_receipt_hash=(
            receipt_data.get("receipt_hash") or receipt_data.get("expected_receipt_hash")
        ),
        block=args.block or receipt_data.get("block"),
        timeout=args.timeout,
    )


def _run_stage1(args: argparse.Namespace, receipt_data: dict[str, Any]) -> dict[str, Any]:
    rpc_url = resolve_rpc_url(args.rpc_url)
    if not rpc_url:
        raise VerificationError(
            "--rpc-url é obrigatório no modo stage1 (ou defina AGIEVM_RPC_URL / ETH_RPC_URL)",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )
    anchor_address = args.anchor_address or receipt_data.get("anchor_address")
    if not anchor_address:
        raise VerificationError(
            "Informe --anchor-address ou 'anchor_address' em --receipt",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )
    rpc_client = JsonRpcClient(rpc_url, timeout=args.timeout)
    prompt_bytes = _load_optional_prompt(args, receipt_data)
    idempotency_key = compute_reconciliation_idempotency_key(
        mode="stage1",
        anchor_address=str(anchor_address),
        prompt=prompt_bytes,
    )
    try:
        res = verify_stage1_receipts(
            rpc_client,
            anchor_address=str(anchor_address),
            from_block=args.from_block or receipt_data.get("from_block", "0x0"),
            to_block=args.to_block or receipt_data.get("to_block", "latest"),
            model_address=args.model_address or receipt_data.get("model_address"),
            prompt=prompt_bytes,
            expected_reply_hash=receipt_data.get("reply_hash"),
            block=args.block or receipt_data.get("block"),
        )
    except ReceiptVerificationError as exc:
        raise _classify_receipt_error(exc) from exc
    except JsonRpcError as exc:
        raise _classify_rpc_error(
            exc,
            mode="stage1",
            idempotency_key=idempotency_key,
        ) from exc
    except ValueError as exc:
        raise VerificationError(
            str(exc),
            error_code=VerifierErrorCode.VERIFICATION_MISMATCH,
            exit_code=EXIT_VERIFICATION_FAILED,
        ) from exc

    return {
        "ok": True,
        "command": "verify",
        "verified": True,
        "mode": "stage1",
        "reconciliation_state": ReconciliationState.CONFIRMED.value,
        "idempotency_key": idempotency_key,
        "anchor_address": res.anchor_address,
        "receipt_count": len(res.receipts),
        "latest_sequence": res.receipts[-1].sequence,
        "latest_receipt_hash": bytes_to_hex(res.receipts[-1].receipt_hash),
        "latest_mmr_root": bytes_to_hex(res.latest_mmr_root),
        "replay_verified": res.replay_answer is not None,
        "replay_reply_hash": (
            bytes_to_hex(res.computed_reply_hash) if res.computed_reply_hash is not None else None
        ),
        "replay_transcript_hash": (
            bytes_to_hex(res.replay_transcript_hash)
            if res.replay_transcript_hash is not None
            else None
        ),
    }


def _run_stage3(args: argparse.Namespace, receipt_data: dict[str, Any]) -> dict[str, Any]:
    rpc_url = resolve_rpc_url(args.rpc_url)
    if not rpc_url:
        raise VerificationError(
            "--rpc-url é obrigatório no modo stage3 (ou defina AGIEVM_RPC_URL / ETH_RPC_URL)",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )
    tx_hash = args.tx_hash or receipt_data.get("tx_hash")
    if not tx_hash:
        raise VerificationError(
            "Informe --tx-hash ou forneça 'tx_hash' em --receipt",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )
    prompt_bytes = _load_prompt(args, receipt_data)
    nonce = args.nonce if args.nonce is not None else receipt_data.get("nonce")
    resolved_gate = args.gate_address or receipt_data.get("gate_address")
    resolved_nonce = int(nonce) if nonce is not None else None
    idempotency_key = compute_reconciliation_idempotency_key(
        mode="stage3",
        tx_hash=str(tx_hash),
        prompt=prompt_bytes,
        gate_address=resolved_gate,
        nonce=resolved_nonce,
    )
    rpc_client = JsonRpcClient(rpc_url, timeout=args.timeout)
    try:
        res = verify_stage3_receipt(
            rpc_client,
            tx_hash=str(tx_hash),
            prompt=prompt_bytes,
            gate_address=resolved_gate,
            model_registry_address=args.model_registry or receipt_data.get("model_registry"),
            model_address=args.model_address or receipt_data.get("model_address"),
            nonce=resolved_nonce,
            skill_id=args.skill_id or receipt_data.get("skill_id"),
            skill_hash=args.skill_hash or receipt_data.get("skill_hash"),
            expected_chat_seed=receipt_data.get("chat_seed")
            or receipt_data.get("expected_chat_seed"),
            expected_model_id=receipt_data.get("model_id") or receipt_data.get("expected_model_id"),
            expected_receipt_hash=(
                receipt_data.get("receipt_hash") or receipt_data.get("expected_receipt_hash")
            ),
            expected_constitutional_root=(
                args.expected_constitutional_root
                or receipt_data.get("expected_constitutional_root")
                or receipt_data.get("constitutional_root")
            ),
            require_seam_s6=bool(
                args.require_seam_s6 or receipt_data.get("require_seam_s6", False)
            ),
            reason_code=receipt_data.get("reason_code"),
            block=args.block or receipt_data.get("block"),
        )
    except ReceiptVerificationError as exc:
        raise _classify_receipt_error(exc) from exc
    except JsonRpcError as exc:
        raise _classify_rpc_error(
            exc,
            mode="stage3",
            tx_hash=str(tx_hash),
            idempotency_key=idempotency_key,
            gate_address=resolved_gate,
        ) from exc
    except ValueError as exc:
        raise VerificationError(
            str(exc),
            error_code=VerifierErrorCode.VERIFICATION_MISMATCH,
            exit_code=EXIT_VERIFICATION_FAILED,
        ) from exc

    payload: dict[str, Any] = {
        "ok": True,
        "command": "verify",
        "verified": True,
        "mode": "stage3",
        "reconciliation_state": ReconciliationState.CONFIRMED.value,
        "idempotency_key": idempotency_key,
        "variant": res.variant,
        "tx_hash": res.tx_hash,
        "gate_address": res.gate_address,
        "model_address": res.model_address,
        "model_id": bytes_to_hex(res.event.model_id),
        "chat_seed": bytes_to_hex(res.event.chat_seed),
        "receipt_hash": bytes_to_hex(res.event.receipt_hash),
        "proposal_hash": bytes_to_hex(res.event.proposal_hash),
        "reply_hash": bytes_to_hex(res.event.reply_hash),
        "gate_version": bytes_to_hex(res.event.gate_version),
        "policy_id": bytes_to_hex(res.event.policy_id),
        "signature_scheme": bytes_to_hex(res.event.signature_scheme),
        "replay_reply_hex": bytes_to_hex(res.replay_answer.reply),
        "replay_transcript_hash": (
            bytes_to_hex(res.replay_transcript_hash)
            if res.replay_transcript_hash is not None
            else None
        ),
        "receipt_hash_rederived": res.computed_receipt_hash is not None,
    }
    if isinstance(res.event, ActionReceiptV2AnchoredEvent):
        payload["nonce"] = res.event.nonce
        payload["gas_used"] = res.event.gas_used
        payload["capability_flags"] = res.event.capability_flags
        payload["action_type"] = res.event.action_type
        payload["dapp_name"] = res.event.dapp_name
        payload["skill_id"] = bytes_to_hex(res.event.skill_id)
        payload["skill_hash"] = bytes_to_hex(res.event.skill_hash)
        payload["proof_scheme_id"] = bytes_to_hex(res.event.proof_scheme_id)
        payload["proof_digest"] = bytes_to_hex(res.event.proof_digest)
        payload["constitutional_root"] = bytes_to_hex(res.event.constitutional_root)
        payload["quorum_digest"] = bytes_to_hex(res.event.quorum_digest)
    elif isinstance(res.event, ActionReceiptAnchoredEvent):
        payload["action_type"] = res.event.action_type
        payload["dapp_name"] = res.event.dapp_name
        payload["skill_hash"] = bytes_to_hex(res.event.skill_hash)
    return payload


def _run_offline_mmr(args: argparse.Namespace) -> dict[str, Any]:
    bundle_path = args.bundle or args.receipt
    flag_name = "--bundle" if args.bundle is not None else "--receipt"
    if bundle_path is None:
        raise VerificationError(
            "Informe --bundle (ou --receipt) no modo offline-mmr",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )
    bundle = _load_json_object(bundle_path, flag_name=flag_name)
    if "trusted_base_manifest" in bundle:
        try:
            build_agievm_verifier_trusted_base_manifest().verify_consistency(
                bundle["trusted_base_manifest"]
            )
        except TrustedBaseManifestError as exc:
            raise VerificationError(
                str(exc),
                error_code=VerifierErrorCode.TRUSTED_BASE_MISMATCH,
                exit_code=EXIT_VERIFICATION_FAILED,
            ) from exc
    try:
        res = verify_offline_mmr_bundle(bundle)
    except ReceiptVerificationError as exc:
        raise _classify_receipt_error(exc) from exc
    except ValueError as exc:
        raise VerificationError(
            str(exc),
            error_code=VerifierErrorCode.INVALID_RECEIPT_JSON,
            exit_code=EXIT_CLI_USAGE,
        ) from exc
    return {
        "ok": True,
        "command": "verify",
        "verified": res.verified,
        "mode": "offline-mmr",
        "onchain_root": res.onchain_root,
        "leaf_digest": res.leaf_digest,
        "receipt_hash": res.receipt_hash,
    }


def _run_replay_oracle(args: argparse.Namespace) -> dict[str, Any]:
    vector_path = args.vector
    if vector_path is not None and not vector_path.is_file():
        raise VerificationError(
            f"Arquivo de vetor canônico não encontrado: {vector_path}",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        )

    try:
        suite = load_canonical_replay_suite(vector_path)
    except OSError as exc:
        raise VerificationError(
            f"Não foi possível ler --vector ({vector_path}): {exc}",
            error_code=VerifierErrorCode.CLI_USAGE_ERROR,
            exit_code=EXIT_CLI_USAGE,
        ) from exc
    except ReplayOracleError as exc:
        raise VerificationError(
            str(exc),
            error_code=VerifierErrorCode.REPLAY_TRANSCRIPT_MISMATCH,
            exit_code=EXIT_VERIFICATION_FAILED,
        ) from exc

    try:
        selected_vectors = (
            (suite.get_case(args.case_id),) if args.case_id is not None else suite.vectors
        )
    except ReplayOracleError as exc:
        raise VerificationError(
            str(exc),
            error_code=VerifierErrorCode.REPLAY_TRANSCRIPT_MISMATCH,
            exit_code=EXIT_VERIFICATION_FAILED,
        ) from exc

    rpc_url = resolve_rpc_url(args.rpc_url) if args.model_address is not None else args.rpc_url
    rpc_client: JsonRpcClient | None = None
    if args.model_address is not None:
        if not rpc_url:
            raise VerificationError(
                "--rpc-url é obrigatório quando --model-address é informado no modo replay-oracle",
                error_code=VerifierErrorCode.CLI_USAGE_ERROR,
                exit_code=EXIT_CLI_USAGE,
            )
        try:
            rpc_client = JsonRpcClient(rpc_url, timeout=args.timeout)
        except ValueError as exc:
            raise VerificationError(
                str(exc),
                error_code=VerifierErrorCode.CLI_USAGE_ERROR,
                exit_code=EXIT_CLI_USAGE,
            ) from exc

    verified_cases: list[dict[str, Any]] = []
    call_block = args.block or "latest"
    for vector in selected_vectors:
        actual_answer = None
        if rpc_client is not None and args.model_address is not None:
            try:
                raw_answer = rpc_client.eth_call(
                    args.model_address.lower(),
                    encode_replay(vector.prompt, vector.seed),
                    block=call_block,
                )
                actual_answer = decode_answer(raw_answer)
            except JsonRpcError as exc:
                raise _classify_rpc_error(exc) from exc
            except ValueError as exc:
                raise VerificationError(
                    str(exc),
                    error_code=VerifierErrorCode.REPLAY_TRANSCRIPT_MISMATCH,
                    exit_code=EXIT_VERIFICATION_FAILED,
                ) from exc

        try:
            verdict = verify_canonical_replay_vector(vector, actual_answer=actual_answer)
        except ReplayOracleError as exc:
            raise VerificationError(
                str(exc),
                error_code=VerifierErrorCode.REPLAY_TRANSCRIPT_MISMATCH,
                exit_code=EXIT_VERIFICATION_FAILED,
            ) from exc

        verified_cases.append(
            {
                "case_id": vector.case_id,
                "valid": verdict.valid,
                "reason_code": verdict.reason_code,
                "transcript_hash": bytes_to_hex(verdict.transcript_hash),
                "reply_hash": bytes_to_hex(verdict.reply_hash),
            }
        )

    return {
        "ok": True,
        "command": "verify",
        "verified": True,
        "mode": "replay-oracle",
        "schema_version": suite.schema_version,
        "domain_tag": bytes_to_hex(suite.domain_tag),
        "model_address": args.model_address.lower() if args.model_address else None,
        "verified_count": len(verified_cases),
        "cases": verified_cases,
    }


def build_parser(*, prog: str | None = "agievm-verify") -> _JsonArgumentParser:
    """Constrói o parser CLI para o verificador S3 `agievm-verify` / `agievm verify`."""
    parser = _JsonArgumentParser(
        prog=prog,
        description=(
            "Verificador S3 independente de recibos AGIEVM (modos stage0, stage1, stage3 e "
            "offline-mmr; zero-arkhe, zero-web3)."
        ),
    )
    parser.add_argument(
        "--mode",
        choices=_VALID_MODES,
        default="stage0",
        help="Modo de verificação (padrão: stage0)",
    )
    parser.add_argument(
        "--rpc-url",
        default=None,
        help=(
            "URL HTTP/HTTPS do endpoint JSON-RPC (obrigatório em stage0/stage1/stage3; "
            "fallback: AGIEVM_RPC_URL, depois ETH_RPC_URL)"
        ),
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON com metadados do recibo",
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON do bundle offline-mmr",
    )
    parser.add_argument(
        "--vector",
        type=Path,
        default=None,
        help="Caminho opcional para vetor canônico JSON no modo replay-oracle",
    )
    parser.add_argument(
        "--case-id",
        default=None,
        help="Identificador opcional de caso no modo replay-oracle",
    )
    parser.add_argument("--tx-hash", default=None, help="Hash da transação de executeAction")
    parser.add_argument("--prompt", default=None, help="Prompt UTF-8 original")
    parser.add_argument("--prompt-hex", default=None, help="Prompt original em hexadecimal")
    parser.add_argument("--gate-address", default=None, help="Endereço opcional do ActionGate")
    parser.add_argument(
        "--anchor-address",
        default=None,
        help="Endereço do contrato WormGraphReceiptAnchor (modo stage1)",
    )
    parser.add_argument("--from-block", default=None, help="Bloco inicial para eth_getLogs")
    parser.add_argument("--to-block", default=None, help="Bloco final para eth_getLogs")
    parser.add_argument("--model-registry", default=None, help="Endereço opcional do ModelRegistry")
    parser.add_argument("--model-address", default=None, help="Endereço opcional do IChatModel")
    parser.add_argument("--nonce", type=int, default=None, help="Nonce para rederivar receiptHash")
    parser.add_argument("--skill-id", default=None, help="skillId bytes32 (stage3 skill-bound)")
    parser.add_argument("--skill-hash", default=None, help="skillHash bytes32 (stage3)")
    parser.add_argument(
        "--expected-constitutional-root",
        default=None,
        help="Raiz constitucional bytes32 esperada no Seam S6 (stage3 V2)",
    )
    parser.add_argument(
        "--require-seam-s6",
        action="store_true",
        help="Exige âncoras constitutionalRoot e quorumDigest não-nulas (fail-closed)",
    )
    parser.add_argument(
        "--block", default=None, help="Bloco alvo para eth_call (padrão: bloco do recibo)"
    )
    parser.add_argument(
        "--emit-trusted-base-manifest",
        action="store_true",
        help="Emite o TrustedBaseManifest canônico (JSON ordenado) da base confiável e encerra",
    )
    parser.add_argument(
        "--trusted-base-manifest",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON TrustedBaseManifest esperado para validação fail-closed",
    )
    parser.add_argument("--timeout", type=float, default=15.0, help="Timeout HTTP em segundos")
    return parser


_build_parser = build_parser


def _emit_error(mode: str, exc: VerificationError) -> int:
    payload: dict[str, Any] = {
        "ok": False,
        "command": "verify",
        "verified": False,
        "mode": mode,
        "error_code": exc.error_code,
        "error": str(exc),
    }
    if exc.reconciliation_state is not None:
        payload["reconciliation_state"] = exc.reconciliation_state.value
    if exc.idempotency_key is not None:
        payload["idempotency_key"] = exc.idempotency_key
    print(
        json.dumps(payload, ensure_ascii=False),
        file=sys.stderr,
    )
    return exc.exit_code


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do comando de console `agievm-verify` / `agievm verify`."""
    parser = build_parser()
    mode = _extract_mode_from_argv(argv)
    try:
        args = parser.parse_args(argv)
        mode = args.mode
        local_manifest = build_agievm_verifier_trusted_base_manifest()

        if args.trusted_base_manifest is not None:
            expected_manifest_data = _load_json_object(
                args.trusted_base_manifest,
                flag_name="--trusted-base-manifest",
            )
            try:
                local_manifest.verify_consistency(expected_manifest_data)
            except TrustedBaseManifestError as exc:
                raise VerificationError(
                    str(exc),
                    error_code=VerifierErrorCode.TRUSTED_BASE_MISMATCH,
                    exit_code=EXIT_VERIFICATION_FAILED,
                ) from exc

        if args.emit_trusted_base_manifest:
            print(local_manifest.to_canonical_json())
            return EXIT_OK

        receipt_data: dict[str, Any] = {}
        if args.receipt is not None and args.mode != "offline-mmr":
            receipt_data = _load_json_object(args.receipt, flag_name="--receipt")
            if "trusted_base_manifest" in receipt_data:
                try:
                    local_manifest.verify_consistency(receipt_data["trusted_base_manifest"])
                except TrustedBaseManifestError as exc:
                    raise VerificationError(
                        str(exc),
                        error_code=VerifierErrorCode.TRUSTED_BASE_MISMATCH,
                        exit_code=EXIT_VERIFICATION_FAILED,
                    ) from exc

        if args.mode == "stage0":
            result = _run_stage0(args, receipt_data)
        elif args.mode == "stage1":
            result = _run_stage1(args, receipt_data)
        elif args.mode == "stage3":
            result = _run_stage3(args, receipt_data)
        elif args.mode == "replay-oracle":
            result = _run_replay_oracle(args)
        else:
            result = _run_offline_mmr(args)
        result["trusted_base_manifest"] = local_manifest.to_dict()
    except VerificationError as exc:
        return _emit_error(mode, exc)

    print(json.dumps(result, indent=2, ensure_ascii=False))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
