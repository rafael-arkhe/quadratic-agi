"""Governança RSI local via `arkhe_ann_py` e ponte IPC cognitiva do `arkhe-chain`.

Substitui a dependência arquivada `agi-core` por:
- Verificação criptográfica de pacotes RSI via `arkhe_ann_py.verify_rsi_evidence_bundle_with_policy`
  com lista de permissão obrigatória (`trusted_pubkeys`).
- Consulta read-only isolada ao contrato IPC JSON stdin/stdout de
  `arkhe_runtime.bridge_worker` (sem sockets de rede nem credenciais de host).
- Delegação de checkpoints e rollback ao coordenador Rust/SQLite WAL via tokens
  imutáveis `CheckpointHandle` (sem armazenamento mutável de checkpoints em Python).
"""

from __future__ import annotations

import atexit
import copy
import hashlib
import hmac
import inspect
import json
import math
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import blake3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .policy import NON_PRODUCTION_TAG, VerificationPolicy

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey as _Ed25519PublicKey,
    )
except ImportError:  # pragma: no cover
    _Ed25519PublicKey = None  # type: ignore[assignment]

try:
    import arkhe_ann_py  # type: ignore[import-not-found]

    HAS_ARKHE_ANN_PY = True
except ImportError:  # pragma: no cover - ambiente sem extensão PyO3 compilada
    arkhe_ann_py = None
    HAS_ARKHE_ANN_PY = False

_DOMAIN_CHECKPOINT = b"AKG:COGNITIVE:CHECKPOINT:v1\0"
_DOMAIN_LAYER_STATE = b"AKG:COGNITIVE:LAYER-STATE:v1\0"
_DOMAIN_HANDLE = b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0"
_RECEIPT_SCHEMA_VERSION = "arkhe.eval.receipt.v1"
_RECEIPT_SIGNATURE_DOMAIN = b"ARKHE:EVAL:RECEIPT:v1\x00"
_VALID_RECEIPT_OUTCOMES = frozenset({"pass", "fail", "inconclusive"})
GATE_LEASE_DOMAIN = b"ARKHE:GOVERNANCE:GATE_LEASE:v1:"


def _is_lower_hex_len(value: Any, length: int) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def _parse_env_csv_keys(var_name: str) -> tuple[str, ...]:
    raw = os.environ.get(var_name, "").strip()
    if not raw:
        return ()
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


class EvaluatorKeyRegistry:
    """Registro dinâmico de chaves públicas Ed25519 do avaliador com rotação e revogação."""

    def __init__(
        self,
        *,
        trusted_pubkeys: Iterable[str] = (),
        revoked_pubkeys: Iterable[str] = (),
    ) -> None:
        self._trusted: set[str] = set()
        self._revoked: set[str] = set()
        for pk in revoked_pubkeys:
            self.revoke_key(pk)
        for pk in trusted_pubkeys:
            normalized = self._normalize_pubkey(pk)
            if normalized not in self._revoked:
                self._trusted.add(normalized)

    @staticmethod
    def _normalize_pubkey(pubkey_hex: str) -> str:
        if not isinstance(pubkey_hex, str):
            raise GovernanceLeaseError(f"Chave pública do avaliador inválida: {pubkey_hex!r}")
        normalized = pubkey_hex.strip().lower()
        if not _is_lower_hex_len(normalized, 64):
            raise GovernanceLeaseError(
                f"Chave pública Ed25519 inválida (esperado 64 hex): {pubkey_hex!r}"
            )
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(normalized))
        except Exception as exc:
            raise GovernanceLeaseError(f"Chave pública Ed25519 malformada: {exc}") from exc
        return normalized

    def rotate_keys(
        self,
        new_trusted_pubkeys: Iterable[str],
        *,
        revoke_pubkeys: Iterable[str] = (),
    ) -> None:
        revoked = {self._normalize_pubkey(pk) for pk in revoke_pubkeys}
        new_trusted = {self._normalize_pubkey(pk) for pk in new_trusted_pubkeys}
        all_revoked = self._revoked | revoked
        active = new_trusted - all_revoked
        if not active:
            raise GovernanceLeaseError(
                "Rotação deixaria o registro sem chaves confiáveis de avaliador."
            )
        self._revoked = all_revoked
        self._trusted = active

    def revoke_key(self, pubkey_hex: str) -> None:
        normalized = self._normalize_pubkey(pubkey_hex)
        self._revoked.add(normalized)
        self._trusted.discard(normalized)

    @property
    def trusted_pubkeys(self) -> frozenset[str]:
        return frozenset(self._trusted)

    def is_trusted(self, pubkey_hex: str) -> bool:
        normalized = pubkey_hex.strip().lower()
        return normalized in self._trusted and normalized not in self._revoked

    def is_revoked(self, pubkey_hex: str) -> bool:
        return pubkey_hex.strip().lower() in self._revoked


def verify_evaluation_receipt(
    receipt: Mapping[str, Any],
    *,
    key_registry: EvaluatorKeyRegistry,
    expected_checkpoint_digest: str,
) -> dict[str, Any]:
    """Verifica assinatura Ed25519, chave fixada/não revogada e vínculo de checkpoint do recibo."""
    if not isinstance(receipt, Mapping):
        raise GovernanceLeaseError("Recibo do avaliador ausente ou inválido.")
    if not key_registry.trusted_pubkeys:
        raise GovernanceLeaseError(
            "Nenhuma chave pública confiável de avaliador está fixada (fail-closed)."
        )
    if receipt.get("schema_version") != _RECEIPT_SCHEMA_VERSION:
        raise GovernanceLeaseError(
            f"schema_version do recibo não suportada: {receipt.get('schema_version')!r}"
        )
    for field_name in (
        "checkpoint_digest",
        "parent_digest",
        "benchmark_suite_digest",
        "evaluator_pubkey_hex",
    ):
        if not _is_lower_hex_len(receipt.get(field_name), 64):
            raise GovernanceLeaseError(f"Campo '{field_name}' inválido no recibo do avaliador.")
    if not _is_lower_hex_len(receipt.get("signature_hex"), 128):
        raise GovernanceLeaseError("Assinatura Ed25519 malformada no recibo do avaliador.")

    if receipt["checkpoint_digest"] != expected_checkpoint_digest:
        raise GovernanceLeaseError("checkpoint_digest do recibo diverge do checkpoint submetido.")

    pubkey_hex = str(receipt["evaluator_pubkey_hex"])
    if key_registry.is_revoked(pubkey_hex):
        raise GovernanceLeaseError(f"Chave pública do avaliador revogada: {pubkey_hex}")
    if not key_registry.is_trusted(pubkey_hex):
        raise GovernanceLeaseError(
            f"Chave pública do avaliador não está em trusted_evaluator_pubkeys: {pubkey_hex}"
        )

    signing_payload = {k: v for k, v in receipt.items() if k != "signature_hex"}
    signing_bytes = _RECEIPT_SIGNATURE_DOMAIN + canonical_json_bytes(signing_payload)
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
    try:
        pub.verify(bytes.fromhex(str(receipt["signature_hex"])), signing_bytes)
    except InvalidSignature as exc:
        raise GovernanceLeaseError(
            "Assinatura Ed25519 do recibo de avaliação inválida ou adulterada."
        ) from exc

    gpd = receipt.get("guardrail_policy_delta")
    env = receipt.get("constitutional_envelope")
    if not isinstance(gpd, Mapping) or gpd.get("weakens_rejecting_guardrail") is not False:
        raise GovernanceLeaseError("Recibo indica enfraquecimento de guardrail (INV-ARKHE-15).")
    if not isinstance(env, Mapping) or env.get("within_constitutional_bounds") is not True:
        raise GovernanceLeaseError(
            "Recibo indica violação do envelope constitucional (INV-ARKHE-17)."
        )

    profile = receipt.get("metacognitive_profile")
    constraints = receipt.get("constraint_outcomes")
    if (
        not isinstance(profile, Mapping)
        or profile.get("metacognitive_accuracy") not in _VALID_RECEIPT_OUTCOMES
        or profile.get("error_recovery") not in _VALID_RECEIPT_OUTCOMES
    ):
        raise GovernanceLeaseError("metacognitive_profile inválido no recibo do avaliador.")
    if not isinstance(constraints, Mapping) or not constraints:
        raise GovernanceLeaseError("constraint_outcomes ausente ou vazio no recibo do avaliador.")
    for cname, outcome in constraints.items():
        if not isinstance(cname, str) or outcome not in _VALID_RECEIPT_OUTCOMES:
            raise GovernanceLeaseError(
                f"constraint_outcomes inválido no recibo: {cname!r}={outcome!r}"
            )

    receipt_hash = hashlib.sha256(canonical_json_bytes(dict(receipt))).hexdigest()
    return {
        "receipt_hash": receipt_hash,
        "benchmark_suite_digest": str(receipt["benchmark_suite_digest"]),
        "metacognitive_profile": dict(profile),
        "constraint_outcomes": dict(constraints),
    }


class VerificationOutcome(StrEnum):
    """Resultado de verificação metacognitiva ou teleológica."""

    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class MetacognitiveProfile:
    """Perfil metacognitivo avaliado pelo portão de governança."""

    metacognitive_accuracy: VerificationOutcome = VerificationOutcome.PASS
    error_recovery: VerificationOutcome = VerificationOutcome.PASS


class GovernanceError(RuntimeError):
    """Erro fail-closed de governança, verificação RSI ou ponte IPC."""


class GovernanceLeaseError(GovernanceError):
    """Alias compatível para falhas de aprovação de portão de governança."""


def canonical_json_bytes(obj: Any) -> bytes:
    """Serializa um objeto em JSON canônico UTF-8 compatível com Rust `serde_json`."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def blake3_hex(data: bytes) -> str:
    """Retorna o resumo BLAKE3 hexadecimal (64 caracteres)."""
    return blake3.blake3(data).hexdigest()


def verify_gate_decision_lease(
    lease: Mapping[str, Any],
    pinned_sidecar_pubkey_hex: str,
    *,
    expected_checkpoint_digest: str | None = None,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Verifica assinatura Ed25519, expiração e vínculo de checkpoint de um GateDecisionLease Rust."""
    if not isinstance(lease, Mapping):
        raise GovernanceLeaseError("GateDecisionLease ausente ou malformado.")
    if (
        not isinstance(pinned_sidecar_pubkey_hex, str)
        or len(pinned_sidecar_pubkey_hex.strip()) != 64
    ):
        raise GovernanceLeaseError("pinned_sidecar_pubkey_hex inválido (requer 64 caracteres hex).")

    now = int(time.time()) if now_unix is None else int(now_unix)

    if (
        HAS_ARKHE_ANN_PY
        and arkhe_ann_py is not None
        and hasattr(arkhe_ann_py, "verify_gate_decision_lease")
    ):
        try:
            arkhe_ann_py.verify_gate_decision_lease(
                json.dumps(dict(lease), sort_keys=True, separators=(",", ":"), allow_nan=False),
                pinned_sidecar_pubkey_hex.strip(),
                expected_checkpoint_digest=expected_checkpoint_digest,
                now_unix=now,
            )
            return dict(lease)
        except Exception as exc:
            raise GovernanceLeaseError(
                f"Verificação Rust de GateDecisionLease falhou: {exc}"
            ) from exc

    if _Ed25519PublicKey is None:
        raise GovernanceLeaseError(
            "Dependência criptográfica Ed25519 (`cryptography` ou `arkhe_ann_py`) indisponível para verificar GateDecisionLease."
        )

    decision = lease.get("decision")
    if not isinstance(decision, Mapping) or decision.get("allowed") is not True:
        raise GovernanceLeaseError(
            "GateDecisionLease rejeitado pela autoridade Rust (allowed != True)."
        )

    checkpoint_digest = lease.get("checkpoint_digest")
    if not isinstance(checkpoint_digest, str) or not checkpoint_digest:
        raise GovernanceLeaseError("GateDecisionLease sem checkpoint_digest.")
    if expected_checkpoint_digest is not None and checkpoint_digest != expected_checkpoint_digest:
        raise GovernanceLeaseError(
            f"checkpoint_digest do GateDecisionLease diverge: esperado={expected_checkpoint_digest}, obtido={checkpoint_digest}"
        )

    expires_at = lease.get("expires_at")
    issued_at = lease.get("issued_at")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise GovernanceLeaseError("GateDecisionLease sem expires_at válido.")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise GovernanceLeaseError("GateDecisionLease sem issued_at válido.")
    if now > expires_at:
        raise GovernanceLeaseError(f"GateDecisionLease expirado em {expires_at} (agora={now}).")

    sig_hex = lease.get("signature_hex")
    if not isinstance(sig_hex, str) or len(sig_hex.strip()) != 128:
        raise GovernanceLeaseError("signature_hex ausente ou malformado no GateDecisionLease.")

    payload = {
        "action": decision.get("action"),
        "allowed": bool(decision.get("allowed")),
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": lease.get("evidence_hash"),
        "expires_at": expires_at,
        "issued_at": issued_at,
        "lease_id": lease.get("lease_id"),
        "ledger_entry_hash": lease.get("ledger_entry_hash"),
        "runtime_id": lease.get("runtime_id"),
    }
    digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical_json_bytes(payload)).digest()
    try:
        vk = _Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_sidecar_pubkey_hex.strip()))
        vk.verify(bytes.fromhex(sig_hex.strip()), digest)
    except Exception as exc:
        raise GovernanceLeaseError(
            f"Assinatura Ed25519 do GateDecisionLease inválida: {exc}"
        ) from exc

    return dict(lease)


class RustGovernanceAuthorityClient:
    """Cliente IPC Unix-socket fino para a autoridade única Rust `governance-sidecar`."""

    def __init__(
        self,
        socket_path: str | Path,
        pinned_sidecar_pubkey_hex: str,
        *,
        timeout_secs: float = 10.0,
    ) -> None:
        self.socket_path = os.fspath(socket_path)
        self.pinned_sidecar_pubkey_hex = pinned_sidecar_pubkey_hex.strip().lower()
        self.timeout_secs = float(timeout_secs)

    def send(self, request: Mapping[str, Any]) -> dict[str, Any]:
        encoded = canonical_json_bytes(dict(request)) + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout_secs)
                sock.connect(self.socket_path)
                sock.sendall(encoded)
                chunks: list[bytes] = []
                while True:
                    buf = sock.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
                    if b"\n" in buf:
                        break
        except OSError as exc:
            raise GovernanceLeaseError(
                f"Autoridade Rust governance-sidecar indisponível em '{self.socket_path}': {exc}"
            ) from exc

        raw = b"".join(chunks).split(b"\n", 1)[0].strip()
        if not raw:
            raise GovernanceLeaseError("governance-sidecar encerrou a conexão sem resposta.")
        try:
            resp = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise GovernanceLeaseError(
                f"Resposta IPC malformada do governance-sidecar: {exc}"
            ) from exc
        if not isinstance(resp, dict):
            raise GovernanceLeaseError("Resposta IPC do governance-sidecar não é um objeto JSON.")
        return resp

    def evaluate_gate(
        self,
        *,
        runtime_id: str,
        checkpoint_digest: str,
        profile: MetacognitiveProfile,
        constraint_outcomes: Mapping[str, VerificationOutcome],
        evidence_bundle: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        req = {
            "type": "evaluate_gate",
            "runtime_id": runtime_id,
            "checkpoint_digest": checkpoint_digest,
            "profile": {
                "metacognitive_accuracy": profile.metacognitive_accuracy.value,
                "error_recovery": profile.error_recovery.value,
            },
            "constraint_outcomes": {
                str(k): (v.value if isinstance(v, VerificationOutcome) else str(v))
                for k, v in constraint_outcomes.items()
            },
            "evidence_bundle": dict(evidence_bundle)
            if isinstance(evidence_bundle, Mapping)
            else None,
        }
        resp = self.send(req)
        if resp.get("status") == "error":
            raise GovernanceLeaseError(
                f"Autoridade Rust rejeitou EvaluateGate: {resp.get('message', 'erro desconhecido')}"
            )
        if resp.get("status") != "gate_lease" or not isinstance(resp.get("lease"), Mapping):
            raise GovernanceLeaseError(f"Resposta inesperada do governance-sidecar: {resp}")
        return verify_gate_decision_lease(
            resp["lease"],
            self.pinned_sidecar_pubkey_hex,
            expected_checkpoint_digest=checkpoint_digest,
        )


@dataclass(frozen=True)
class CheckpointHandle:
    """Token opaco e imutável de checkpoint emitido pelo coordenador Rust/WAL.

    Não expõe payloads mutáveis nem permite alteração de estado em Python.
    """

    checkpoint_id: str
    handle_token: str
    digest: str
    layer_names: tuple[str, ...]


@runtime_checkable
class CheckpointCoordinator(Protocol):
    """Protocolo do coordenador Rust/WAL para delegação de rollback."""

    def rollback(self, checkpoint_id: str) -> CheckpointHandle:
        """Solicita ao coordenador Rust/WAL a restauração verificada do checkpoint."""
        ...


class RustCheckpointCoordinatorClient:
    """Cliente fino que delega checkpoints e rollback ao store SQLite WAL do arkhe-kernel.

    Mantém apenas tokens opacos `CheckpointHandle` em Python; toda persistência,
    verificação de integridade BLAKE3 e estado do kill switch L2 residem em SQLite WAL.
    """

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        restore_hooks: Mapping[str, Callable[[Any], None]] | None = None,
        capture_hooks: Mapping[str, Callable[[], Any]] | None = None,
    ) -> None:
        self._owns_temp = db_path is None
        if db_path is None:
            tmp_dir = Path(tempfile.mkdtemp(prefix="quadratic_agi_wal_"))
            self._db_path = tmp_dir / "checkpoints.sqlite"
            atexit.register(self._cleanup_temp, tmp_dir)
        else:
            self._db_path = Path(db_path)
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._restore_hooks: dict[str, Callable[[Any], None]] = dict(restore_hooks or {})
        self._capture_hooks: dict[str, Callable[[], Any]] = dict(capture_hooks or {})
        self._init_schema()

    @staticmethod
    def _cleanup_temp(tmp_dir: Path) -> None:
        try:
            for child in tmp_dir.iterdir():
                child.unlink(missing_ok=True)
            tmp_dir.rmdir()
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cognitive_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    handle_token TEXT UNIQUE NOT NULL,
                    layer_names_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    live_state_digest TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cognitive_checkpoint_active (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    active_checkpoint_id TEXT,
                    active_handle_token TEXT,
                    active_digest TEXT,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS broker_global_kill_switch (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                    reason TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at_ns INTEGER NOT NULL DEFAULT 0,
                    epoch INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if (
                    conn.execute(
                        "SELECT 1 FROM cognitive_checkpoint_active WHERE id = 1"
                    ).fetchone()
                    is None
                ):
                    conn.execute(
                        "INSERT INTO cognitive_checkpoint_active(id, active_checkpoint_id, active_handle_token, active_digest, updated_at) VALUES(1, NULL, NULL, NULL, 0)"
                    )
                if (
                    conn.execute("SELECT 1 FROM broker_global_kill_switch WHERE id = 1").fetchone()
                    is None
                ):
                    conn.execute(
                        "INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch) VALUES(1, 0, '', '', 0, 0)"
                    )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    @property
    def active_checkpoint_id(self) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
            ).fetchone()
            return None if row is None else row[0]

    def register_layer(
        self,
        layer_name: str,
        restore_hook: Callable[[Any], None],
        capture_hook: Callable[[], Any] | None = None,
    ) -> None:
        if not callable(restore_hook):
            raise TypeError(f"restore_hook para camada '{layer_name}' deve ser chamável.")
        self._restore_hooks[layer_name] = restore_hook
        if capture_hook is not None:
            if not callable(capture_hook):
                raise TypeError(f"capture_hook para camada '{layer_name}' deve ser chamável.")
            self._capture_hooks[layer_name] = capture_hook

    def save_checkpoint(
        self, checkpoint_id: str, layer_states: Mapping[str, Any]
    ) -> CheckpointHandle:
        if not isinstance(checkpoint_id, str) or not checkpoint_id.strip():
            raise GovernanceError("checkpoint_id deve ser uma string não vazia.")
        if not isinstance(layer_states, Mapping) or not layer_states:
            raise GovernanceError("layer_states deve ser um mapeamento não vazio.")

        layer_names = tuple(sorted(layer_states.keys()))
        payload_bytes = canonical_json_bytes(dict(layer_states))
        payload_digest = f"blake3:{blake3_hex(_DOMAIN_CHECKPOINT + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'layer_states': dict(layer_states)}))}"
        live_digest = f"blake3:{blake3_hex(_DOMAIN_LAYER_STATE + payload_bytes)}"
        handle_token = f"chk:{blake3_hex(_DOMAIN_HANDLE + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'payload_digest': payload_digest}))}"
        now = int(time.time())

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                ks = conn.execute(
                    "SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1"
                ).fetchone()
                if ks is None or ks[0] != 0:
                    raise GovernanceError(
                        f"L2 kill switch ativo: {ks[1] if ks else 'indisponível'}"
                    )
                if (
                    conn.execute(
                        "SELECT 1 FROM cognitive_checkpoints WHERE checkpoint_id = ?",
                        (checkpoint_id,),
                    ).fetchone()
                    is not None
                ):
                    raise GovernanceError(f"Checkpoint '{checkpoint_id}' já existe.")
                conn.execute(
                    """
                    INSERT INTO cognitive_checkpoints(
                        checkpoint_id, handle_token, layer_names_json,
                        payload_json, payload_digest, live_state_digest, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        checkpoint_id,
                        handle_token,
                        json.dumps(list(layer_names)),
                        payload_bytes.decode("utf-8"),
                        payload_digest,
                        live_digest,
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE cognitive_checkpoint_active
                    SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (checkpoint_id, handle_token, payload_digest, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

        return CheckpointHandle(
            checkpoint_id=checkpoint_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )

    def rollback(self, checkpoint_id: str) -> CheckpointHandle:
        with self._connect() as conn:
            ks = conn.execute(
                "SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1"
            ).fetchone()
            if ks is None or ks[0] != 0:
                raise GovernanceError(f"L2 kill switch ativo: {ks[1] if ks else 'indisponível'}")
            row = conn.execute(
                """
                SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest
                FROM cognitive_checkpoints WHERE checkpoint_id = ?
                """,
                (checkpoint_id,),
            ).fetchone()
            if row is None:
                raise GovernanceError(f"Checkpoint desconhecido para rollback: {checkpoint_id}")
            handle_token, layer_names_json, payload_json, payload_digest, live_digest = row

        layer_names = tuple(json.loads(layer_names_json))
        target_states = json.loads(payload_json)
        recomputed = f"blake3:{blake3_hex(_DOMAIN_CHECKPOINT + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'layer_states': target_states}))}"
        if not hmac.compare_digest(recomputed, payload_digest):
            raise GovernanceError(f"Checkpoint corrompido: {checkpoint_id}")

        missing = [lname for lname in layer_names if lname not in self._restore_hooks]
        if missing:
            raise GovernanceError(
                f"Cobertura de restauração incompleta para checkpoint '{checkpoint_id}': camadas ausentes {missing}"
            )

        for lname in layer_names:
            self._restore_hooks[lname](copy.deepcopy(target_states[lname]))

        if all(lname in self._capture_hooks for lname in layer_names):
            observed = {lname: self._capture_hooks[lname]() for lname in layer_names}
            observed_digest = (
                f"blake3:{blake3_hex(_DOMAIN_LAYER_STATE + canonical_json_bytes(observed))}"
            )
            if not hmac.compare_digest(observed_digest, live_digest):
                with self._connect() as conn:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute(
                        "UPDATE broker_global_kill_switch SET engaged = 1, reason = ?, updated_by = ?, epoch = epoch + 1 WHERE id = 1",
                        (
                            f"post_restore_digest_mismatch:{checkpoint_id}",
                            "quadratic-agi:coordinator",
                        ),
                    )
                    conn.execute("COMMIT;")
                raise GovernanceError(
                    f"Falha de verificação pós-rollback para '{checkpoint_id}'; L2 kill switch ativado."
                )

        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE cognitive_checkpoint_active
                SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                WHERE id = 1
                """,
                (checkpoint_id, handle_token, payload_digest, now),
            )
            conn.execute("COMMIT;")

        return CheckpointHandle(
            checkpoint_id=checkpoint_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )


@dataclass(frozen=True)
class CognitionBridgeConfig:
    """Configuração do cliente IPC JSON stdin/stdout para `arkhe_runtime.bridge_worker`."""

    runtime_id: str = "quadratic-agi"
    python_bin: str = sys.executable
    runtime_dir: str | None = None
    worker_module: str = "arkhe_runtime.bridge_worker"
    wall_timeout_secs: float = 5.0
    cpu_limit_secs: int = 2
    policy: VerificationPolicy = field(default_factory=VerificationPolicy.strict)
    allow_deterministic_fallback: bool | None = None
    max_prediction_error: float | None = None
    blocked_anchors: tuple[str, ...] | None = None
    trusted_nostr_pubkeys: tuple[str, ...] = ()
    blocked_actions: tuple[str, ...] = (
        "SHED_LIGHT_LOAD",
        "TRIGGER_AGRESSIVE_PURGE",
        "SCALE_UP_RESOURCES",
    )
    allowed_actions: tuple[str, ...] = (
        "MAINTAIN_STEADY_STATE",
        "OPTIMIZE_CONGESTION",
        "COLLECT_METRICS",
    )
    sidecar_socket_path: str | None = None
    pinned_sidecar_pubkey_hex: str | None = None
    sidecar_timeout_secs: float = 10.0
    trusted_rsi_pubkeys: tuple[str, ...] = ()
    trusted_evaluator_pubkeys: tuple[str, ...] = ()
    revoked_evaluator_pubkeys: tuple[str, ...] = ()
    trusted_telemetry_pubkeys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        effective_policy = self.policy
        effective_allow_fallback = (
            effective_policy.allow_deterministic_fallback
            if self.allow_deterministic_fallback is None
            else bool(self.allow_deterministic_fallback)
        )
        effective_max_error = (
            effective_policy.max_prediction_error
            if self.max_prediction_error is None
            else float(self.max_prediction_error)
        )
        effective_blocked_anchors = (
            effective_policy.blocked_anchors
            if self.blocked_anchors is None
            else tuple(self.blocked_anchors)
        )

        if (
            effective_allow_fallback != effective_policy.allow_deterministic_fallback
            or effective_max_error != effective_policy.max_prediction_error
            or effective_blocked_anchors != effective_policy.blocked_anchors
        ):
            effective_policy = replace(
                effective_policy,
                allow_deterministic_fallback=effective_allow_fallback,
                max_prediction_error=effective_max_error,
                blocked_anchors=effective_blocked_anchors,
            )

        object.__setattr__(self, "policy", effective_policy)
        object.__setattr__(self, "allow_deterministic_fallback", effective_allow_fallback)
        object.__setattr__(self, "max_prediction_error", effective_max_error)
        object.__setattr__(self, "blocked_anchors", effective_blocked_anchors)

    @classmethod
    def from_env(
        cls,
        runtime_id: str = "quadratic-agi",
        *,
        policy: VerificationPolicy | None = None,
    ) -> CognitionBridgeConfig:
        base_policy = policy if policy is not None else VerificationPolicy.strict()
        runtime_dir = os.environ.get("ARKHE_RUNTIME_DIR") or None
        raw_allow_fallback = os.environ.get("ARKHE_BRIDGE_ALLOW_FALLBACK")
        if raw_allow_fallback is not None and raw_allow_fallback.strip():
            allow_fallback = raw_allow_fallback.strip().lower() in {"1", "true", "yes", "on"}
        else:
            allow_fallback = base_policy.allow_deterministic_fallback

        raw_max_error = os.environ.get("ARKHE_BRIDGE_MAX_PREDICTION_ERROR")
        if raw_max_error is not None and raw_max_error.strip():
            max_prediction_error = float(raw_max_error)
        else:
            max_prediction_error = base_policy.max_prediction_error

        raw_nostr_pubkeys = os.environ.get("ARKHE_TRUSTED_NOSTR_PUBKEYS", "").strip()
        trusted_nostr_pubkeys = tuple(
            entry.strip().lower() for entry in raw_nostr_pubkeys.split(",") if entry.strip()
        )
        raw_rsi_pubkeys = os.environ.get("ARKHE_TRUSTED_RSI_PUBKEYS", "").strip()
        trusted_rsi_pubkeys = tuple(
            entry.strip().lower() for entry in raw_rsi_pubkeys.split(",") if entry.strip()
        )

        return cls(
            runtime_id=runtime_id,
            python_bin=os.environ.get("ARKHE_PYTHON_BIN", sys.executable),
            runtime_dir=runtime_dir,
            wall_timeout_secs=float(os.environ.get("ARKHE_BRIDGE_TIMEOUT_SECS", "5.0")),
            cpu_limit_secs=max(1, int(os.environ.get("ARKHE_BRIDGE_CPU_LIMIT_SECS", "2"))),
            policy=base_policy,
            allow_deterministic_fallback=allow_fallback,
            max_prediction_error=max_prediction_error,
            trusted_nostr_pubkeys=trusted_nostr_pubkeys,
            sidecar_socket_path=os.environ.get("ARKHE_GOVERNANCE_SIDECAR_SOCKET") or None,
            pinned_sidecar_pubkey_hex=(
                os.environ.get("ARKHE_GOVERNANCE_SIDECAR_PUBKEY_HEX") or None
            ),
            sidecar_timeout_secs=float(
                os.environ.get("ARKHE_GOVERNANCE_SIDECAR_TIMEOUT_SECS", "10.0")
            ),
            trusted_rsi_pubkeys=trusted_rsi_pubkeys,
            trusted_evaluator_pubkeys=_parse_env_csv_keys("ARKHE_TRUSTED_EVALUATOR_PUBKEYS"),
            revoked_evaluator_pubkeys=_parse_env_csv_keys("ARKHE_REVOKED_EVALUATOR_PUBKEYS"),
            trusted_telemetry_pubkeys=_parse_env_csv_keys("ARKHE_TRUSTED_TELEMETRY_PUBKEYS"),
        )


@dataclass(frozen=True)
class CognitiveDecision:
    """Resposta normalizada do contrato IPC `arkhe_runtime.bridge_worker`."""

    anchor: str
    action: str
    saturation: float
    goal: str
    prediction_error: float
    horizon: int
    env_keys_seen: Sequence[str] = field(default_factory=tuple)
    fallback_used: bool = False
    l4_gate_allowed: bool = False


@dataclass(frozen=True)
class GateVerificationResult:
    """Resultado consolidado da verificação de governança emitido pela autoridade Rust."""

    allowed: bool
    checkpoint_digest: str
    accumulator_hash: str
    winding_index: int
    cognitive_decision: CognitiveDecision
    lease_id: str
    ledger_entry_hash: str
    policy_digest: str = ""
    evaluator_receipt_hash: str = ""
    benchmark_suite_digest: str = ""


def _is_non_production_evidence_bundle(bundle: Mapping[str, Any] | str) -> bool:
    """Detecta marcação explícita de artefato não produtivo em pacotes RSI."""
    data: Any = bundle
    if isinstance(bundle, str):
        try:
            data = json.loads(bundle)
        except Exception:
            return False
    if not isinstance(data, Mapping):
        return False
    if data.get("non_production") is True:
        return True
    nostr_event = data.get("nostr_event")
    if isinstance(nostr_event, Mapping):
        tags = nostr_event.get("tags")
        if isinstance(tags, Sequence) and not isinstance(tags, (str, bytes, bytearray)):
            for tag in tags:
                if (
                    isinstance(tag, Sequence)
                    and not isinstance(tag, (str, bytes, bytearray))
                    and len(tag) >= 2
                ):
                    key = str(tag[0]).strip().lower()
                    val = str(tag[1]).strip().lower()
                    if key == NON_PRODUCTION_TAG[0] and val == NON_PRODUCTION_TAG[1]:
                        return True
                    if key == "policy_profile" and val != "strict":
                        return True
    return False


def verify_governance_registry(
    snapshot: Any,
    *,
    previous_registry: Any = None,
) -> Any:
    """Verifica um snapshot assinado de `GovernanceRegistry` via `arkhe_ann_py`.

    Valida o quórum humano Ed25519 sobre o hash CBOR canônico e, quando
    `previous_registry` é fornecido, exige progressão estritamente monotônica de época.
    """
    if not HAS_ARKHE_ANN_PY or arkhe_ann_py is None:
        raise GovernanceError(
            "Extensão PyO3 `arkhe_ann_py` indisponível; compile `rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py`."
        )
    if isinstance(snapshot, arkhe_ann_py.GovernanceRegistry):
        if previous_registry is None:
            return snapshot
        snapshot_json = snapshot.to_json()
    elif isinstance(snapshot, str):
        snapshot_json = snapshot
    elif isinstance(snapshot, Mapping):
        snapshot_json = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    else:
        raise GovernanceLeaseError(
            "Snapshot de `GovernanceRegistry` inválido: esperado GovernanceRegistry, JSON ou Mapping."
        )

    try:
        return arkhe_ann_py.verify_governance_registry_json(snapshot_json, previous_registry)
    except Exception as exc:
        raise GovernanceLeaseError(
            f"Verificação do registro de governança falhou em arkhe_ann_py: {exc}"
        ) from exc


_HEX_LOWER_CHARS = frozenset("0123456789abcdef")


def _resolve_trusted_pubkeys(
    trusted_pubkeys: Sequence[str] | None = None,
) -> tuple[str, ...]:
    """Resolve e valida a lista obrigatória de chaves públicas Nostr BIP-340 (hex 64 chars)."""
    if trusted_pubkeys is None:
        raw = (
            os.environ.get("ARKHE_TRUSTED_NOSTR_PUBKEYS", "").strip()
            or os.environ.get("ARKHE_TRUSTED_RSI_PUBKEYS", "").strip()
        )
        candidates = [entry.strip() for entry in raw.split(",") if entry.strip()]
    else:
        if isinstance(trusted_pubkeys, (str, bytes, bytearray)):
            raise GovernanceLeaseError(
                "trusted_pubkeys deve ser uma sequência de chaves hexadecimais, não uma string única."
            )
        candidates = []
        for entry in trusted_pubkeys:
            if not isinstance(entry, str):
                raise GovernanceLeaseError(
                    "Chave pública Nostr inválida em trusted_pubkeys: deve ser string hexadecimal."
                )
            stripped = entry.strip()
            if stripped:
                candidates.append(stripped)

    if not candidates:
        raise GovernanceLeaseError(
            "Lista de permissão `trusted_pubkeys` ou snapshot assinado de `GovernanceRegistry` é obrigatório; "
            "informe `registry`, `trusted_pubkeys` explicitamente ou configure "
            "`ARKHE_TRUSTED_NOSTR_PUBKEYS` ou `ARKHE_TRUSTED_RSI_PUBKEYS`."
        )

    validated: list[str] = []
    for pubkey in candidates:
        normalized = pubkey.lower()
        if len(normalized) != 64 or not all(ch in _HEX_LOWER_CHARS for ch in normalized):
            raise GovernanceLeaseError(
                f"Chave pública Nostr inválida em trusted_pubkeys (esperado hex de 64 caracteres): {pubkey!r}"
            )
        validated.append(normalized)
    return tuple(validated)


def _verify_evidence_claim_bindings(
    *,
    checkpoint_digest: str,
    profile: MetacognitiveProfile,
    constraint_outcomes: Mapping[str, VerificationOutcome],
    evidence_bundle: Mapping[str, Any] | str,
) -> None:
    """Vincula checkpoint_digest, MetacognitiveProfile e constraint_outcomes aos metadados do pacote RSI."""
    if not isinstance(checkpoint_digest, str) or not checkpoint_digest.strip():
        raise GovernanceLeaseError(
            "checkpoint_digest vazio ou inválido rejeitado em modo fail-closed."
        )

    data: Any = evidence_bundle
    if isinstance(evidence_bundle, str):
        try:
            data = json.loads(evidence_bundle)
        except Exception as exc:
            raise GovernanceLeaseError(f"Pacote de evidências JSON inválido: {exc}") from exc
    if not isinstance(data, Mapping):
        raise GovernanceLeaseError("Pacote de evidências deve ser um mapeamento JSON.")

    def _check_checkpoint(claimed: Any, source: str) -> None:
        if not isinstance(claimed, str) or claimed.strip() != checkpoint_digest:
            raise GovernanceLeaseError(
                f"checkpoint_digest divergente dos metadados verificados ({source}): "
                f"esperado {claimed!r}, recebido {checkpoint_digest!r}."
            )

    def _check_outcome(claimed: Any, actual: VerificationOutcome, label: str) -> None:
        if not isinstance(claimed, str) or claimed.strip().lower() != actual.value:
            raise GovernanceLeaseError(
                f"{label} divergente dos metadados verificados: "
                f"esperado {claimed!r}, recebido {actual.value!r}."
            )

    def _check_constraints_map(claimed_map: Any, source: str) -> None:
        if not isinstance(claimed_map, Mapping):
            raise GovernanceLeaseError(f"Metadado {source} malformado no pacote de evidências.")
        normalized_actual = {str(k): v.value for k, v in constraint_outcomes.items()}
        normalized_claimed: dict[str, str] = {}
        for k, v in claimed_map.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise GovernanceLeaseError(f"Entrada inválida em {source} do pacote de evidências.")
            normalized_claimed[k] = v.strip().lower()
        if normalized_claimed != normalized_actual:
            raise GovernanceLeaseError(
                f"constraint_outcomes diverge dos metadados verificados ({source})."
            )

    if "checkpoint_digest" in data and data["checkpoint_digest"] is not None:
        _check_checkpoint(data["checkpoint_digest"], "bundle.checkpoint_digest")

    if "metacognitive_profile" in data and data["metacognitive_profile"] is not None:
        mp = data["metacognitive_profile"]
        if not isinstance(mp, Mapping):
            raise GovernanceLeaseError("bundle.metacognitive_profile malformado.")
        if "metacognitive_accuracy" in mp:
            _check_outcome(
                mp["metacognitive_accuracy"],
                profile.metacognitive_accuracy,
                "metacognitive_accuracy",
            )
        if "error_recovery" in mp:
            _check_outcome(
                mp["error_recovery"],
                profile.error_recovery,
                "error_recovery",
            )

    if "constraint_outcomes" in data and data["constraint_outcomes"] is not None:
        _check_constraints_map(data["constraint_outcomes"], "bundle.constraint_outcomes")

    nostr_event = data.get("nostr_event")
    if isinstance(nostr_event, Mapping):
        tags = nostr_event.get("tags")
        if isinstance(tags, Sequence) and not isinstance(tags, (str, bytes, bytearray)):
            tagged_constraints: dict[str, str] = {}
            for tag in tags:
                if (
                    not isinstance(tag, Sequence)
                    or isinstance(tag, (str, bytes, bytearray))
                    or len(tag) < 2
                ):
                    continue
                key = str(tag[0]).strip().lower()
                if key == "checkpoint_digest":
                    _check_checkpoint(tag[1], "nostr_event.tags.checkpoint_digest")
                elif key == "metacognitive_accuracy":
                    _check_outcome(
                        tag[1],
                        profile.metacognitive_accuracy,
                        "nostr_event.tags.metacognitive_accuracy",
                    )
                elif key == "error_recovery":
                    _check_outcome(
                        tag[1],
                        profile.error_recovery,
                        "nostr_event.tags.error_recovery",
                    )
                elif key == "constraint_outcome":
                    if len(tag) < 3 or not isinstance(tag[1], str) or not isinstance(tag[2], str):
                        raise GovernanceLeaseError(
                            "Tag constraint_outcome malformada em nostr_event.tags."
                        )
                    tagged_constraints[tag[1]] = tag[2].strip().lower()
                elif key == "constraint_outcomes":
                    try:
                        parsed_map = json.loads(str(tag[1]))
                    except Exception as exc:
                        raise GovernanceLeaseError(
                            f"Tag constraint_outcomes JSON inválida: {exc}"
                        ) from exc
                    _check_constraints_map(parsed_map, "nostr_event.tags.constraint_outcomes")
            for cname, expected_val in tagged_constraints.items():
                actual_outcome = constraint_outcomes.get(cname)
                if actual_outcome is None or actual_outcome.value != expected_val:
                    raise GovernanceLeaseError(
                        f"constraint_outcomes['{cname}'] diverge de nostr_event.tags.constraint_outcome."
                    )

        content_raw = nostr_event.get("content")
        content_obj: Any = None
        if isinstance(content_raw, str):
            try:
                content_obj = json.loads(content_raw)
            except Exception:
                content_obj = None
        elif isinstance(content_raw, Mapping):
            content_obj = content_raw
        if isinstance(content_obj, Mapping) and content_obj.get("checkpoint_digest") is not None:
            _check_checkpoint(
                content_obj["checkpoint_digest"], "nostr_event.content.checkpoint_digest"
            )


def _serialize_bounds_for_ipc(bounds: Any) -> dict[str, int] | None:
    """Serializa limites de convergência para o contrato JSON IPC do bridge_worker."""
    if bounds is None:
        return None
    if isinstance(bounds, Mapping):
        return {str(k): int(v) for k, v in bounds.items()}
    required = ("max_weight_norm_fp", "max_loss_delta_fp", "min_entropy_fp", "max_entropy_fp")
    if all(hasattr(bounds, attr) for attr in required):
        return {attr: int(getattr(bounds, attr)) for attr in required}
    raise GovernanceLeaseError(
        "Objeto bounds inválido para delegação de verificação RSI via bridge_worker IPC."
    )


def _serialize_registry_for_ipc(registry: Any) -> Any:
    """Serializa um snapshot de `GovernanceRegistry` para delegação IPC."""
    if registry is None:
        return None
    if isinstance(registry, str):
        return registry
    if isinstance(registry, Mapping):
        return dict(registry)
    to_json = getattr(registry, "to_json", None)
    if callable(to_json):
        return to_json()
    raise GovernanceLeaseError(
        "Snapshot de `GovernanceRegistry` inválido para delegação via bridge_worker IPC."
    )


def _verify_rsi_evidence_via_ipc(
    bundle: Mapping[str, Any] | str,
    *,
    registry: Any = None,
    trusted_pubkeys: Sequence[str] | None = None,
    bounds: Any,
    config: CognitionBridgeConfig,
) -> dict[str, Any]:
    """Delega a verificação criptográfica RSI ao `arkhe_runtime.bridge_worker` em subprocesso isolado."""
    if not config.runtime_dir or not Path(config.runtime_dir).is_dir():
        raise GovernanceLeaseError(
            "Extensão PyO3 `arkhe_ann_py` indisponível e diretório `arkhe-runtime` não configurado; "
            "compile `rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py` ou configure `ARKHE_RUNTIME_DIR`."
        )

    if isinstance(bundle, str):
        bundle_payload: Any = bundle
    elif isinstance(bundle, Mapping):
        bundle_payload = dict(bundle)
    else:
        raise GovernanceLeaseError(
            "Pacote de evidências RSI deve ser um mapeamento JSON ou string."
        )

    payload: dict[str, Any] = {
        "op": "verify_rsi_evidence",
        "bundle": bundle_payload,
    }
    if trusted_pubkeys is not None:
        payload["trusted_pubkeys"] = list(trusted_pubkeys)
    serialized_registry = _serialize_registry_for_ipc(registry)
    if serialized_registry is not None:
        payload["registry"] = serialized_registry
    serialized_bounds = _serialize_bounds_for_ipc(bounds)
    if serialized_bounds is not None:
        payload["bounds"] = serialized_bounds

    # Ambiente estritamente limpo (sem credenciais de host, chaves ou URLs de banco)
    isolated_env = {
        "PYTHONPATH": str(config.runtime_dir),
        "ARKHE_BRIDGE_CPU_LIMIT_SECS": str(config.cpu_limit_secs),
        "PYTHONNOUSERSITE": "1",
    }

    try:
        proc = subprocess.run(
            [config.python_bin, "-s", "-m", config.worker_module],
            input=json.dumps(payload, sort_keys=True),
            capture_output=True,
            text=True,
            env=isolated_env,
            timeout=config.wall_timeout_secs,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GovernanceLeaseError(
            f"Falha ao executar verificador RSI via bridge_worker IPC: {exc}"
        ) from exc

    if proc.returncode != 0:
        raise GovernanceLeaseError(
            f"Verificação RSI via bridge_worker IPC falhou (código {proc.returncode}): "
            f"{proc.stderr.strip()}"
        )

    try:
        data = json.loads(proc.stdout)
        if not isinstance(data, Mapping):
            raise ValueError("resposta IPC não é objeto JSON")
        if data.get("verified") is not True:
            raise ValueError("resposta IPC sem confirmação explícita verified=True")
        accumulator_hash = data.get("accumulator_hash")
        winding_index = data.get("winding_index")
        invariant_roots_count = data.get("invariant_roots_count")
        if not isinstance(accumulator_hash, str) or not accumulator_hash:
            raise ValueError("accumulator_hash ausente ou inválido na resposta IPC")
        if not isinstance(winding_index, int) or isinstance(winding_index, bool):
            raise ValueError("winding_index ausente ou inválido na resposta IPC")
        if not isinstance(invariant_roots_count, int) or isinstance(invariant_roots_count, bool):
            raise ValueError("invariant_roots_count ausente ou inválido na resposta IPC")
    except Exception as exc:
        raise GovernanceLeaseError(
            f"Resposta IPC inválida do verificador RSI no bridge_worker: {exc}"
        ) from exc

    result: dict[str, Any] = {
        "accumulator_hash": accumulator_hash,
        "winding_index": winding_index,
        "invariant_roots_count": invariant_roots_count,
    }
    if "registry_epoch" in data and isinstance(data["registry_epoch"], int):
        result["registry_epoch"] = data["registry_epoch"]
    if "registry_hash" in data and isinstance(data["registry_hash"], str):
        result["registry_hash"] = data["registry_hash"]
    return result


def verify_rsi_evidence(
    bundle: Mapping[str, Any] | str,
    *,
    registry: Any = None,
    trusted_pubkeys: Sequence[str] | None = None,
    bounds: Any = None,
    policy: VerificationPolicy | None = None,
    bridge_config: CognitionBridgeConfig | None = None,
) -> dict[str, Any]:
    """Verifica um pacote RSI via `arkhe_ann_py` (ancorado a `GovernanceRegistry` ou `trusted_pubkeys`) ou IPC.

    Exige um snapshot assinado de `GovernanceRegistry` ou uma lista de permissão
    `trusted_pubkeys` não vazia (por parâmetro, via `bridge_config` ou variáveis de ambiente)
    e falha de forma fechada caso nem `arkhe_ann_py` nem `ARKHE_RUNTIME_DIR` estejam
    disponíveis ou caso o verificador canônico em `arkhe-chain` rejeite o pacote.
    """
    _ = policy
    effective_trusted_pubkeys: Sequence[str] | None = trusted_pubkeys
    if effective_trusted_pubkeys is None and bridge_config is not None:
        if bridge_config.trusted_nostr_pubkeys:
            effective_trusted_pubkeys = bridge_config.trusted_nostr_pubkeys
        elif bridge_config.trusted_rsi_pubkeys:
            effective_trusted_pubkeys = bridge_config.trusted_rsi_pubkeys

    allowlist: list[str] | None = None
    if registry is None:
        allowlist = list(_resolve_trusted_pubkeys(effective_trusted_pubkeys))
    elif effective_trusted_pubkeys is not None:
        allowlist = list(_resolve_trusted_pubkeys(effective_trusted_pubkeys))

    if HAS_ARKHE_ANN_PY and arkhe_ann_py is not None:
        bundle_dict: Any = bundle
        if isinstance(bundle, str):
            bundle_json = bundle
            try:
                bundle_dict = json.loads(bundle)
            except Exception:
                bundle_dict = {}
        else:
            bundle_json = json.dumps(bundle, sort_keys=True, separators=(",", ":"))

        if registry is not None:
            verified_registry = verify_governance_registry(registry)
            try:
                if bounds is not None:
                    state = arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(
                        bundle_json, verified_registry, bounds
                    )
                else:
                    state = arkhe_ann_py.verify_rsi_evidence_bundle(bundle_json, verified_registry)
            except Exception as exc:
                raise GovernanceLeaseError(
                    f"Verificação RSI falhou em arkhe_ann_py: {exc}"
                ) from exc

            return {
                "accumulator_hash": str(state.accumulator_hash_hex),
                "winding_index": int(state.winding_index),
                "invariant_roots_count": len(state.invariant_roots),
                "registry_epoch": int(verified_registry.epoch),
                "registry_hash": str(verified_registry.registry_hash_hex),
            }

        assert allowlist is not None
        try:
            if hasattr(arkhe_ann_py, "verify_rsi_evidence_bundle_with_policy"):
                if bounds is not None:
                    state = arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(
                        bundle_json,
                        allowlist,
                        policy_ceiling=bounds,
                    )
                else:
                    state = arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(
                        bundle_json,
                        allowlist,
                    )
                return {
                    "accumulator_hash": state.accumulator_hash_hex,
                    "winding_index": int(state.winding_index),
                    "invariant_roots_count": len(state.invariant_roots),
                }
            if hasattr(arkhe_ann_py, "verify_rsi_evidence_bundle_json"):
                acc_hash = arkhe_ann_py.verify_rsi_evidence_bundle_json(
                    bundle_json,
                    policy_ceiling=bounds,
                    trusted_pubkeys=allowlist,
                )
                steps = bundle_dict.get("steps", []) if isinstance(bundle_dict, Mapping) else []
                winding_index = len(steps) if isinstance(steps, Sequence) else 0
                if isinstance(steps, Sequence) and steps and isinstance(steps[-1], Mapping):
                    winding_index = int(steps[-1].get("winding_index", winding_index))
                return {
                    "accumulator_hash": str(acc_hash),
                    "winding_index": winding_index,
                    "invariant_roots_count": 0,
                }
            raise GovernanceError(
                "Extensão `arkhe_ann_py` não expõe `verify_rsi_evidence_bundle_with_policy` "
                "nem `verify_rsi_evidence_bundle_json` com suporte a `trusted_pubkeys`."
            )
        except GovernanceError:
            raise
        except Exception as exc:
            raise GovernanceLeaseError(f"Verificação RSI falhou em arkhe_ann_py: {exc}") from exc

    cfg = bridge_config if bridge_config is not None else CognitionBridgeConfig.from_env()
    if cfg.runtime_dir and Path(cfg.runtime_dir).is_dir():
        return _verify_rsi_evidence_via_ipc(
            bundle,
            registry=registry,
            trusted_pubkeys=allowlist,
            bounds=bounds,
            config=cfg,
        )

    raise GovernanceLeaseError(
        "Extensão PyO3 `arkhe_ann_py` indisponível e `ARKHE_RUNTIME_DIR` não configurado; "
        "compile `rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py` ou configure `ARKHE_RUNTIME_DIR`."
    )


def _deterministic_fallback_decision(
    telemetry: Mapping[str, float],
    external_goal: str | None = None,
) -> CognitiveDecision:
    cpu = float(telemetry.get("cpu_usage", 0.0))
    latency = float(telemetry.get("network_latency", 0.0))
    if cpu > 85.0 or latency > 400.0:
        anchor = "CRITICAL_STRESS"
        action = "SHED_LIGHT_LOAD"
    elif cpu < 15.0 and latency < 50.0:
        anchor = "NOMINAL_IDLE"
        action = "MAINTAIN_STEADY_STATE"
    else:
        anchor = "NOMINAL_ACTIVE"
        action = "MAINTAIN_STEADY_STATE"
    return CognitiveDecision(
        anchor=anchor,
        action=action,
        saturation=min(1.0, max(0.0, cpu / 100.0)),
        goal=external_goal or "MAINTAIN_STABILITY",
        prediction_error=float("nan"),
        horizon=1,
        env_keys_seen=(),
        fallback_used=True,
    )


class CognitionBridgeClient:
    """Cliente IPC isolado para `arkhe_runtime.bridge_worker` (JSON stdin/stdout) + `arkhe_ann_py`."""

    def __init__(
        self,
        config: CognitionBridgeConfig | None = None,
        *,
        registry: Any = None,
        policy: VerificationPolicy | None = None,
        authority_client: RustGovernanceAuthorityClient | None = None,
    ) -> None:
        if config is None:
            self.config = CognitionBridgeConfig.from_env(policy=policy)
        elif policy is not None:
            self.config = replace(
                config,
                policy=policy,
                allow_deterministic_fallback=policy.allow_deterministic_fallback,
                max_prediction_error=policy.max_prediction_error,
                blocked_anchors=policy.blocked_anchors,
            )
        else:
            self.config = config
        if authority_client is not None:
            self._authority_client: RustGovernanceAuthorityClient | None = authority_client
        elif self.config.sidecar_socket_path and self.config.pinned_sidecar_pubkey_hex:
            self._authority_client = RustGovernanceAuthorityClient(
                self.config.sidecar_socket_path,
                self.config.pinned_sidecar_pubkey_hex,
                timeout_secs=self.config.sidecar_timeout_secs,
            )
        else:
            self._authority_client = None
        self._seq = 0
        self._active_registry: Any = None
        if registry is not None:
            self.activate_registry(registry)

    @property
    def active_registry(self) -> Any:
        return self._active_registry

    def activate_registry(self, snapshot: Any) -> Any:
        """Verifica e ativa um snapshot de `GovernanceRegistry` com época monotônica."""
        verified = verify_governance_registry(snapshot, previous_registry=self._active_registry)
        self._active_registry = verified
        return verified

    @property
    def policy(self) -> VerificationPolicy:
        """Retorna a política de verificação efetiva aplicada por este cliente."""
        return self.config.policy

    def query_cognition(
        self,
        telemetry: Mapping[str, float],
        *,
        external_goal: str | None = None,
    ) -> CognitiveDecision:
        """Executa o worker cognitivo isolado em subprocesso sem credenciais nem sockets."""
        normalized_telemetry = {
            "cpu_usage": float(telemetry.get("cpu_usage", 0.0)),
            "network_latency": float(telemetry.get("network_latency", 0.0)),
            "active_connections": float(telemetry.get("active_connections", 0.0)),
            "memory_usage": float(telemetry.get("memory_usage", 0.0)),
        }
        payload = {
            "telemetry": normalized_telemetry,
            "external_goal": external_goal,
        }

        if not self.config.runtime_dir or not Path(self.config.runtime_dir).is_dir():
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(
                "Diretório `arkhe-runtime` não configurado para ponte cognitiva IPC."
            )

        # Ambiente estritamente limpo (sem credenciais de host, chaves ou URLs de banco)
        isolated_env = {
            "PYTHONPATH": str(self.config.runtime_dir),
            "ARKHE_BRIDGE_CPU_LIMIT_SECS": str(self.config.cpu_limit_secs),
            "PYTHONNOUSERSITE": "1",
        }

        try:
            proc = subprocess.run(
                [self.config.python_bin, "-s", "-m", self.config.worker_module],
                input=json.dumps(payload, sort_keys=True),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=self.config.wall_timeout_secs,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(f"Falha ao executar bridge_worker IPC: {exc}") from exc

        if proc.returncode != 0:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(
                f"bridge_worker retornou código {proc.returncode}: {proc.stderr.strip()}"
            )

        try:
            data = json.loads(proc.stdout)
            if not isinstance(data, dict):
                raise ValueError("resposta IPC não é objeto JSON")
            l4_gate = data.get("l4_gate")
            l4_gate_allowed = isinstance(l4_gate, Mapping) and (l4_gate.get("allowed") is True)
            return CognitiveDecision(
                anchor=str(data["anchor"]),
                action=str(data["action"]),
                saturation=float(data["saturation"]),
                goal=str(data["goal"]),
                prediction_error=float(data["prediction_error"]),
                horizon=int(data["horizon"]),
                env_keys_seen=tuple(str(k) for k in data.get("env_keys_seen", [])),
                fallback_used=False,
                l4_gate_allowed=l4_gate_allowed,
            )
        except Exception as exc:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(f"Resposta IPC inválida do bridge_worker: {exc}") from exc

    def verify_and_gate(
        self,
        *,
        checkpoint_digest: str,
        profile: MetacognitiveProfile,
        constraint_outcomes: Mapping[str, VerificationOutcome],
        evidence_bundle: Mapping[str, Any] | None,
        registry: Any = None,
        evaluation_receipt: Mapping[str, Any] | None = None,
        evaluator_key_registry: EvaluatorKeyRegistry | None = None,
        rollback_coordinator: CheckpointCoordinator | None = None,
        checkpoint_id: str | None = None,
        telemetry: Mapping[str, float] | None = None,
        external_goal: str | None = None,
        trusted_pubkeys: Sequence[str] | None = None,
    ) -> GateVerificationResult:
        """Executa o portão fail-closed: recibo do avaliador + perfil + restrições + `GovernanceRegistry` + RSI + `bridge_worker`."""

        def _fail(reason: str) -> None:
            if rollback_coordinator is not None and checkpoint_id:
                try:
                    rollback_coordinator.rollback(checkpoint_id)
                except Exception as rollback_exc:
                    raise GovernanceLeaseError(
                        f"{reason} (falha ao delegar rollback para '{checkpoint_id}': {rollback_exc})"
                    ) from rollback_exc
            raise GovernanceLeaseError(reason)

        evaluator_receipt_hash = ""
        benchmark_suite_digest = ""
        effective_profile = profile
        effective_constraints = constraint_outcomes

        if self.config.policy.require_evaluator_receipt:
            if evaluation_receipt is None:
                _fail(
                    "Recibo assinado do avaliador isolado é obrigatório em modo estrito "
                    "(métricas autodeclaradas rejeitadas)."
                )
            eval_registry = (
                evaluator_key_registry
                if evaluator_key_registry is not None
                else EvaluatorKeyRegistry(
                    trusted_pubkeys=self.config.trusted_evaluator_pubkeys,
                    revoked_pubkeys=self.config.revoked_evaluator_pubkeys,
                )
            )
            try:
                verified_receipt = verify_evaluation_receipt(
                    evaluation_receipt,
                    key_registry=eval_registry,
                    expected_checkpoint_digest=checkpoint_digest,
                )
            except GovernanceLeaseError as exc:
                _fail(str(exc))
                raise  # pragma: no cover

            evaluator_receipt_hash = verified_receipt["receipt_hash"]
            benchmark_suite_digest = verified_receipt["benchmark_suite_digest"]
            r_profile = verified_receipt["metacognitive_profile"]
            effective_profile = MetacognitiveProfile(
                metacognitive_accuracy=VerificationOutcome(r_profile["metacognitive_accuracy"]),
                error_recovery=VerificationOutcome(r_profile["error_recovery"]),
            )
            effective_constraints = {
                k: VerificationOutcome(v)
                for k, v in verified_receipt["constraint_outcomes"].items()
            }

        if (
            effective_profile.metacognitive_accuracy != VerificationOutcome.PASS
            or effective_profile.error_recovery != VerificationOutcome.PASS
        ):
            _fail(
                f"Perfil metacognitivo rejeitado: accuracy={effective_profile.metacognitive_accuracy.value}, "
                f"recovery={effective_profile.error_recovery.value}"
            )

        if not isinstance(effective_constraints, Mapping) or not effective_constraints:
            _fail("Mapa constraint_outcomes vazio ou inválido rejeitado em modo fail-closed.")

        for cname, outcome in effective_constraints.items():
            if not isinstance(outcome, VerificationOutcome) or outcome != VerificationOutcome.PASS:
                outcome_repr = (
                    outcome.value if isinstance(outcome, VerificationOutcome) else repr(outcome)
                )
                _fail(f"Restrição teleológica rejeitada: {cname}={outcome_repr}")

        if (
            evidence_bundle is None
            or not isinstance(evidence_bundle, Mapping)
            or not evidence_bundle
        ):
            _fail("evidence_bundle ausente ou vazio rejeitado em modo fail-closed.")

        if self.config.policy.is_production and _is_non_production_evidence_bundle(evidence_bundle):
            _fail(
                "Pacote de evidências marcado como não produtivo rejeitado pela política estrita."
            )

        if self._authority_client is None:
            _fail(
                "Autoridade Rust governance-sidecar não configurada "
                "(defina sidecar_socket_path e pinned_sidecar_pubkey_hex); aprovação local proibida."
            )

        active_registry = registry if registry is not None else self._active_registry
        effective_trusted_pubkeys: Sequence[str] | None = (
            trusted_pubkeys
            if trusted_pubkeys is not None
            else (self.config.trusted_nostr_pubkeys or self.config.trusted_rsi_pubkeys or None)
        )
        try:
            verify_params = inspect.signature(verify_rsi_evidence).parameters
            verify_kwargs: dict[str, Any] = {}
            if "registry" in verify_params:
                verify_kwargs["registry"] = active_registry
            if "trusted_pubkeys" in verify_params:
                verify_kwargs["trusted_pubkeys"] = effective_trusted_pubkeys
            if "policy" in verify_params:
                verify_kwargs["policy"] = self.config.policy
            if "bridge_config" in verify_params:
                verify_kwargs["bridge_config"] = self.config
            verified = verify_rsi_evidence(evidence_bundle, **verify_kwargs)
            _verify_evidence_claim_bindings(
                checkpoint_digest=checkpoint_digest,
                profile=effective_profile,
                constraint_outcomes=effective_constraints,
                evidence_bundle=evidence_bundle,
            )
            verified_lease = self._authority_client.evaluate_gate(
                runtime_id=self.config.runtime_id,
                checkpoint_digest=checkpoint_digest,
                profile=effective_profile,
                constraint_outcomes=effective_constraints,
                evidence_bundle=evidence_bundle,
            )
        except GovernanceError as exc:
            _fail(str(exc))
            raise  # pragma: no cover

        try:
            decision = self.query_cognition(
                telemetry
                or {
                    "cpu_usage": 20.0,
                    "network_latency": 10.0,
                    "active_connections": 1.0,
                    "memory_usage": 25.0,
                },
                external_goal=external_goal or f"verify:{self.config.runtime_id}",
            )
        except GovernanceError as exc:
            _fail(str(exc))
            raise  # pragma: no cover

        if decision.fallback_used and not self.config.policy.allow_deterministic_fallback:
            _fail(
                "Decisão cognitiva degradada por fallback rejeitada pela política "
                "(allow_deterministic_fallback=False)."
            )

        if not decision.l4_gate_allowed:
            _fail("Portão L4 da ponte cognitiva rejeitou ou interrompeu a decisão.")

        if decision.anchor in self.config.blocked_anchors:
            _fail(f"Âncora cognitiva bloqueada pelo portão de governança: {decision.anchor}")

        if decision.action in self.config.blocked_actions:
            _fail(f"Ação cognitiva bloqueada pelo portão de governança: {decision.action}")

        if not self.config.policy.is_action_allowed(decision.action):
            _fail(
                f"Ação cognitiva fora de allowed_cognitive_actions: {decision.action} "
                f"(permitidas: {', '.join(self.config.policy.allowed_cognitive_actions)})"
            )

        max_error = self.config.policy.max_prediction_error
        if not math.isfinite(max_error) or max_error < 0.0:
            _fail(f"Limite max_prediction_error inválido: {max_error}")

        if (
            not math.isfinite(decision.prediction_error)
            or decision.prediction_error < 0.0
            or decision.prediction_error > max_error
        ):
            _fail(
                f"Erro de predição cognitiva fora dos limites seguros: "
                f"prediction_error={decision.prediction_error}, "
                f"max_prediction_error={max_error}"
            )

        self._seq += 1
        policy_digest = self.config.policy.digest()
        lease_id = str(verified_lease["lease_id"])
        ledger_entry_hash = str(verified_lease["ledger_entry_hash"])
        accumulator_hash = str(
            verified.get("accumulator_hash") or verified_lease.get("evidence_hash", "")
        )
        steps = evidence_bundle.get("steps", []) if isinstance(evidence_bundle, Mapping) else []
        winding_index = int(
            verified.get("winding_index", len(steps) if isinstance(steps, Sequence) else 0)
        )
        return GateVerificationResult(
            allowed=True,
            checkpoint_digest=checkpoint_digest,
            accumulator_hash=accumulator_hash,
            winding_index=winding_index,
            cognitive_decision=decision,
            lease_id=lease_id,
            ledger_entry_hash=ledger_entry_hash,
            policy_digest=policy_digest,
            evaluator_receipt_hash=evaluator_receipt_hash,
            benchmark_suite_digest=benchmark_suite_digest,
        )
