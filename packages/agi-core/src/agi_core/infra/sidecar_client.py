"""Thin fail-closed Python IPC client for the unified Rust governance sidecar."""

from __future__ import annotations

import json
import os
import socket
import time
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

import blake3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..metacognition.gate import GateDecision
from ..metacognition.interrupt import InterruptSignal, MetacognitiveProfile
from ..metacognition.rollback import Checkpoint, RollbackManager
from ..teleology.constraint_engine import VerificationOutcome
from ..teleology.evaluator import Verdict
from .rsi_evidence import canonical_json_bytes

GATE_LEASE_DOMAIN = b"ARKHE:GOVERNANCE:GATE_LEASE:v1:"
DEFAULT_SOCKET_PATH = "/tmp/arkhe-governance-sidecar.sock"


class GovernanceLeaseError(RuntimeError):
    """Raised when the governance sidecar denies a commit, is unreachable, or returns an invalid lease."""

    def __init__(
        self,
        message: str,
        *,
        decision: Optional[GateDecision] = None,
        restored_checkpoint: Optional[Checkpoint] = None,
    ) -> None:
        super().__init__(message)
        self.decision = decision
        self.restored_checkpoint = restored_checkpoint


@dataclass(frozen=True)
class SidecarConfig:
    """Connection and trust-root configuration for `GovernanceSidecarClient`."""

    socket_path: str = DEFAULT_SOCKET_PATH
    sidecar_pubkey_hex: Optional[str] = None
    runtime_id: str = "quadratic-agi"
    timeout_secs: float = 5.0
    telemetry_signing_key_hex: Optional[str] = None

    @classmethod
    def from_env(cls, runtime_id: str = "quadratic-agi") -> "SidecarConfig":
        return cls(
            socket_path=os.environ.get("ARKHE_GOVERNANCE_SOCKET", DEFAULT_SOCKET_PATH),
            sidecar_pubkey_hex=os.environ.get("ARKHE_GOVERNANCE_PUBKEY_HEX"),
            runtime_id=runtime_id,
            timeout_secs=float(os.environ.get("ARKHE_GOVERNANCE_TIMEOUT_SECS", "5.0")),
            telemetry_signing_key_hex=os.environ.get("ARKHE_TELEMETRY_SIGNING_KEY_HEX"),
        )


@dataclass(frozen=True)
class GateDecisionLease:
    """Signed commit lease returned by the Rust governance sidecar."""

    lease_id: str
    runtime_id: str
    checkpoint_digest: str
    evidence_hash: str
    decision: GateDecision
    issued_at: int
    expires_at: int
    ledger_entry_hash: str
    sidecar_pubkey_hex: str
    signature_hex: str

    def signing_digest(self) -> bytes:
        payload = {
            "action": self.decision.action,
            "allowed": self.decision.allowed,
            "checkpoint_digest": self.checkpoint_digest,
            "evidence_hash": self.evidence_hash,
            "expires_at": self.expires_at,
            "issued_at": self.issued_at,
            "lease_id": self.lease_id,
            "ledger_entry_hash": self.ledger_entry_hash,
            "runtime_id": self.runtime_id,
        }
        canonical = canonical_json_bytes(payload)
        return blake3.blake3(GATE_LEASE_DOMAIN + canonical).digest()

    def verify_signature(
        self,
        expected_pubkey_hex: Optional[str],
        *,
        expected_checkpoint_digest: Optional[str] = None,
        now_unix: Optional[int] = None,
    ) -> None:
        """Strictly verify Ed25519 signature, trust root, expiry window, and checkpoint binding."""
        if not expected_pubkey_hex:
            raise GovernanceLeaseError(
                "Chave pública do sidecar não configurada (fail-closed)."
            )
        if self.sidecar_pubkey_hex != expected_pubkey_hex:
            raise GovernanceLeaseError(
                "Chave pública do lease não confere com a chave confiável do sidecar."
            )
        try:
            pub_bytes = bytes.fromhex(expected_pubkey_hex)
            sig_bytes = bytes.fromhex(self.signature_hex)
        except ValueError as exc:
            raise GovernanceLeaseError(
                f"Hexadecimal inválido na chave pública ou assinatura do lease: {exc}"
            ) from exc

        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            raise GovernanceLeaseError(
                "Comprimento inválido de chave pública (32B) ou assinatura Ed25519 (64B)."
            )

        pubkey = Ed25519PublicKey.from_public_bytes(pub_bytes)
        digest = self.signing_digest()
        try:
            pubkey.verify(sig_bytes, digest)
        except InvalidSignature as exc:
            raise GovernanceLeaseError(
                "Assinatura Ed25519 do lease do sidecar é inválida."
            ) from exc

        if self.expires_at <= self.issued_at:
            raise GovernanceLeaseError("Janela de validade do lease inválida.")
        now = int(time.time()) if now_unix is None else now_unix
        if now > self.expires_at:
            raise GovernanceLeaseError(
                f"Lease expirado (expires_at={self.expires_at}, now={now})."
            )
        if (
            expected_checkpoint_digest is not None
            and self.checkpoint_digest != expected_checkpoint_digest
        ):
            raise GovernanceLeaseError(
                "Digest de checkpoint do lease não corresponde ao checkpoint submetido."
            )


def _parse_outcome(raw: Any) -> VerificationOutcome:
    if raw == "pass":
        return VerificationOutcome.PASS
    if raw == "fail":
        return VerificationOutcome.FAIL
    return VerificationOutcome.INCONCLUSIVE


def _parse_gate_decision(raw: Mapping[str, Any]) -> GateDecision:
    sig_raw = raw.get("interrupt_signal")
    signal = None
    if isinstance(sig_raw, Mapping):
        signal = InterruptSignal(
            requires_interrupt=bool(sig_raw.get("requires_interrupt", True)),
            reason=str(sig_raw.get("reason", "")),
            suggested_action=str(sig_raw.get("suggested_action", "halt")),
        )

    verdict_raw = raw.get("verdict")
    verdict = None
    if isinstance(verdict_raw, Mapping):
        outcomes_raw = verdict_raw.get("outcomes", {})
        parsed_outcomes = (
            {str(k): _parse_outcome(v) for k, v in outcomes_raw.items()}
            if isinstance(outcomes_raw, Mapping)
            else {}
        )
        verdict = Verdict(
            veto=bool(verdict_raw.get("veto", True)),
            reason=str(verdict_raw.get("reason", "")),
            outcome=_parse_outcome(verdict_raw.get("outcome")),
            outcomes=parsed_outcomes,
        )

    return GateDecision(
        allowed=bool(raw.get("allowed", False)),
        action=str(raw.get("action", "halt")),
        reason=str(raw.get("reason", "")),
        interrupt_signal=signal,
        verdict=verdict,
        error=raw.get("error"),
    )


def _parse_lease(raw: Mapping[str, Any]) -> GateDecisionLease:
    decision_raw = raw.get("decision")
    if not isinstance(decision_raw, Mapping):
        raise GovernanceLeaseError("Resposta do sidecar sem campo 'decision' válido.")
    return GateDecisionLease(
        lease_id=str(raw["lease_id"]),
        runtime_id=str(raw["runtime_id"]),
        checkpoint_digest=str(raw["checkpoint_digest"]),
        evidence_hash=str(raw["evidence_hash"]),
        decision=_parse_gate_decision(decision_raw),
        issued_at=int(raw["issued_at"]),
        expires_at=int(raw["expires_at"]),
        ledger_entry_hash=str(raw["ledger_entry_hash"]),
        sidecar_pubkey_hex=str(raw["sidecar_pubkey_hex"]),
        signature_hex=str(raw["signature_hex"]),
    )


class GovernanceSidecarClient:
    """Fail-closed Unix domain socket client for the Rust governance sidecar."""

    def __init__(self, config: Optional[SidecarConfig] = None) -> None:
        self.config = config or SidecarConfig.from_env()

    def _send_ipc(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        encoded = canonical_json_bytes(payload) + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.config.timeout_secs)
                sock.connect(self.config.socket_path)
                sock.sendall(encoded)
                chunks = bytearray()
                while True:
                    data = sock.recv(65536)
                    if not data:
                        break
                    chunks.extend(data)
                    if b"\n" in data:
                        break
        except OSError as exc:
            raise GovernanceLeaseError(
                f"Falha de transporte IPC ao conectar ao sidecar em '{self.config.socket_path}': {exc}"
            ) from exc

        if not chunks:
            raise GovernanceLeaseError("Sidecar encerrou a conexão sem responder.")

        line = bytes(chunks).split(b"\n", 1)[0]
        try:
            response = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GovernanceLeaseError(f"Resposta JSON malformada do sidecar: {exc}") from exc

        if not isinstance(response, dict):
            raise GovernanceLeaseError("Resposta do sidecar não é um objeto JSON.")
        return response

    def health(self) -> Dict[str, Any]:
        resp = self._send_ipc({"type": "health"})
        if resp.get("status") != "health":
            raise GovernanceLeaseError(f"Resposta de saúde inválida do sidecar: {resp}")
        return resp

    def get_audit_ledger(self) -> Dict[str, Any]:
        resp = self._send_ipc({"type": "get_audit_ledger"})
        if resp.get("status") != "audit_ledger":
            raise GovernanceLeaseError(f"Falha ao obter ledger de auditoria: {resp}")
        return resp

    def record_rollback(
        self,
        *,
        checkpoint_id: str,
        checkpoint_digest: str,
        reason: str,
    ) -> Optional[str]:
        """Best-effort notification to record a local rollback event in the sidecar ledger."""
        try:
            resp = self._send_ipc(
                {
                    "type": "record_rollback",
                    "runtime_id": self.config.runtime_id,
                    "checkpoint_id": checkpoint_id,
                    "checkpoint_digest": checkpoint_digest,
                    "reason": reason,
                }
            )
            if resp.get("status") == "rollback_recorded":
                return str(resp.get("ledger_entry_hash", ""))
        except GovernanceLeaseError:
            return None
        return None

    def _trigger_rollback(
        self,
        rollback_manager: Optional[RollbackManager],
        checkpoint_id: Optional[str],
        reason: str,
    ) -> Optional[Checkpoint]:
        if rollback_manager is None:
            return None
        target_id = (
            checkpoint_id
            if checkpoint_id is not None
            else rollback_manager.current_state_id
        )
        if target_id is None:
            return None
        restored = rollback_manager.rollback(target_id)
        self.record_rollback(
            checkpoint_id=restored.state_id,
            checkpoint_digest=restored.digest,
            reason=reason,
        )
        return restored

    def request_gate_lease(
        self,
        *,
        checkpoint_digest: str,
        profile: MetacognitiveProfile,
        constraint_outcomes: Mapping[str, VerificationOutcome],
        evidence_bundle: Optional[Dict[str, Any]] = None,
        rollback_manager: Optional[RollbackManager] = None,
        checkpoint_id: Optional[str] = None,
    ) -> GateDecisionLease:
        """Send checkpoint, profile, constraints, and optional RSI evidence bundle to the sidecar.

        Verifies the returned Ed25519 lease signature. On transport failure, invalid signature,
        or denied decision, invokes `rollback_manager.rollback(...)` and raises `GovernanceLeaseError`.
        """
        if not isinstance(profile, MetacognitiveProfile) or not isinstance(
            profile.metacognitive_accuracy, VerificationOutcome
        ) or not isinstance(profile.error_recovery, VerificationOutcome):
            reason = "MetacognitiveProfile inválido (fail-closed)."
            restored = self._trigger_rollback(rollback_manager, checkpoint_id, reason)
            raise GovernanceLeaseError(
                reason,
                decision=GateDecision(
                    allowed=False,
                    action="halt",
                    reason=reason,
                    restored_checkpoint=restored,
                    error=reason,
                ),
                restored_checkpoint=restored,
            )

        serialized_constraints: Dict[str, str] = {}
        for name, outcome in constraint_outcomes.items():
            if not isinstance(outcome, VerificationOutcome):
                serialized_constraints[str(name)] = VerificationOutcome.INCONCLUSIVE.value
            else:
                serialized_constraints[str(name)] = outcome.value

        req: Dict[str, Any] = {
            "type": "evaluate_gate",
            "runtime_id": self.config.runtime_id,
            "checkpoint_digest": checkpoint_digest,
            "profile": {
                "metacognitive_accuracy": profile.metacognitive_accuracy.value,
                "error_recovery": profile.error_recovery.value,
            },
            "constraint_outcomes": serialized_constraints,
        }
        if evidence_bundle is not None:
            req["evidence_bundle"] = evidence_bundle

        try:
            resp = self._send_ipc(req)
            if resp.get("status") != "gate_lease" or "lease" not in resp:
                raise GovernanceLeaseError(
                    f"Resposta inesperada do sidecar: {resp.get('message', resp)}"
                )
            lease = _parse_lease(resp["lease"])
            lease.verify_signature(
                self.config.sidecar_pubkey_hex,
                expected_checkpoint_digest=checkpoint_digest,
            )
        except GovernanceLeaseError as exc:
            restored = self._trigger_rollback(
                rollback_manager, checkpoint_id, str(exc)
            )
            raise GovernanceLeaseError(
                str(exc),
                decision=GateDecision(
                    allowed=False,
                    action="halt",
                    reason=str(exc),
                    restored_checkpoint=restored,
                    error=str(exc),
                ),
                restored_checkpoint=restored,
            ) from exc

        if not lease.decision.allowed or lease.decision.action != "continue":
            reason = (
                f"Sidecar negou o commit (action={lease.decision.action}): "
                f"{lease.decision.reason}"
            )
            restored = self._trigger_rollback(rollback_manager, checkpoint_id, reason)
            decision = GateDecision(
                allowed=False,
                action=lease.decision.action,
                reason=lease.decision.reason,
                interrupt_signal=lease.decision.interrupt_signal,
                verdict=lease.decision.verdict,
                restored_checkpoint=restored,
                error=lease.decision.error,
            )
            raise GovernanceLeaseError(
                reason, decision=decision, restored_checkpoint=restored
            )

        return lease

    def submit_proposal(
        self,
        *,
        proposal: Dict[str, Any],
        round_num: int = 1,
        is_protected: bool = True,
        evidence_bundle: Optional[Dict[str, Any]] = None,
        bft_votes: Optional[list[Dict[str, Any]]] = None,
        requested_verdict: Optional[str] = None,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {
            "type": "submit_proposal",
            "runtime_id": self.config.runtime_id,
            "proposal": proposal,
            "round": round_num,
            "is_protected": is_protected,
            "bft_votes": bft_votes or [],
        }
        if evidence_bundle is not None:
            req["evidence_bundle"] = evidence_bundle
        if requested_verdict is not None:
            req["requested_verdict"] = requested_verdict

        resp = self._send_ipc(req)
        if resp.get("status") != "proposal_evaluated":
            raise GovernanceLeaseError(
                f"Submissão de proposta rejeitada pelo sidecar: {resp.get('message', resp)}"
            )
        return resp["result"]

    def submit_human_quorum_signatures(
        self,
        *,
        proposal_id: str,
        signatures: list[Dict[str, str]],
    ) -> Dict[str, Any]:
        resp = self._send_ipc(
            {
                "type": "submit_human_quorum_signatures",
                "runtime_id": self.config.runtime_id,
                "proposal_id": proposal_id,
                "signatures": signatures,
            }
        )
        if resp.get("status") != "proposal_evaluated":
            raise GovernanceLeaseError(
                f"Falha ao submeter assinaturas de quórum humano: {resp.get('message', resp)}"
            )
        return resp["result"]
